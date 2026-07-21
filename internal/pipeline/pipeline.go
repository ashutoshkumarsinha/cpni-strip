package pipeline

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/deeproot/cpni-strip/internal/checksum"
	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/crypto"
	"github.com/deeproot/cpni-strip/internal/dissect/diameter"
	"github.com/deeproot/cpni-strip/internal/dissect/ipfrag"
	"github.com/deeproot/cpni-strip/internal/dissect/layers"
	"github.com/deeproot/cpni-strip/internal/dissect/sip"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// ErrInterrupted is returned when the run context is cancelled.
var ErrInterrupted = errors.New("interrupted")

// ErrResourceLimit is returned when a reassembly budget is exceeded under --strict.
var ErrResourceLimit = errors.New("resource limit exceeded")

// Options configures a sanitization run.
type Options struct {
	Input           string
	Output          string
	Mode            config.Mode
	Profile         *config.Profile
	Engine          config.Engine
	StripMedia      bool
	AnonIPs         bool
	AnonMACs        bool
	PreserveOUI     bool
	PreserveWireLen bool
	Strict          bool
	DryRun          bool
	Salt            *crypto.Salt
	CryptoPAn       *crypto.CryptoPAn
	Context         context.Context
	PartialPath     string
	AfterPacket     func(seq uint64)
	Compress        string
	Snaplen         int
	ScanComments    bool
	Verbose         bool
	VerboseWriter   io.Writer // receives safe verbose lines (never pre-image/salt)
}

// Run executes the reader → dissect → transform → checksum → writer pipeline.
func Run(opts Options, collector *metrics.Collector) (format pcapio.Format, err error) {
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}

	reader, err := pcapio.OpenReaderOpts(opts.Input, pcapio.ReaderOptions{
		ScanComments: opts.ScanComments,
	})
	if err != nil {
		return pcapio.FormatUnknown, err
	}
	format = reader.Format()
	defer func() { _ = reader.Close() }()

	writePath := opts.Output
	if opts.PartialPath != "" {
		writePath = opts.PartialPath
	}

	var writer pcapio.Writer
	if !opts.DryRun {
		var snap uint32
		if opts.Snaplen > 0 {
			snap = uint32(opts.Snaplen)
		}
		writer, err = pcapio.OpenWriterOpts(writePath, pcapio.WriteOptions{
			Format:   reader.Format(),
			LinkType: reader.LinkType(),
			Snaplen:  snap,
			Compress: opts.Compress,
		})
		if err != nil {
			return format, err
		}
	}

	threads := opts.Engine.Threads
	if threads <= 0 {
		threads = runtime.NumCPU()
	}
	window := opts.Engine.ReorderWindowPackets
	if window <= 0 {
		window = 2 * threads * 1024
	}

	s := newRunState(opts, collector, reader, writer)

	defer func() {
		if err != nil && opts.PartialPath != "" && writer != nil {
			_ = writer.Close()
		}
	}()

	if threads <= 1 {
		err = s.runSequential(ctx)
	} else {
		err = s.runParallel(ctx, threads, window)
	}
	if err != nil {
		return format, err
	}

	if ctx.Err() != nil {
		err = ErrInterrupted
		return format, err
	}

	var written uint64
	if writer != nil {
		written = writer.BytesWritten()
		if cerr := writer.Close(); cerr != nil {
			err = cerr
			return format, err
		}
		writer = nil
	}

	_ = reader.Close()

	if opts.PartialPath != "" && opts.Output != "" && opts.Output != "-" && !opts.DryRun {
		if rerr := os.Rename(opts.PartialPath, opts.Output); rerr != nil {
			err = fmt.Errorf("finalize output: %w", rerr)
			return format, err
		}
	}

	collector.SetPackets(s.total, s.transformed, s.skipped)
	collector.SetBytes(reader.BytesRead(), written)
	if sr, ok := reader.(pcapio.StatsReader); ok {
		st := sr.CaptureStats()
		collector.Add("pcapng_secrets_blocks_dropped", st.DSBDropped)
		collector.Add("pcapng_nrb_dropped", st.NRBDropped)
		collector.Add("pcapng_comments_redacted", st.CommentsRedacted)
	}
	return format, nil
}

func (s *runState) runSequential(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return ErrInterrupted
		}

		pkt, readErr := s.reader.Next()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			if s.opts.Strict {
				return fmt.Errorf("read packet: %w", readErr)
			}
			s.skipped++
			s.collector.Warn("read_errors", 1)
			continue
		}
		s.total++

		skipWrite, herr := handleFragment(pkt, s.fragReasm, s.collector, s.opts.Strict)
		if herr != nil {
			return herr
		}
		if skipWrite {
			continue
		}

		if lerr := s.learnSessions(pkt); lerr != nil {
			return lerr
		}
		touched, terr := s.transformPacket(pkt)
		if terr != nil {
			return terr
		}
		if touched {
			s.transformed++
		}

		s.applySnaplen(pkt)

		if !s.opts.DryRun && s.writer != nil {
			if werr := s.writer.Write(pkt); werr != nil {
				return fmt.Errorf("write packet: %w", werr)
			}
		}
		if s.opts.AfterPacket != nil {
			s.opts.AfterPacket(pkt.Seq)
		}
	}
	return nil
}

func recordSIPStats(c *metrics.Collector, stats sip.SanitizeStats) {
	c.Add("sip_messages_parsed", 1)
	c.Add("sip_uris_obfuscated", uint64(stats.URIsObfuscated))
	c.Add("sip_headers_touched", uint64(stats.HeadersTouched))
	c.Add("sip_display_names_masked", uint64(stats.DisplayMasked))
	c.Add("sip_auth_usernames_masked", uint64(stats.AuthUserMasked))
	c.Add("sip_bodies_scanned", uint64(stats.SDPLinesTouched))
	if stats.ContentLenRewrote {
		c.Add("sip_content_length_rewrote", 1)
	}
}

func logVerboseEvents(opts Options, seq uint64, events []transform.FieldEvent) {
	if !opts.Verbose || opts.VerboseWriter == nil || len(events) == 0 {
		return
	}
	for _, ev := range events {
		pid := ev.PacketID
		if pid == 0 {
			pid = seq
		}
		fmt.Fprintf(opts.VerboseWriter, "verbose: packet=%d kind=%s fingerprint=%s\n",
			pid, ev.Kind, ev.Fingerprint)
	}
}

func recordDiamStats(c *metrics.Collector, stats diameter.SanitizeStats) {
	c.Add("diameter_messages_parsed", 1)
	c.Add("diameter_avps_masked", uint64(stats.AVPsMasked))
	c.Add("diameter_avps_stripped", uint64(stats.AVPsStripped))
	c.Add("diameter_auth_vectors_zeroed", uint64(stats.AuthVectorsZeroed))
	c.Add("diameter_grouped_walks", uint64(stats.GroupedWalks))
}

func isSIPPort(f layers.Frame) bool {
	return f.SrcPort == 5060 || f.DstPort == 5060 || f.SrcPort == 5061 || f.DstPort == 5061
}

func isDiameterPort(f layers.Frame) bool {
	return f.SrcPort == 3868 || f.DstPort == 3868
}

func gtpHeaderTEID(payload []byte) uint32 {
	if len(payload) < 8 {
		return 0
	}
	ver := payload[0] >> 5
	switch ver {
	case 1:
		return binary.BigEndian.Uint32(payload[4:8])
	case 2:
		if (payload[0]>>3)&1 == 1 {
			return binary.BigEndian.Uint32(payload[4:8])
		}
	}
	return 0
}

func completeSIPMessage(payload []byte) bool {
	headerEnd := indexCRLFCRLF(payload)
	if headerEnd < 0 {
		return false
	}
	cl := 0
	// lightweight parse
	off := 0
	for off < headerEnd {
		eol := indexCRLF(payload[off:headerEnd])
		if eol < 0 {
			break
		}
		line := payload[off : off+eol]
		if len(line) > 15 && (line[0] == 'C' || line[0] == 'c' || line[0] == 'l' || line[0] == 'L') {
			// Content-Length or l:
			lower := make([]byte, len(line))
			for i := range line {
				c := line[i]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				lower[i] = c
			}
			if hasPrefix(lower, []byte("content-length:")) || hasPrefix(lower, []byte("l:")) {
				colon := 0
				for colon < len(line) && line[colon] != ':' {
					colon++
				}
				for i := colon + 1; i < len(line); i++ {
					if line[i] >= '0' && line[i] <= '9' {
						cl = cl*10 + int(line[i]-'0')
					} else if line[i] != ' ' && line[i] != '\t' {
						break
					}
				}
			}
		}
		off += eol + 2
	}
	return len(payload) >= headerEnd+4+cl
}

func indexCRLFCRLF(b []byte) int {
	for i := 0; i+3 < len(b); i++ {
		if b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' && b[i+3] == '\n' {
			return i
		}
	}
	return -1
}

func indexCRLF(b []byte) int {
	for i := 0; i+1 < len(b); i++ {
		if b[i] == '\r' && b[i+1] == '\n' {
			return i
		}
	}
	return -1
}

func hasPrefix(b, pfx []byte) bool {
	if len(b) < len(pfx) {
		return false
	}
	for i := range pfx {
		if b[i] != pfx[i] {
			return false
		}
	}
	return true
}

func replaceUDPPayload(pkt *pcapio.Packet, frame layers.Frame, newPayload []byte, preserveWireLen bool) error {
	oldLen := len(pkt.Data) - frame.Payload
	delta := len(newPayload) - oldLen
	if delta == 0 {
		copy(pkt.Data[frame.Payload:], newPayload)
		recomputeChecksums(pkt.Data, frame)
		return nil
	}
	newData := make([]byte, frame.Payload+len(newPayload))
	copy(newData, pkt.Data[:frame.Payload])
	copy(newData[frame.Payload:], newPayload)
	pkt.Data = newData
	pkt.CapLen = uint32(len(newData))
	if !preserveWireLen {
		pkt.WireLen = pkt.CapLen
	}
	if frame.L4Proto == layers.ProtoUDP && frame.L4Offset+8 <= len(pkt.Data) {
		udpLen := uint16(len(newPayload) + 8)
		binary.BigEndian.PutUint16(pkt.Data[frame.L4Offset+4:frame.L4Offset+6], udpLen)
	}
	if frame.L3Proto == layers.ProtoIPv4 && frame.L3Offset+4 <= len(pkt.Data) {
		total := uint16(len(pkt.Data) - frame.L3Offset)
		binary.BigEndian.PutUint16(pkt.Data[frame.L3Offset+2:frame.L3Offset+4], total)
	}
	if frame.L3Proto == layers.ProtoIPv6 && frame.L3Offset+6 <= len(pkt.Data) {
		// payload length = everything after the 40-byte IPv6 header
		plen := uint16(len(pkt.Data) - frame.L3Offset - 40)
		binary.BigEndian.PutUint16(pkt.Data[frame.L3Offset+4:frame.L3Offset+6], plen)
	}
	frame2, _ := layers.Parse(pkt.Data, pkt.LinkType)
	recomputeChecksums(pkt.Data, frame2)
	return nil
}

func replaceTCPPayload(pkt *pcapio.Packet, frame layers.Frame, newPayload []byte, preserveWireLen bool) error {
	newData := make([]byte, frame.Payload+len(newPayload))
	copy(newData, pkt.Data[:frame.Payload])
	copy(newData[frame.Payload:], newPayload)
	pkt.Data = newData
	pkt.CapLen = uint32(len(newData))
	if !preserveWireLen {
		pkt.WireLen = pkt.CapLen
	}
	if frame.L3Proto == layers.ProtoIPv4 && frame.L3Offset+4 <= len(pkt.Data) {
		total := uint16(len(pkt.Data) - frame.L3Offset)
		binary.BigEndian.PutUint16(pkt.Data[frame.L3Offset+2:frame.L3Offset+4], total)
	}
	if frame.L3Proto == layers.ProtoIPv6 && frame.L3Offset+6 <= len(pkt.Data) {
		plen := uint16(len(pkt.Data) - frame.L3Offset - 40)
		binary.BigEndian.PutUint16(pkt.Data[frame.L3Offset+4:frame.L3Offset+6], plen)
	}
	frame2, _ := layers.Parse(pkt.Data, pkt.LinkType)
	recomputeChecksums(pkt.Data, frame2)
	return nil
}

func recomputeChecksums(data []byte, f layers.Frame) {
	switch f.L3Proto {
	case layers.ProtoIPv4:
		if f.L3Offset >= 0 && f.L3Offset+20 <= len(data) {
			checksum.IPv4Header(data[f.L3Offset:])
		}
	case layers.ProtoIPv6:
		// no header checksum
	default:
		return
	}
	if f.L4Offset <= 0 || f.L4Offset >= len(data) || len(f.SrcIP) == 0 || len(f.DstIP) == 0 {
		return
	}
	switch f.L4Proto {
	case layers.ProtoUDP:
		checksum.UDP(f.SrcIP, f.DstIP, data[f.L4Offset:])
	case layers.ProtoTCP:
		checksum.TCP(f.SrcIP, f.DstIP, data[f.L4Offset:])
	}
}

func handleFragment(pkt *pcapio.Packet, r *ipfrag.Reassembler, c *metrics.Collector, strict bool) (skipWrite bool, err error) {
	frame, ok := layers.Parse(pkt.Data, pkt.LinkType)
	if !ok || frame.L3Proto != layers.ProtoIPv4 || frame.L3Offset < 0 {
		return false, nil
	}
	ipPkt := pkt.Data[frame.L3Offset:]
	if len(ipPkt) < 20 {
		return false, nil
	}
	fragOff := binary.BigEndian.Uint16(ipPkt[6:8])
	mf := (fragOff & 0x2000) != 0
	offset := fragOff & 0x1fff
	if !mf && offset == 0 {
		return false, nil
	}
	linkPrefix := pkt.Data[:frame.L3Offset]
	res := r.Feed(linkPrefix, ipPkt)
	if res.BudgetExceeded {
		c.Warn("reassembly_budget_exceeded", 1)
		c.Warn("unreassembled_fragments", 1)
		if strict {
			return false, ErrResourceLimit
		}
		// Emit original fragment unchanged.
		return false, nil
	}
	if len(res.Complete) > 0 {
		pkt.Data = res.Complete
		pkt.CapLen = uint32(len(res.Complete))
		pkt.WireLen = pkt.CapLen
		c.Add("ip_fragments_reassembled", 1)
		return false, nil
	}
	// Buffered awaiting more fragments — do not write yet.
	return true, nil
}

func anonIPs(data []byte, f layers.Frame, pan *crypto.CryptoPAn, c *metrics.Collector) int {
	n := 0
	switch f.L3Proto {
	case layers.ProtoIPv4:
		if len(f.SrcIP) != 4 || len(f.DstIP) != 4 {
			return 0
		}
		var src, dst [4]byte
		copy(src[:], f.SrcIP)
		copy(dst[:], f.DstIP)
		ns := pan.AnonymizeIPv4(src)
		nd := pan.AnonymizeIPv4(dst)
		if ns != src {
			copy(f.SrcIP, ns[:])
			n++
		}
		if nd != dst {
			copy(f.DstIP, nd[:])
			n++
		}
	case layers.ProtoIPv6:
		if len(f.SrcIP) != 16 || len(f.DstIP) != 16 {
			return 0
		}
		var src, dst [16]byte
		copy(src[:], f.SrcIP)
		copy(dst[:], f.DstIP)
		ns := pan.AnonymizeIPv6(src)
		nd := pan.AnonymizeIPv6(dst)
		if ns != src {
			copy(f.SrcIP, ns[:])
			n++
		}
		if nd != dst {
			copy(f.DstIP, nd[:])
			n++
		}
	default:
		return 0
	}
	if n > 0 {
		c.Add("ips_anonymized", uint64(n))
		recomputeChecksums(data, f)
	}
	return n
}

func anonMACs(data []byte, linkType uint32, preserveOUI bool, c *metrics.Collector) int {
	if linkType != layers.LinkEthernet || len(data) < 14 {
		return 0
	}
	n := 0
	n += anonOneMAC(data[0:6], preserveOUI)
	n += anonOneMAC(data[6:12], preserveOUI)
	if n > 0 {
		c.Add("macs_anonymized", uint64(n))
	}
	return n
}

func anonOneMAC(mac []byte, preserveOUI bool) int {
	start := 0
	if preserveOUI {
		start = 3
	}
	changed := 0
	for i := start; i < 6; i++ {
		// Deterministic scramble: XOR with position-derived nibble pattern.
		nv := mac[i] ^ byte(0x5A+i*3)
		if nv != mac[i] {
			mac[i] = nv
			changed = 1
		}
	}
	// Clear multicast bit on locally administered addresses when fully rewritten.
	if !preserveOUI {
		mac[0] = (mac[0] | 0x02) & 0xfe
	}
	return changed
}
