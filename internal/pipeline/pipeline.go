package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/deeproot/cpni-strip/internal/checksum"
	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/crypto"
	"github.com/deeproot/cpni-strip/internal/dissect"
	"github.com/deeproot/cpni-strip/internal/dissect/layers"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// ErrInterrupted is returned when the run context is cancelled.
var ErrInterrupted = errors.New("interrupted")

// Options configures a sanitization run.
type Options struct {
	Input           string
	Output          string // final destination path ("-" = stdout)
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
	// PartialPath is where bytes are written before a successful rename.
	// Empty means write directly to Output (stdout or caller-managed).
	PartialPath string
	// AfterPacket is an optional test/observability hook invoked after each packet.
	AfterPacket func(seq uint64)
}

// Run executes the reader → dissect → transform → checksum → writer pipeline.
func Run(opts Options, collector *metrics.Collector) (format pcapio.Format, err error) {
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}

	reader, err := pcapio.OpenReader(opts.Input)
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
		writer, err = pcapio.OpenWriter(writePath, reader.Format(), reader.LinkType())
		if err != nil {
			return format, err
		}
	}

	threads := opts.Engine.Threads
	if threads <= 0 {
		threads = runtime.NumCPU()
	}
	_ = threads

	eng := &transform.Engine{
		Mode:     opts.Mode,
		MaskChar: 'X',
	}
	if opts.Profile != nil && opts.Profile.Protocols.SIP != nil && opts.Profile.Protocols.SIP.MaskChar != "" {
		eng.MaskChar = opts.Profile.Protocols.SIP.MaskChar[0]
		eng.PreserveDomain = opts.Profile.Protocols.SIP.PreserveDomain
	}
	if opts.Profile != nil {
		eng.NormalizeE164 = opts.Profile.NormalizeE164
	}
	if opts.Salt != nil {
		eng.Hasher = &crypto.HMACHasher{Salt: opts.Salt.Bytes}
	}

	dctx := dissect.NewContext(opts.Profile)
	action := transform.Action(opts.Mode)

	var total, transformed, skipped uint64
	var written uint64

	defer func() {
		if err != nil && opts.PartialPath != "" {
			// Caller decides keep/delete; ensure writer handle is closed.
			if writer != nil {
				_ = writer.Close()
			}
		}
	}()

	for {
		if ctx.Err() != nil {
			err = ErrInterrupted
			return format, err
		}

		pkt, readErr := reader.Next()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			if opts.Strict {
				err = fmt.Errorf("read packet: %w", readErr)
				return format, err
			}
			skipped++
			collector.Warn("read_errors", 1)
			continue
		}
		total++

		res := dctx.Analyze(pkt.Seq, pkt.Data, pkt.LinkType)
		if len(res.Fields) > 0 {
			tres, applyErr := eng.Apply(pkt.Data, res.Fields, action)
			if applyErr != nil {
				if opts.Strict {
					err = applyErr
					return format, err
				}
				skipped++
				collector.Warn("transform_errors", 1)
				continue
			}
			if tres.Transformed {
				transformed++
				for k, n := range tres.Kinds {
					collector.Add(k, uint64(n))
				}
				if res.SIP {
					collector.Add("sip_messages_parsed", 1)
				}
				if res.Diam {
					collector.Add("diameter_messages_parsed", 1)
				}
				recomputeChecksums(pkt.Data, res.Frame)
			}
		}

		if opts.StripMedia {
			if n := stripRTPPayload(pkt); n > 0 {
				collector.Add("rtp_payload_bytes_stripped", uint64(n))
				transformed++
			}
		}

		if opts.AnonIPs && opts.CryptoPAn != nil {
			anonIPs(pkt.Data, res.Frame, opts.CryptoPAn, collector)
		}

		if !opts.DryRun && writer != nil {
			if werr := writer.Write(pkt); werr != nil {
				err = fmt.Errorf("write packet: %w", werr)
				return format, err
			}
		}

		if opts.AfterPacket != nil {
			opts.AfterPacket(pkt.Seq)
		}
	}

	if ctx.Err() != nil {
		err = ErrInterrupted
		return format, err
	}

	if writer != nil {
		written = writer.BytesWritten()
		if cerr := writer.Close(); cerr != nil {
			err = cerr
			return format, err
		}
		writer = nil
	}

	// Close input before rename so --in-place can replace the path.
	_ = reader.Close()

	if opts.PartialPath != "" && opts.Output != "" && opts.Output != "-" && !opts.DryRun {
		if rerr := os.Rename(opts.PartialPath, opts.Output); rerr != nil {
			err = fmt.Errorf("finalize output: %w", rerr)
			return format, err
		}
	}

	collector.SetPackets(total, transformed, skipped)
	collector.SetBytes(reader.BytesRead(), written)
	return format, nil
}

func recomputeChecksums(data []byte, f layers.Frame) {
	if f.L3Proto == layers.ProtoIPv4 && f.L3Offset >= 0 && f.L3Offset+20 <= len(data) {
		checksum.IPv4Header(data[f.L3Offset:])
		if f.L4Offset > 0 && f.L4Offset < len(data) {
			switch f.L4Proto {
			case layers.ProtoUDP:
				checksum.UDP(f.SrcIP, f.DstIP, data[f.L4Offset:])
			case layers.ProtoTCP:
				checksum.TCP(f.SrcIP, f.DstIP, data[f.L4Offset:])
			}
		}
	}
}

func stripRTPPayload(pkt *pcapio.Packet) int {
	_ = pkt
	return 0
}

func anonIPs(data []byte, f layers.Frame, pan *crypto.CryptoPAn, c *metrics.Collector) {
	if f.L3Proto != layers.ProtoIPv4 || len(f.SrcIP) != 4 || len(f.DstIP) != 4 {
		return
	}
	var src, dst [4]byte
	copy(src[:], f.SrcIP)
	copy(dst[:], f.DstIP)
	ns := pan.AnonymizeIPv4(src)
	nd := pan.AnonymizeIPv4(dst)
	copy(f.SrcIP, ns[:])
	copy(f.DstIP, nd[:])
	c.Add("ips_anonymized", 2)
	recomputeChecksums(data, f)
}
