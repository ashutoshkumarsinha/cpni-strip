package pipeline

import (
	"errors"
	"fmt"
	"io"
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

// Options configures a sanitization run.
type Options struct {
	Input       string
	Output      string
	Mode        config.Mode
	Profile     *config.Profile
	Engine      config.Engine
	StripMedia  bool
	AnonIPs     bool
	AnonMACs    bool
	PreserveOUI bool
	PreserveWireLen bool
	Strict      bool
	DryRun      bool
	Salt        *crypto.Salt
	CryptoPAn   *crypto.CryptoPAn
}

// Run executes the reader → dissect → transform → checksum → writer pipeline.
func Run(opts Options, collector *metrics.Collector) (pcapio.Format, error) {
	reader, err := pcapio.OpenReader(opts.Input)
	if err != nil {
		return pcapio.FormatUnknown, err
	}
	defer reader.Close()

	var writer pcapio.Writer
	if !opts.DryRun {
		writer, err = pcapio.OpenWriter(opts.Output, reader.Format(), reader.LinkType())
		if err != nil {
			return reader.Format(), err
		}
		defer writer.Close()
	}

	threads := opts.Engine.Threads
	if threads <= 0 {
		threads = runtime.NumCPU()
	}
	_ = threads // parallel workers land in a follow-up; scaffold is single-threaded ordered.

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

	ctx := dissect.NewContext(opts.Profile)
	action := transform.Action(opts.Mode)

	var (
		total, transformed, skipped uint64
	)

	for {
		pkt, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if opts.Strict {
				return reader.Format(), fmt.Errorf("read packet: %w", err)
			}
			skipped++
			collector.Warn("read_errors", 1)
			continue
		}
		total++

		res := ctx.Analyze(pkt.Seq, pkt.Data, pkt.LinkType)
		if len(res.Fields) > 0 {
			tres, err := eng.Apply(pkt.Data, res.Fields, action)
			if err != nil {
				if opts.Strict {
					return reader.Format(), err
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
			if err := writer.Write(pkt); err != nil {
				return reader.Format(), fmt.Errorf("write packet: %w", err)
			}
		}
	}

	collector.SetPackets(total, transformed, skipped)
	collector.SetBytes(reader.BytesRead(), func() uint64 {
		if writer != nil {
			return writer.BytesWritten()
		}
		return 0
	}())
	return reader.Format(), nil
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
	// Scaffold: detect RTP heuristically on UDP payload (V=2) and truncate after 12-byte header.
	// Full SDP-driven port map comes later.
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
