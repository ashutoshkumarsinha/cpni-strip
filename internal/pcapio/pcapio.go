package pcapio

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
)

// Format identifies the capture container.
type Format int

const (
	FormatUnknown Format = iota
	FormatPCAP
	FormatPCAPNG
)

func (f Format) String() string {
	switch f {
	case FormatPCAP:
		return "pcap"
	case FormatPCAPNG:
		return "pcapng"
	default:
		return "unknown"
	}
}

// Packet is one captured frame with metadata.
type Packet struct {
	Seq        uint64
	TimestampS uint32
	TimestampU uint32
	CapLen     uint32
	WireLen    uint32
	Data       []byte
	LinkType   uint32
}

// Reader reads packets from a PCAP or PCAPNG stream.
type Reader interface {
	Format() Format
	LinkType() uint32
	Next() (*Packet, error)
	Close() error
	BytesRead() uint64
}

// Writer writes sanitized packets.
type Writer interface {
	Write(p *Packet) error
	Close() error
	BytesWritten() uint64
}

const (
	magicPCAPLE    = 0xa1b2c3d4
	magicPCAPBE    = 0xd4c3b2a1
	magicPCAPNSLE  = 0xa1b23c4d
	magicPCAPNG    = 0x0a0d0d0a
)

// OpenReader opens path ("-" = stdin) and detects format.
func OpenReader(path string) (Reader, error) {
	var (
		f   *os.File
		err error
	)
	if path == "-" {
		f = os.Stdin
	} else {
		f, err = os.Open(path)
		if err != nil {
			return nil, err
		}
	}
	return openWithMagic(f, path != "-")
}

// OpenWriter creates an output writer matching the input format.
func OpenWriter(path string, format Format, linkType uint32) (Writer, error) {
	var (
		f   *os.File
		err error
	)
	if path == "-" {
		f = os.Stdout
	} else {
		f, err = os.Create(path)
		if err != nil {
			return nil, err
		}
	}
	switch format {
	case FormatPCAP:
		return newPCAPWriter(f, path != "-", linkType)
	case FormatPCAPNG:
		return newPCAPNGWriter(f, path != "-", linkType)
	default:
		_ = f.Close()
		return nil, fmt.Errorf("unsupported output format")
	}
}

func openWithMagic(r *os.File, owned bool) (Reader, error) {
	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		if owned {
			_ = r.Close()
		}
		return nil, fmt.Errorf("read magic: %w", err)
	}
	m := binary.LittleEndian.Uint32(magic[:])
	switch m {
	case magicPCAPLE, magicPCAPNSLE, magicPCAPBE:
		return newPCAPReader(r, magic, owned)
	case magicPCAPNG:
		return newPCAPNGReader(r, magic, owned)
	default:
		if owned {
			_ = r.Close()
		}
		return nil, fmt.Errorf("unrecognized capture magic 0x%08x", m)
	}
}
