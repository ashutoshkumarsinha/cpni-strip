package pcapio

import (
	"bytes"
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
	magicPCAPLE   = 0xa1b2c3d4
	magicPCAPBE   = 0xd4c3b2a1
	magicPCAPNSLE = 0xa1b23c4d
	magicPCAPNG   = 0x0a0d0d0a
)

// ReaderOptions configures capture input.
type ReaderOptions struct {
	ScanComments bool // redact CPNI in PCAPNG option comments
}

// OpenReader opens path ("-" = stdin) and detects format (and compression).
func OpenReader(path string) (Reader, error) {
	return OpenReaderOpts(path, ReaderOptions{ScanComments: true})
}

// OpenReaderOpts opens a capture with options.
func OpenReaderOpts(path string, opts ReaderOptions) (Reader, error) {
	r, closer, owned, err := openMaybeCompressed(path)
	if err != nil {
		return nil, err
	}
	return openWithMagic(r, closer, owned, opts)
}

// OpenReaderBytes opens an in-memory capture (used by fuzz harnesses and tests).
func OpenReaderBytes(data []byte, opts ReaderOptions) (Reader, error) {
	return openWithMagic(bytes.NewReader(data), io.NopCloser(bytes.NewReader(nil)), false, opts)
}

// OpenWriter creates an output writer matching the input format.
func OpenWriter(path string, format Format, linkType uint32) (Writer, error) {
	return OpenWriterOpts(path, WriteOptions{Format: format, LinkType: linkType})
}

// OpenWriterOpts creates a writer with compression / snaplen options.
func OpenWriterOpts(path string, opts WriteOptions) (Writer, error) {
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
	owned := path != "-"
	cw, ccloser, err := wrapCompressedWriter(f, opts.Compress)
	if err != nil {
		if owned {
			_ = f.Close()
		}
		return nil, err
	}
	baseCloser := closerPair{ccloser, f, owned}

	switch opts.Format {
	case FormatPCAP:
		return newPCAPWriter(cw, baseCloser, opts.LinkType)
	case FormatPCAPNG:
		return newPCAPNGWriter(cw, baseCloser, opts.LinkType, opts.Snaplen)
	default:
		_ = baseCloser.Close()
		return nil, fmt.Errorf("unsupported output format")
	}
}

type closerPair struct {
	a     io.Closer
	f     *os.File
	owned bool
}

func (c closerPair) Close() error {
	err := c.a.Close()
	if c.owned && c.f != nil {
		if e2 := c.f.Close(); err == nil {
			err = e2
		}
	}
	return err
}

func openWithMagic(r io.Reader, closer io.Closer, owned bool, opts ReaderOptions) (Reader, error) {
	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		_ = closer.Close()
		return nil, fmt.Errorf("read magic: %w", err)
	}
	m := binary.LittleEndian.Uint32(magic[:])
	switch m {
	case magicPCAPLE, magicPCAPNSLE, magicPCAPBE:
		return newPCAPReader(r, closer, owned, magic)
	case magicPCAPNG:
		return newPCAPNGReader(r, closer, owned, magic, opts)
	default:
		_ = closer.Close()
		return nil, fmt.Errorf("unrecognized capture magic 0x%08x", m)
	}
}
