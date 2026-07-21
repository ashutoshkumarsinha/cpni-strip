package pcapio

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
)

type pcapReader struct {
	r         io.Reader
	closer    io.Closer
	owned     bool
	le        bool
	nano      bool
	linkType  uint32
	bytesRead uint64
	seq       uint64
}

func newPCAPReader(f *os.File, magic [4]byte, owned bool) (*pcapReader, error) {
	pr := &pcapReader{r: f, closer: f, owned: owned}
	m := binary.LittleEndian.Uint32(magic[:])
	switch m {
	case magicPCAPLE:
		pr.le = true
	case magicPCAPNSLE:
		pr.le = true
		pr.nano = true
	case magicPCAPBE:
		pr.le = false
	default:
		return nil, fmt.Errorf("not a classic pcap")
	}
	pr.bytesRead = 4

	rest := make([]byte, 20)
	if _, err := io.ReadFull(f, rest); err != nil {
		return nil, err
	}
	pr.bytesRead += 20
	var order binary.ByteOrder = binary.LittleEndian
	if !pr.le {
		order = binary.BigEndian
	}
	pr.linkType = order.Uint32(rest[16:20])
	return pr, nil
}

func (p *pcapReader) Format() Format   { return FormatPCAP }
func (p *pcapReader) LinkType() uint32 { return p.linkType }
func (p *pcapReader) BytesRead() uint64 { return p.bytesRead }

func (p *pcapReader) Close() error {
	if p.owned && p.closer != nil {
		return p.closer.Close()
	}
	return nil
}

func (p *pcapReader) Next() (*Packet, error) {
	hdr := make([]byte, 16)
	if _, err := io.ReadFull(p.r, hdr); err != nil {
		return nil, err
	}
	p.bytesRead += 16
	var order binary.ByteOrder = binary.LittleEndian
	if !p.le {
		order = binary.BigEndian
	}
	tsS := order.Uint32(hdr[0:4])
	tsU := order.Uint32(hdr[4:8])
	capLen := order.Uint32(hdr[8:12])
	wireLen := order.Uint32(hdr[12:16])
	if capLen > 64<<20 {
		return nil, fmt.Errorf("pcap record caplen too large: %d", capLen)
	}
	data := make([]byte, capLen)
	if _, err := io.ReadFull(p.r, data); err != nil {
		return nil, err
	}
	p.bytesRead += uint64(capLen)
	p.seq++
	return &Packet{
		Seq:        p.seq,
		TimestampS: tsS,
		TimestampU: tsU,
		CapLen:     capLen,
		WireLen:    wireLen,
		Data:       data,
		LinkType:   p.linkType,
	}, nil
}

type pcapWriter struct {
	w            io.Writer
	closer       io.Closer
	owned        bool
	linkType     uint32
	bytesWritten uint64
	headerDone   bool
}

func newPCAPWriter(f *os.File, owned bool, linkType uint32) (*pcapWriter, error) {
	pw := &pcapWriter{w: f, closer: f, owned: owned, linkType: linkType}
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], magicPCAPLE)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)  // major
	binary.LittleEndian.PutUint16(hdr[6:8], 4)  // minor
	binary.LittleEndian.PutUint32(hdr[16:20], 65535)
	binary.LittleEndian.PutUint32(hdr[20:24], linkType)
	n, err := f.Write(hdr)
	pw.bytesWritten += uint64(n)
	if err != nil {
		return nil, err
	}
	pw.headerDone = true
	return pw, nil
}

func (p *pcapWriter) BytesWritten() uint64 { return p.bytesWritten }

func (p *pcapWriter) Write(pkt *Packet) error {
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint32(hdr[0:4], pkt.TimestampS)
	binary.LittleEndian.PutUint32(hdr[4:8], pkt.TimestampU)
	binary.LittleEndian.PutUint32(hdr[8:12], pkt.CapLen)
	binary.LittleEndian.PutUint32(hdr[12:16], pkt.WireLen)
	n, err := p.w.Write(hdr)
	p.bytesWritten += uint64(n)
	if err != nil {
		return err
	}
	n, err = p.w.Write(pkt.Data[:pkt.CapLen])
	p.bytesWritten += uint64(n)
	return err
}

func (p *pcapWriter) Close() error {
	if p.owned && p.closer != nil {
		return p.closer.Close()
	}
	return nil
}
