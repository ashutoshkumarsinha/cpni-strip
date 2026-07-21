package pcapio

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
)

// Minimal PCAPNG enhanced packet block reader/writer.
// Full option / NRB / DSB handling will expand per spec §1.3.

type pcapngReader struct {
	r         io.Reader
	closer    io.Closer
	owned     bool
	linkType  uint32
	bytesRead uint64
	seq       uint64
}

func newPCAPNGReader(f *os.File, magic [4]byte, owned bool) (*pcapngReader, error) {
	pr := &pcapngReader{r: f, closer: f, owned: owned, bytesRead: 4}
	restLen := make([]byte, 4)
	if _, err := io.ReadFull(f, restLen); err != nil {
		return nil, err
	}
	pr.bytesRead += 4
	blockLen := binary.LittleEndian.Uint32(restLen)
	if blockLen < 28 || blockLen > 1<<20 {
		return nil, fmt.Errorf("invalid pcapng SHB length %d", blockLen)
	}
	remaining := make([]byte, blockLen-8)
	if _, err := io.ReadFull(f, remaining); err != nil {
		return nil, err
	}
	pr.bytesRead += uint64(len(remaining))
	pr.linkType = 1 // Ethernet until IDB seen
	return pr, nil
}

func (p *pcapngReader) Format() Format    { return FormatPCAPNG }
func (p *pcapngReader) LinkType() uint32  { return p.linkType }
func (p *pcapngReader) BytesRead() uint64 { return p.bytesRead }

func (p *pcapngReader) Close() error {
	if p.owned && p.closer != nil {
		return p.closer.Close()
	}
	return nil
}

func (p *pcapngReader) Next() (*Packet, error) {
	for {
		hdr := make([]byte, 8)
		if _, err := io.ReadFull(p.r, hdr); err != nil {
			return nil, err
		}
		p.bytesRead += 8
		blockType := binary.LittleEndian.Uint32(hdr[0:4])
		blockLen := binary.LittleEndian.Uint32(hdr[4:8])
		if blockLen < 12 || blockLen > 64<<20 {
			return nil, fmt.Errorf("invalid pcapng block length %d", blockLen)
		}
		if blockLen%4 != 0 {
			return nil, fmt.Errorf("pcapng block length %d not aligned", blockLen)
		}
		body := make([]byte, blockLen-8)
		if _, err := io.ReadFull(p.r, body); err != nil {
			return nil, err
		}
		p.bytesRead += uint64(len(body))

		// Trailing block-length field is the last 4 bytes of body.
		if len(body) < 4 {
			return nil, fmt.Errorf("pcapng block body too short")
		}
		trail := binary.LittleEndian.Uint32(body[len(body)-4:])
		if trail != blockLen {
			return nil, fmt.Errorf("pcapng trailing length mismatch: got %d want %d", trail, blockLen)
		}
		content := body[:len(body)-4]

		switch blockType {
		case 0x00000001: // Interface Description Block
			if len(content) >= 4 {
				p.linkType = uint32(binary.LittleEndian.Uint16(content[0:2]))
			}
		case 0x00000006: // Enhanced Packet Block
			if len(content) < 20 {
				continue
			}
			tsHigh := binary.LittleEndian.Uint32(content[4:8])
			tsLow := binary.LittleEndian.Uint32(content[8:12])
			capLen := binary.LittleEndian.Uint32(content[12:16])
			wireLen := binary.LittleEndian.Uint32(content[16:20])
			padded := (int(capLen) + 3) &^ 3
			if 20+padded > len(content) {
				return nil, fmt.Errorf("epb caplen exceeds block")
			}
			data := make([]byte, capLen)
			copy(data, content[20:20+capLen])
			p.seq++
			ts := (uint64(tsHigh) << 32) | uint64(tsLow)
			return &Packet{
				Seq:        p.seq,
				TimestampS: uint32(ts / 1_000_000),
				TimestampU: uint32(ts % 1_000_000),
				CapLen:     capLen,
				WireLen:    wireLen,
				Data:       data,
				LinkType:   p.linkType,
			}, nil
		case 0x0000000a: // Decryption Secrets Block — drop on rewrite
			continue
		default:
			continue
		}
	}
}

type pcapngWriter struct {
	w            io.Writer
	closer       io.Closer
	owned        bool
	linkType     uint32
	bytesWritten uint64
}

func newPCAPNGWriter(f *os.File, owned bool, linkType uint32) (*pcapngWriter, error) {
	pw := &pcapngWriter{w: f, closer: f, owned: owned, linkType: linkType}
	shb := make([]byte, 28)
	binary.LittleEndian.PutUint32(shb[0:4], magicPCAPNG)
	binary.LittleEndian.PutUint32(shb[4:8], 28)
	binary.LittleEndian.PutUint32(shb[8:12], 0x1A2B3C4D)
	binary.LittleEndian.PutUint16(shb[12:14], 1)
	binary.LittleEndian.PutUint16(shb[14:16], 0)
	binary.LittleEndian.PutUint64(shb[16:24], 0xffffffffffffffff)
	binary.LittleEndian.PutUint32(shb[24:28], 28)
	n, err := f.Write(shb)
	pw.bytesWritten += uint64(n)
	if err != nil {
		return nil, err
	}
	// IDB without options: 20 bytes total.
	idb := make([]byte, 20)
	binary.LittleEndian.PutUint32(idb[0:4], 0x00000001)
	binary.LittleEndian.PutUint32(idb[4:8], 20)
	binary.LittleEndian.PutUint16(idb[8:10], uint16(linkType))
	binary.LittleEndian.PutUint16(idb[10:12], 0)
	binary.LittleEndian.PutUint32(idb[12:16], 0)
	binary.LittleEndian.PutUint32(idb[16:20], 20)
	n, err = f.Write(idb)
	pw.bytesWritten += uint64(n)
	return pw, err
}

func (p *pcapngWriter) BytesWritten() uint64 { return p.bytesWritten }

func (p *pcapngWriter) Write(pkt *Packet) error {
	if pkt.CapLen > uint32(len(pkt.Data)) {
		return fmt.Errorf("caplen %d exceeds data %d", pkt.CapLen, len(pkt.Data))
	}
	capLen := pkt.CapLen
	padded := (capLen + 3) &^ 3
	// type(4)+blen(4)+iface(4)+tsH(4)+tsL(4)+cap(4)+wire(4)+data(padded)+blen(4)
	blockLen := 32 + int(padded)
	buf := make([]byte, blockLen)
	binary.LittleEndian.PutUint32(buf[0:4], 0x00000006)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(blockLen))
	binary.LittleEndian.PutUint32(buf[8:12], 0)
	ts := uint64(pkt.TimestampS)*1_000_000 + uint64(pkt.TimestampU)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(ts>>32))
	binary.LittleEndian.PutUint32(buf[16:20], uint32(ts))
	binary.LittleEndian.PutUint32(buf[20:24], capLen)
	binary.LittleEndian.PutUint32(buf[24:28], pkt.WireLen)
	copy(buf[28:28+capLen], pkt.Data[:capLen])
	// padding already zero
	binary.LittleEndian.PutUint32(buf[blockLen-4:], uint32(blockLen))
	n, err := p.w.Write(buf)
	p.bytesWritten += uint64(n)
	return err
}

func (p *pcapngWriter) Close() error {
	if p.owned && p.closer != nil {
		return p.closer.Close()
	}
	return nil
}
