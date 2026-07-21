package pcapio

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	blockIDB = 0x00000001
	blockNRB = 0x00000004
	blockEPB = 0x00000006
	blockDSB = 0x0000000a

	optEndofopt = 0
	optComment  = 1
)

type pcapngReader struct {
	r            io.Reader
	closer       io.Closer
	linkType     uint32
	snaplen      uint32
	bytesRead    uint64
	seq          uint64
	stats        CaptureStats
	scanComments bool
	idbSnaplen   uint32
}

func newPCAPNGReader(r io.Reader, closer io.Closer, owned bool, magic [4]byte, opts ReaderOptions) (*pcapngReader, error) {
	_ = owned
	_ = magic
	pr := &pcapngReader{r: r, closer: closer, bytesRead: 4, scanComments: opts.ScanComments, linkType: 1}
	restLen := make([]byte, 4)
	if _, err := io.ReadFull(r, restLen); err != nil {
		return nil, err
	}
	pr.bytesRead += 4
	blockLen := binary.LittleEndian.Uint32(restLen)
	if blockLen < 28 || blockLen > 1<<20 {
		return nil, fmt.Errorf("invalid pcapng SHB length %d", blockLen)
	}
	remaining := make([]byte, blockLen-8)
	if _, err := io.ReadFull(r, remaining); err != nil {
		return nil, err
	}
	pr.bytesRead += uint64(len(remaining))
	// Scan SHB options for comments.
	if opts.ScanComments && len(remaining) > 20 {
		// remaining = byte-order(4)+ver(4)+sectionlen(8)+options+trailing(4)
		pr.scanOptions(remaining[16 : len(remaining)-4])
	}
	return pr, nil
}

func (p *pcapngReader) Format() Format             { return FormatPCAPNG }
func (p *pcapngReader) LinkType() uint32           { return p.linkType }
func (p *pcapngReader) BytesRead() uint64          { return p.bytesRead }
func (p *pcapngReader) CaptureStats() CaptureStats { return p.stats }
func (p *pcapngReader) Snaplen() uint32            { return p.idbSnaplen }

func (p *pcapngReader) Close() error {
	if p.closer != nil {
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

		if len(body) < 4 {
			return nil, fmt.Errorf("pcapng block body too short")
		}
		trail := binary.LittleEndian.Uint32(body[len(body)-4:])
		if trail != blockLen {
			return nil, fmt.Errorf("pcapng trailing length mismatch: got %d want %d", trail, blockLen)
		}
		content := body[:len(body)-4]

		switch blockType {
		case blockIDB:
			if len(content) >= 4 {
				p.linkType = uint32(binary.LittleEndian.Uint16(content[0:2]))
			}
			if len(content) >= 8 {
				p.idbSnaplen = binary.LittleEndian.Uint32(content[4:8])
			}
			if p.scanComments && len(content) > 8 {
				p.scanOptions(content[8:])
			}
		case blockEPB:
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
			if p.scanComments && 20+padded < len(content) {
				p.scanOptions(content[20+padded:])
			}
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
		case blockDSB:
			p.stats.DSBDropped++
			continue
		case blockNRB:
			p.stats.NRBDropped++
			continue
		default:
			continue
		}
	}
}

func (p *pcapngReader) scanOptions(opts []byte) {
	off := 0
	for off+4 <= len(opts) {
		code := binary.LittleEndian.Uint16(opts[off : off+2])
		length := int(binary.LittleEndian.Uint16(opts[off+2 : off+4]))
		off += 4
		if code == optEndofopt {
			return
		}
		if off+length > len(opts) {
			return
		}
		val := opts[off : off+length]
		if code == optComment && p.scanComments {
			if ContainsCPNI(val) {
				_, n := RedactCPNIInText(val, 'X')
				if n > 0 {
					p.stats.CommentsRedacted += uint64(n)
				} else {
					p.stats.CommentsRedacted++
				}
			}
		}
		off += (length + 3) &^ 3
	}
}

type pcapngWriter struct {
	w            io.Writer
	closer       io.Closer
	linkType     uint32
	snaplen      uint32
	bytesWritten uint64
}

func newPCAPNGWriter(w io.Writer, closer io.Closer, linkType uint32, snaplen uint32) (*pcapngWriter, error) {
	pw := &pcapngWriter{w: w, closer: closer, linkType: linkType, snaplen: snaplen}
	shb := make([]byte, 28)
	binary.LittleEndian.PutUint32(shb[0:4], magicPCAPNG)
	binary.LittleEndian.PutUint32(shb[4:8], 28)
	binary.LittleEndian.PutUint32(shb[8:12], 0x1A2B3C4D)
	binary.LittleEndian.PutUint16(shb[12:14], 1)
	binary.LittleEndian.PutUint16(shb[14:16], 0)
	binary.LittleEndian.PutUint64(shb[16:24], 0xffffffffffffffff)
	binary.LittleEndian.PutUint32(shb[24:28], 28)
	n, err := w.Write(shb)
	pw.bytesWritten += uint64(n)
	if err != nil {
		return nil, err
	}
	idb := make([]byte, 20)
	binary.LittleEndian.PutUint32(idb[0:4], blockIDB)
	binary.LittleEndian.PutUint32(idb[4:8], 20)
	binary.LittleEndian.PutUint16(idb[8:10], uint16(linkType))
	binary.LittleEndian.PutUint16(idb[10:12], 0)
	binary.LittleEndian.PutUint32(idb[12:16], snaplen) // 0 = no limit
	binary.LittleEndian.PutUint32(idb[16:20], 20)
	n, err = w.Write(idb)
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
	blockLen := 32 + int(padded)
	buf := make([]byte, blockLen)
	binary.LittleEndian.PutUint32(buf[0:4], blockEPB)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(blockLen))
	binary.LittleEndian.PutUint32(buf[8:12], 0)
	ts := uint64(pkt.TimestampS)*1_000_000 + uint64(pkt.TimestampU)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(ts>>32))
	binary.LittleEndian.PutUint32(buf[16:20], uint32(ts))
	binary.LittleEndian.PutUint32(buf[20:24], capLen)
	binary.LittleEndian.PutUint32(buf[24:28], pkt.WireLen)
	copy(buf[28:28+capLen], pkt.Data[:capLen])
	binary.LittleEndian.PutUint32(buf[blockLen-4:], uint32(blockLen))
	n, err := p.w.Write(buf)
	p.bytesWritten += uint64(n)
	return err
}

func (p *pcapngWriter) Close() error {
	if p.closer != nil {
		return p.closer.Close()
	}
	return nil
}

// CountBlocksOfType counts PCAPNG blocks of the given type in a (possibly compressed) file.
func CountBlocksOfType(path string, want uint32) (int, error) {
	r, closer, _, err := openMaybeCompressed(path)
	if err != nil {
		return 0, err
	}
	defer closer.Close()

	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		return 0, err
	}
	if binary.LittleEndian.Uint32(magic[:]) != magicPCAPNG {
		return 0, fmt.Errorf("not pcapng")
	}
	restLen := make([]byte, 4)
	if _, err := io.ReadFull(r, restLen); err != nil {
		return 0, err
	}
	blockLen := binary.LittleEndian.Uint32(restLen)
	rest := make([]byte, blockLen-8)
	if _, err := io.ReadFull(r, rest); err != nil {
		return 0, err
	}
	n := 0
	for {
		hdr := make([]byte, 8)
		if _, err := io.ReadFull(r, hdr); err != nil {
			if err == io.EOF {
				return n, nil
			}
			return n, err
		}
		bt := binary.LittleEndian.Uint32(hdr[0:4])
		bl := binary.LittleEndian.Uint32(hdr[4:8])
		if bl < 8 {
			return n, fmt.Errorf("bad block length")
		}
		body := make([]byte, bl-8)
		if _, err := io.ReadFull(r, body); err != nil {
			return n, err
		}
		if bt == want {
			n++
		}
	}
}
