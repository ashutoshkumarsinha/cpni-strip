package layers

import (
	"encoding/binary"
)

// Link type constants (libpcap).
const (
	LinkEthernet  = 1
	LinkRaw       = 101
	LinkLinuxSLL  = 113
	LinkLinuxSLL2 = 276
	LinkLoopback  = 0
)

// Proto IDs for upper layers.
const (
	ProtoIPv4 = 0x0800
	ProtoIPv6 = 0x86DD
	ProtoVLAN = 0x8100
	ProtoUDP  = 17
	ProtoTCP  = 6
	ProtoSCTP = 132
)

// Frame is a lightly parsed packet with offsets into the original buffer.
type Frame struct {
	LinkType uint32
	L3Offset int
	L3Proto  uint16
	L4Offset int
	L4Proto  byte
	Payload  int // offset of L4 payload (SIP/Diameter/RTP)
	SrcIP    []byte
	DstIP    []byte
	SrcPort  uint16
	DstPort  uint16
}

// Parse walks L2–L4 and returns offsets. Returns ok=false if incomplete.
func Parse(data []byte, linkType uint32) (Frame, bool) {
	var f Frame
	f.LinkType = linkType
	off := 0

	switch linkType {
	case LinkEthernet:
		if len(data) < 14 {
			return f, false
		}
		ethertype := binary.BigEndian.Uint16(data[12:14])
		off = 14
		for ethertype == ProtoVLAN || ethertype == 0x88a8 {
			if len(data) < off+4 {
				return f, false
			}
			ethertype = binary.BigEndian.Uint16(data[off+2 : off+4])
			off += 4
		}
		f.L3Proto = ethertype
		f.L3Offset = off
	case LinkLinuxSLL:
		// 16-byte cooked header; protocol at offset 14
		if len(data) < 16 {
			return f, false
		}
		f.L3Proto = binary.BigEndian.Uint16(data[14:16])
		f.L3Offset = 16
		off = 16
	case LinkLinuxSLL2:
		// 20-byte SLL2; protocol at offset 0
		if len(data) < 20 {
			return f, false
		}
		f.L3Proto = binary.BigEndian.Uint16(data[0:2])
		f.L3Offset = 20
		off = 20
	case LinkRaw:
		f.L3Offset = 0
		if len(data) > 0 && data[0]>>4 == 4 {
			f.L3Proto = ProtoIPv4
		} else if len(data) > 0 && data[0]>>4 == 6 {
			f.L3Proto = ProtoIPv6
		}
	case LinkLoopback:
		if len(data) < 4 {
			return f, false
		}
		family := binary.LittleEndian.Uint32(data[0:4])
		off = 4
		f.L3Offset = off
		if family == 2 {
			f.L3Proto = ProtoIPv4
		} else {
			f.L3Proto = ProtoIPv6
		}
	default:
		if len(data) < 14 {
			return f, false
		}
		f.L3Proto = binary.BigEndian.Uint16(data[12:14])
		f.L3Offset = 14
		off = 14
	}

	switch f.L3Proto {
	case ProtoIPv4:
		if !parseIPv4(data, &f) {
			return f, false
		}
	case ProtoIPv6:
		if !parseIPv6(data, &f) {
			return f, false
		}
	default:
		return f, true // L2 only
	}
	return f, true
}

func parseIPv4(data []byte, f *Frame) bool {
	off := f.L3Offset
	if len(data) < off+20 {
		return false
	}
	ihl := int(data[off]&0x0F) * 4
	if ihl < 20 || len(data) < off+ihl {
		return false
	}
	f.L4Proto = data[off+9]
	f.SrcIP = data[off+12 : off+16]
	f.DstIP = data[off+16 : off+20]
	f.L4Offset = off + ihl
	return parseL4(data, f)
}

func parseIPv6(data []byte, f *Frame) bool {
	off := f.L3Offset
	if len(data) < off+40 {
		return false
	}
	f.L4Proto = data[off+6]
	f.SrcIP = data[off+8 : off+24]
	f.DstIP = data[off+24 : off+40]
	f.L4Offset = off + 40
	// TODO: extension header walk
	return parseL4(data, f)
}

func parseL4(data []byte, f *Frame) bool {
	off := f.L4Offset
	switch f.L4Proto {
	case ProtoUDP:
		if len(data) < off+8 {
			return false
		}
		f.SrcPort = binary.BigEndian.Uint16(data[off : off+2])
		f.DstPort = binary.BigEndian.Uint16(data[off+2 : off+4])
		f.Payload = off + 8
	case ProtoTCP:
		if len(data) < off+20 {
			return false
		}
		f.SrcPort = binary.BigEndian.Uint16(data[off : off+2])
		f.DstPort = binary.BigEndian.Uint16(data[off+2 : off+4])
		dataOff := int(data[off+12]>>4) * 4
		if dataOff < 20 {
			dataOff = 20
		}
		f.Payload = off + dataOff
	case ProtoSCTP:
		if len(data) < off+12 {
			return false
		}
		f.SrcPort = binary.BigEndian.Uint16(data[off : off+2])
		f.DstPort = binary.BigEndian.Uint16(data[off+2 : off+4])
		// Walk chunks for first DATA (type 0) user payload.
		f.Payload = sctpDataPayload(data, off)
	default:
		f.Payload = off
	}
	return true
}

func sctpDataPayload(data []byte, sctpOff int) int {
	off := sctpOff + 12
	for off+4 <= len(data) {
		ctype := data[off]
		clen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		if clen < 4 {
			break
		}
		padded := (clen + 3) &^ 3
		if off+padded > len(data) {
			break
		}
		if ctype == 0 && clen >= 16 {
			// DATA chunk: type(1)+flags(1)+len(2)+TSN(4)+stream(2)+seq(2)+PPI(4)+user
			return off + 16
		}
		off += padded
	}
	return sctpOff + 12
}
