package diameter

import (
	"encoding/binary"
	"fmt"
)

// Flag bits in the AVP Flags octet.
const (
	FlagVendor    = 0x80
	FlagMandatory = 0x40
	FlagProtected = 0x20
)

// AVP is a decoded Attribute-Value Pair (possibly Grouped).
type AVP struct {
	Code     uint32
	Flags    byte
	VendorID uint32 // valid when FlagVendor set
	// HeaderOff is absolute offset of the AVP header in the message buffer.
	HeaderOff int
	// DataOff/DataLen locate the value (excluding padding).
	DataOff int
	DataLen int
	// TotalLen is the unpadded AVP length from the header (code+flags+len[+vendor]+data).
	TotalLen int
	// PaddedLen is TotalLen rounded up to 4.
	PaddedLen int
	Children  []AVP // populated for Grouped AVPs
}

// Message is a decoded Diameter message.
type Message struct {
	Version     byte
	Length      int
	Flags       byte
	CommandCode uint32
	AppID       uint32
	HopByHop    uint32
	EndToEnd    uint32
	HeaderOff   int // usually 0 when buffer is the message
	AVPs        []AVP
}

// ParseMessage decodes a Diameter message from buf[off:].
func ParseMessage(buf []byte, off int) (*Message, error) {
	if off+20 > len(buf) {
		return nil, fmt.Errorf("diameter: truncated header")
	}
	if buf[off] != 1 {
		return nil, fmt.Errorf("diameter: bad version %d", buf[off])
	}
	msgLen := int(buf[off+1])<<16 | int(buf[off+2])<<8 | int(buf[off+3])
	if msgLen < 20 || off+msgLen > len(buf) {
		return nil, fmt.Errorf("diameter: invalid length %d", msgLen)
	}
	m := &Message{
		Version:     buf[off],
		Length:      msgLen,
		Flags:       buf[off+4],
		CommandCode: uint32(buf[off+5])<<16 | uint32(buf[off+6])<<8 | uint32(buf[off+7]),
		AppID:       binary.BigEndian.Uint32(buf[off+8 : off+12]),
		HopByHop:    binary.BigEndian.Uint32(buf[off+12 : off+16]),
		EndToEnd:    binary.BigEndian.Uint32(buf[off+16 : off+20]),
		HeaderOff:   off,
	}
	avps, err := ParseAVPs(buf, off+20, off+msgLen, true)
	if err != nil {
		return nil, err
	}
	m.AVPs = avps
	return m, nil
}

// ParseAVPs decodes a sequence of AVPs in [start,end).
// If recurseGrouped is true, known/all Grouped AVPs get Children populated.
func ParseAVPs(buf []byte, start, end int, recurseGrouped bool) ([]AVP, error) {
	var out []AVP
	off := start
	for off+8 <= end {
		code := binary.BigEndian.Uint32(buf[off : off+4])
		flags := buf[off+4]
		avpLen := int(buf[off+5])<<16 | int(buf[off+6])<<8 | int(buf[off+7])
		if avpLen < 8 {
			return nil, fmt.Errorf("diameter: AVP %d length %d too small", code, avpLen)
		}
		padded := (avpLen + 3) &^ 3
		if off+padded > end {
			return nil, fmt.Errorf("diameter: AVP %d extends past buffer", code)
		}
		headerLen := 8
		var vendor uint32
		if flags&FlagVendor != 0 {
			if avpLen < 12 {
				return nil, fmt.Errorf("diameter: vendor AVP %d too short", code)
			}
			headerLen = 12
			vendor = binary.BigEndian.Uint32(buf[off+8 : off+12])
		}
		dataOff := off + headerLen
		dataLen := avpLen - headerLen
		avp := AVP{
			Code:      code,
			Flags:     flags,
			VendorID:  vendor,
			HeaderOff: off,
			DataOff:   dataOff,
			DataLen:   dataLen,
			TotalLen:  avpLen,
			PaddedLen: padded,
		}
		if recurseGrouped && isGrouped(code) && dataLen >= 8 {
			kids, err := ParseAVPs(buf, dataOff, dataOff+dataLen, true)
			if err != nil {
				return nil, err
			}
			avp.Children = kids
		}
		out = append(out, avp)
		off += padded
	}
	if off != end {
		// Trailing padding inside a grouped value is OK if within parent dataLen;
		// at top level, leftover bytes under 4 may be padding noise — tolerate <4.
		if end-off >= 4 {
			return nil, fmt.Errorf("diameter: %d trailing bytes after AVPs", end-off)
		}
	}
	return out, nil
}

func isGrouped(code uint32) bool {
	switch code {
	case AVPSubscriptionId, AVPUserIdentity, AVPSIPAuthDataItem,
		AVPSubscriptionData, AVPTerminalInformation:
		return true
	default:
		return false
	}
}

// WriteMessageLength sets the 24-bit message length field.
func WriteMessageLength(buf []byte, off, length int) {
	buf[off+1] = byte(length >> 16)
	buf[off+2] = byte(length >> 8)
	buf[off+3] = byte(length)
}

// WriteAVPLength sets the 24-bit AVP length at headerOff.
func WriteAVPLength(buf []byte, headerOff, length int) {
	buf[headerOff+5] = byte(length >> 16)
	buf[headerOff+6] = byte(length >> 8)
	buf[headerOff+7] = byte(length)
}

// PaddedAVPLength returns length rounded up to 4.
func PaddedAVPLength(n int) int {
	return (n + 3) &^ 3
}

// EncodeAVPHeader writes a non-vendor AVP header of totalLen (including header+data, not padding).
func EncodeAVPHeader(dst []byte, code uint32, flags byte, totalLen int) {
	binary.BigEndian.PutUint32(dst[0:4], code)
	dst[4] = flags
	dst[5] = byte(totalLen >> 16)
	dst[6] = byte(totalLen >> 8)
	dst[7] = byte(totalLen)
}

// EncodeVendorAVPHeader writes a vendor AVP header.
func EncodeVendorAVPHeader(dst []byte, code, vendor uint32, flags byte, totalLen int) {
	binary.BigEndian.PutUint32(dst[0:4], code)
	dst[4] = flags | FlagVendor
	dst[5] = byte(totalLen >> 16)
	dst[6] = byte(totalLen >> 8)
	dst[7] = byte(totalLen)
	binary.BigEndian.PutUint32(dst[8:12], vendor)
}

// MessageLengthOK reports whether declared length equals header + padded AVP sum.
func MessageLengthOK(buf []byte, off int) bool {
	m, err := ParseMessage(buf, off)
	if err != nil {
		return false
	}
	sum := 20
	for _, a := range m.AVPs {
		sum += a.PaddedLen
	}
	return sum == m.Length
}
