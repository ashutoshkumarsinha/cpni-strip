package gtp

import (
	"encoding/binary"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// GTPv2 IE types (3GPP TS 29.274).
const (
	IEv2IMSI   = 1
	IEv2MEI    = 75
	IEv2MSISDN = 76
	IEv2FTEID  = 87
)

// GTPv1 IE types (3GPP TS 29.060).
const (
	IEv1IMSI   = 2
	IEv1MSISDN = 86
	IEv1IMEI   = 154
)

// SanitizeOptions controls GTP IE sanitization.
type SanitizeOptions struct {
	Profile  *config.GTPProfile
	Action   transform.Action
	MaskChar byte
	Hasher   transform.Hasher
}

// SanitizeStats counts GTP mutations.
type SanitizeStats struct {
	IEsMasked  int
	TEIDIntact bool
	HeaderTEID uint32
}

// IsPort reports GTP-C / GTP-U ports.
func IsPort(p uint16) bool {
	return p == 2123 || p == 2152
}

// LooksLike reports a plausible GTPv1 or GTPv2 header.
func LooksLike(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	ver := b[0] >> 5
	return ver == 1 || ver == 2
}

// SanitizeMessage sanitizes IMSI/MSISDN/IMEI IEs; TEIDs are left unchanged.
func SanitizeMessage(buf []byte, opts SanitizeOptions) (SanitizeStats, error) {
	var stats SanitizeStats
	if !LooksLike(buf) {
		return stats, nil
	}
	ver := buf[0] >> 5
	mc := opts.MaskChar
	if mc == 0 {
		mc = 'X'
	}
	action := opts.Action
	if action == "" {
		action = transform.ActionMask
	}
	if opts.Profile != nil && opts.Profile.Action != "" && action == transform.ActionMask {
		action = transform.Action(opts.Profile.Action)
	}
	eng := &transform.Engine{MaskChar: mc, Hasher: opts.Hasher}
	want := wantIEs(opts.Profile)

	var fields []transform.FieldRef
	switch ver {
	case 2:
		teid, ies, ok := parseGTPv2(buf)
		if !ok {
			return stats, nil
		}
		stats.HeaderTEID = teid
		stats.TEIDIntact = true
		for _, ie := range ies {
			if !want[ie.Type] {
				continue
			}
			if ie.Type == IEv2FTEID {
				continue // never touch F-TEID
			}
			fields = append(fields, transform.FieldRef{
				Layer:    "gtp",
				Offset:   ie.DataOff,
				Len:      ie.DataLen,
				Encoding: transform.EncodingTBCD,
				Kind:     ieKind(ie.Type),
			})
		}
	case 1:
		teid, ies, ok := parseGTPv1(buf)
		if !ok {
			return stats, nil
		}
		stats.HeaderTEID = teid
		stats.TEIDIntact = true
		for _, ie := range ies {
			if !want[ie.Type] {
				continue
			}
			fields = append(fields, transform.FieldRef{
				Layer:    "gtp",
				Offset:   ie.DataOff,
				Len:      ie.DataLen,
				Encoding: transform.EncodingTBCD,
				Kind:     ieKind(ie.Type),
			})
		}
	}

	if len(fields) == 0 {
		return stats, nil
	}
	// Snapshot TEID bytes before mutate (header + any F-TEID).
	teidSnap := snapshotTEIDs(buf)
	res, err := eng.Apply(buf, fields, action)
	if err != nil {
		return stats, err
	}
	stats.IEsMasked = res.Fields
	stats.TEIDIntact = teidSnap == snapshotTEIDs(buf)
	return stats, nil
}

type ie struct {
	Type    byte
	DataOff int
	DataLen int
}

func parseGTPv2(b []byte) (teid uint32, ies []ie, ok bool) {
	if len(b) < 4 {
		return 0, nil, false
	}
	tFlag := (b[0] >> 3) & 1
	msgLen := int(binary.BigEndian.Uint16(b[2:4]))
	hdr := 4
	if tFlag == 1 {
		if len(b) < 12 {
			return 0, nil, false
		}
		teid = binary.BigEndian.Uint32(b[4:8])
		hdr = 12
	} else {
		if len(b) < 8 {
			return 0, nil, false
		}
		hdr = 8
	}
	end := hdr + msgLen
	if tFlag == 1 {
		// msgLen excludes the first 4 octets of the header (flags..length).
		end = 4 + msgLen
	} else {
		end = 4 + msgLen
	}
	if end > len(b) {
		end = len(b)
	}
	off := hdr
	for off+4 <= end {
		t := b[off]
		l := int(binary.BigEndian.Uint16(b[off+1 : off+3]))
		// instance at off+3
		dataOff := off + 4
		if dataOff+l > end {
			break
		}
		ies = append(ies, ie{Type: t, DataOff: dataOff, DataLen: l})
		off = dataOff + l
	}
	return teid, ies, true
}

func parseGTPv1(b []byte) (teid uint32, ies []ie, ok bool) {
	if len(b) < 8 {
		return 0, nil, false
	}
	flags := b[0]
	teid = binary.BigEndian.Uint32(b[4:8])
	hdr := 8
	if flags&0x07 != 0 { // E/S/PN
		if len(b) < 12 {
			return teid, nil, true
		}
		hdr = 12
		if flags&0x04 != 0 { // extension headers
			off := 11
			for off < len(b) {
				extLen := int(b[off])
				if extLen == 0 {
					break
				}
				next := off + extLen*4
				if next >= len(b) {
					break
				}
				off = next
				if b[off-1] == 0 {
					hdr = off
					break
				}
			}
		}
	}
	msgLen := int(binary.BigEndian.Uint16(b[2:4]))
	end := 8 + msgLen // length is of payload after TEID (and optional seq)
	if end > len(b) {
		end = len(b)
	}
	off := hdr
	for off < end {
		t := b[off]
		if t&0x80 != 0 {
			// TV type: type with high bit, fixed length from type
			off++
			continue
		}
		// TLV
		if off+2 > end {
			break
		}
		l := int(b[off+1])
		if t < 128 {
			// Long format: length is 2 bytes for some IEs — GTPv1 uses 1-byte length for most TLV
		}
		dataOff := off + 2
		// Special: some IEs have 2-byte length when type indicates
		if isGTPv1LongIE(t) {
			if off+3 > end {
				break
			}
			l = int(binary.BigEndian.Uint16(b[off+1 : off+3]))
			dataOff = off + 3
		}
		if dataOff+l > end {
			break
		}
		ies = append(ies, ie{Type: t, DataOff: dataOff, DataLen: l})
		off = dataOff + l
	}
	return teid, ies, true
}

func isGTPv1LongIE(t byte) bool {
	switch t {
	case IEv1MSISDN, IEv1IMEI, 127: // extension-like
		return false
	default:
		return false
	}
}

func wantIEs(prof *config.GTPProfile) map[byte]bool {
	m := map[byte]bool{
		IEv2IMSI: true, IEv2MSISDN: true, IEv2MEI: true,
		IEv1IMSI: true, IEv1MSISDN: true, IEv1IMEI: true,
	}
	if prof == nil || len(prof.IETypes) == 0 {
		return m
	}
	out := make(map[byte]bool)
	for _, name := range prof.IETypes {
		switch name {
		case "imsi":
			out[IEv2IMSI] = true
			out[IEv1IMSI] = true
		case "msisdn":
			out[IEv2MSISDN] = true
			out[IEv1MSISDN] = true
		case "imei", "mei":
			out[IEv2MEI] = true
			out[IEv1IMEI] = true
		}
	}
	if len(out) == 0 {
		return m
	}
	return out
}

func ieKind(t byte) string {
	switch t {
	case IEv2IMSI, IEv1IMSI:
		return "gtp.imsi"
	case IEv2MSISDN, IEv1MSISDN:
		return "gtp.msisdn"
	case IEv2MEI, IEv1IMEI:
		return "gtp.imei"
	default:
		return "gtp.ie"
	}
}

func snapshotTEIDs(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	ver := b[0] >> 5
	var s []byte
	if ver == 2 && (b[0]>>3)&1 == 1 && len(b) >= 8 {
		s = append(s, b[4:8]...)
	}
	if ver == 1 {
		s = append(s, b[4:8]...)
	}
	// Also include F-TEID TEID fields (bytes 1..4 of IE value after flags).
	if ver == 2 {
		_, ies, ok := parseGTPv2(b)
		if ok {
			for _, ie := range ies {
				if ie.Type == IEv2FTEID && ie.DataLen >= 5 {
					s = append(s, b[ie.DataOff+1:ie.DataOff+5]...)
				}
			}
		}
	}
	return string(s)
}
