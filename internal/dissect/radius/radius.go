package radius

import (
	"encoding/binary"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// Well-known attribute types (RFC 2865).
const (
	AttrUserName         = 1
	AttrCalledStationID  = 30
	AttrCallingStationID = 31
	AttrNASIdentifier    = 32
	AttrMessageAuth      = 80
)

// SanitizeOptions controls RADIUS attribute sanitization.
type SanitizeOptions struct {
	Profile  *config.RADIUSProfile
	Action   transform.Action
	MaskChar byte
	Hasher   transform.Hasher
}

// SanitizeStats counts RADIUS mutations.
type SanitizeStats struct {
	AttrsMasked int
}

// LooksLike reports a plausible RADIUS packet (code ≠ 0, length consistent).
func LooksLike(b []byte) bool {
	if len(b) < 20 {
		return false
	}
	if b[0] == 0 {
		return false
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	return n >= 20 && n <= len(b)
}

// IsPort reports RADIUS auth/acct ports.
func IsPort(p uint16) bool {
	return p == 1812 || p == 1813 || p == 1645 || p == 1646
}

// SanitizeMessage masks/hashes/strips configured attributes in place (length-preserving).
func SanitizeMessage(buf []byte, opts SanitizeOptions) (SanitizeStats, error) {
	var stats SanitizeStats
	if !LooksLike(buf) {
		return stats, nil
	}
	msgLen := int(binary.BigEndian.Uint16(buf[2:4]))
	if msgLen > len(buf) {
		msgLen = len(buf)
	}
	want := wantAttrs(opts.Profile)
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

	var fields []transform.FieldRef
	off := 20
	for off+2 <= msgLen {
		atype := buf[off]
		alen := int(buf[off+1])
		if alen < 2 || off+alen > msgLen {
			break
		}
		if want[atype] {
			fields = append(fields, transform.FieldRef{
				Layer:    "radius",
				Offset:   off + 2,
				Len:      alen - 2,
				Encoding: transform.EncodingUTF8,
				Kind:     attrKind(atype),
			})
		}
		off += alen
	}
	if len(fields) == 0 {
		return stats, nil
	}
	res, err := eng.Apply(buf, fields, action)
	if err != nil {
		return stats, err
	}
	stats.AttrsMasked = res.Fields
	return stats, nil
}

func wantAttrs(prof *config.RADIUSProfile) map[byte]bool {
	m := map[byte]bool{
		AttrUserName:         true,
		AttrCalledStationID:  true,
		AttrCallingStationID: true,
	}
	if prof == nil || len(prof.Attributes) == 0 {
		return m
	}
	out := make(map[byte]bool, len(prof.Attributes))
	for _, a := range prof.Attributes {
		out[byte(a)] = true
	}
	return out
}

func attrKind(t byte) string {
	switch t {
	case AttrUserName:
		return "radius.user_name"
	case AttrCalledStationID:
		return "radius.called_station_id"
	case AttrCallingStationID:
		return "radius.calling_station_id"
	case AttrNASIdentifier:
		return "radius.nas_identifier"
	default:
		return "radius.attr"
	}
}
