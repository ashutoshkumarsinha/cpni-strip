package isup

import (
	"encoding/binary"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// Parameter codes (Q.763).
const (
	ParamCalledPartyNumber    = 0x04
	ParamCallingPartyNumber   = 0x0A
	ParamRedirectingNumber    = 0x0B
	ParamOriginalCalledNumber = 0x28
	ParamLocationNumber       = 0x3F
	ParamGenericNumber        = 0xC0
)

// Message types.
const (
	MsgIAM = 0x01
)

// SanitizeOptions controls ISUP parameter sanitization.
type SanitizeOptions struct {
	Profile  *config.ISUPProfile
	Action   transform.Action
	MaskChar byte
	Hasher   transform.Hasher
}

// SanitizeStats counts ISUP mutations.
type SanitizeStats struct {
	ParamsMasked int
}

// LooksLike reports a plausible ISUP IAM with valid called-party pointer.
func LooksLike(b []byte) bool {
	if len(b) < 10 {
		return false
	}
	if b[2] != MsgIAM {
		return false
	}
	ptrCalled := int(b[8])
	if ptrCalled == 0 {
		return false
	}
	calledOff := 8 + 1 + ptrCalled
	if calledOff >= len(b) {
		return false
	}
	return true
}

// ExtractFromM3UA returns the ISUP user-protocol data from an M3UA DATA message.
func ExtractFromM3UA(b []byte) ([]byte, int, bool) {
	if len(b) < 8 {
		return nil, 0, false
	}
	if b[0] != 1 {
		return nil, 0, false
	}
	class, typ := b[2], b[3]
	if class != 1 || typ != 1 {
		return nil, 0, false
	}
	mlen := int(binary.BigEndian.Uint32(b[4:8]))
	if mlen < 8 || mlen > len(b) {
		mlen = len(b)
	}
	off := 8
	for off+4 <= mlen {
		tag := binary.BigEndian.Uint16(b[off : off+2])
		l := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
		if l < 4 || off+l > mlen {
			break
		}
		if tag == 0x0210 && l >= 16 {
			dataOff := off + 4 + 12
			dataLen := l - 4 - 12
			if dataLen > 0 && dataOff+dataLen <= len(b) {
				return b[dataOff : dataOff+dataLen], dataOff, true
			}
		}
		padded := (l + 3) &^ 3
		off += padded
	}
	return nil, 0, false
}

// SanitizeMessage masks party-number digit fields in an ISUP message (in place).
func SanitizeMessage(buf []byte, opts SanitizeOptions) (SanitizeStats, error) {
	var stats SanitizeStats
	if !LooksLike(buf) {
		return stats, nil
	}
	want := wantParams(opts.Profile)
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
	if buf[2] == MsgIAM {
		fields = iamFields(buf, want)
	}
	if len(fields) == 0 {
		return stats, nil
	}
	res, err := eng.Apply(buf, fields, action)
	if err != nil {
		return stats, err
	}
	stats.ParamsMasked = res.Fields
	return stats, nil
}

func wantParams(prof *config.ISUPProfile) map[byte]bool {
	m := map[byte]bool{
		ParamCalledPartyNumber:    true,
		ParamCallingPartyNumber:   true,
		ParamRedirectingNumber:    true,
		ParamOriginalCalledNumber: true,
		ParamLocationNumber:       true,
		ParamGenericNumber:        true,
	}
	if prof == nil || len(prof.ParameterCodes) == 0 {
		return m
	}
	out := make(map[byte]bool, len(prof.ParameterCodes))
	for _, c := range prof.ParameterCodes {
		out[byte(c)] = true
	}
	return out
}

func iamFields(b []byte, want map[byte]bool) []transform.FieldRef {
	// IAM: CIC(2) Type(1) Fixed(5) = 8 bytes, then pointers.
	if len(b) < 10 {
		return nil
	}
	ptrCalledIdx := 8
	ptrOptIdx := 9
	ptrCalled := int(b[ptrCalledIdx])
	ptrOptional := int(b[ptrOptIdx])
	var fields []transform.FieldRef

	if want[ParamCalledPartyNumber] && ptrCalled > 0 {
		calledOff := ptrCalledIdx + 1 + ptrCalled
		if calledOff < len(b) {
			l := int(b[calledOff])
			fields = append(fields, digitsFromPartyContent(b, calledOff+1, l, "isup.called_party")...)
		}
	}
	if ptrOptional > 0 {
		optOff := ptrOptIdx + 1 + ptrOptional
		fields = append(fields, walkOptional(b, optOff, want)...)
	}
	return fields
}

func walkOptional(b []byte, off int, want map[byte]bool) []transform.FieldRef {
	var fields []transform.FieldRef
	for off < len(b) {
		if b[off] == 0 {
			break
		}
		name := b[off]
		if off+1 >= len(b) {
			break
		}
		l := int(b[off+1])
		dataOff := off + 2
		if dataOff+l > len(b) {
			break
		}
		if want[name] {
			fields = append(fields, digitsFromPartyContent(b, dataOff, l, paramKind(name))...)
		}
		off = dataOff + l
	}
	return fields
}

func digitsFromPartyContent(b []byte, contentOff, contentLen int, kind string) []transform.FieldRef {
	if contentOff < 0 || contentLen < 2 || contentOff+contentLen > len(b) {
		return nil
	}
	digOff := contentOff + 2
	digLen := contentLen - 2
	if digLen <= 0 {
		return nil
	}
	return []transform.FieldRef{{
		Layer:    "isup",
		Offset:   digOff,
		Len:      digLen,
		Encoding: transform.EncodingBCD,
		Kind:     kind,
	}}
}

func paramKind(code byte) string {
	switch code {
	case ParamCalledPartyNumber:
		return "isup.called_party"
	case ParamCallingPartyNumber:
		return "isup.calling_party"
	case ParamRedirectingNumber:
		return "isup.redirecting"
	case ParamOriginalCalledNumber:
		return "isup.original_called"
	case ParamLocationNumber:
		return "isup.location"
	case ParamGenericNumber:
		return "isup.generic_number"
	default:
		return "isup.param"
	}
}
