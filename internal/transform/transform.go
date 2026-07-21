package transform

import (
	"github.com/deeproot/cpni-strip/internal/config"
)

// Encoding describes how field bytes are interpreted.
type Encoding int

const (
	EncodingRaw Encoding = iota
	EncodingUTF8
	EncodingBCD
	EncodingTBCD
	EncodingSIPURI
)

// FieldRef locates a CPNI field within a packet for protocol-agnostic mutation.
type FieldRef struct {
	PacketID uint64
	Layer    string
	Offset   int
	Len      int
	Encoding Encoding
	// Kind is a stable label for metrics (e.g. "sip.userinfo", "diameter.avp.444").
	Kind string
}

// Action is the per-field transform to apply.
type Action string

const (
	ActionStrip Action = "strip"
	ActionMask  Action = "mask"
	ActionHash  Action = "hash"
)

// Result summarizes mutations applied to one packet.
type Result struct {
	Transformed bool
	Fields      int
	BytesDelta  int // negative when truncated
	Kinds       map[string]int
}

// Engine applies strip/mask/hash to FieldRefs on a mutable packet buffer.
type Engine struct {
	Mode     config.Mode
	MaskChar byte
	Hasher   Hasher
	// PreserveDomain keeps SIP/NAI host parts when rewriting URIs.
	PreserveDomain bool
	NormalizeE164  bool
}

// Hasher produces deterministic digests for hash mode.
type Hasher interface {
	// Digest returns a byte slice suitable for writing into a field of length wantLen.
	Digest(preimage []byte, wantLen int, encoding Encoding) ([]byte, error)
}

// Apply mutates buf in place for each field. Fields must be ordered by descending
// offset when length-changing strip is used, so later offsets stay valid.
func (e *Engine) Apply(buf []byte, fields []FieldRef, action Action) (Result, error) {
	res := Result{Kinds: map[string]int{}}
	if action == "" {
		action = Action(e.Mode)
	}
	mc := e.MaskChar
	if mc == 0 {
		mc = 'X'
	}

	for _, f := range fields {
		if f.Offset < 0 || f.Len < 0 || f.Offset+f.Len > len(buf) {
			continue
		}
		slice := buf[f.Offset : f.Offset+f.Len]
		switch action {
		case ActionMask:
			maskInPlace(slice, f.Encoding, mc)
		case ActionHash:
			if e.Hasher == nil {
				maskInPlace(slice, f.Encoding, mc)
				break
			}
			dig, err := e.Hasher.Digest(append([]byte(nil), slice...), f.Len, f.Encoding)
			if err != nil {
				return res, err
			}
			copy(slice, dig)
		case ActionStrip:
			// Length-preserving strip for scaffold: overwrite with anonymous filler.
			// Real SIP/Diameter strip with memmove lands in protocol helpers.
			fillAnonymous(slice, f.Encoding, mc)
		}
		res.Transformed = true
		res.Fields++
		res.Kinds[f.Kind]++
	}
	return res, nil
}

func maskInPlace(b []byte, enc Encoding, mc byte) {
	switch enc {
	case EncodingBCD, EncodingTBCD:
		for i := range b {
			// Keep filler nibbles 0xF where present; otherwise set both nibbles to 0xF.
			hi := b[i] >> 4
			lo := b[i] & 0x0F
			if hi != 0x0F {
				hi = 0x0F
			}
			if lo != 0x0F {
				lo = 0x0F
			}
			b[i] = hi<<4 | lo
		}
	default:
		for i := range b {
			if b[i] == '@' || b[i] == ';' || b[i] == '>' || b[i] == '<' {
				continue // preserve URI structural markers when masking raw slices
			}
			if isIdentityOctet(b[i]) {
				b[i] = mc
			}
		}
	}
}

func fillAnonymous(b []byte, enc Encoding, mc byte) {
	if enc == EncodingBCD || enc == EncodingTBCD {
		maskInPlace(b, enc, mc)
		return
	}
	anon := []byte("anonymous")
	for i := range b {
		if i < len(anon) {
			b[i] = anon[i]
		} else {
			b[i] = ' '
		}
	}
}

func isIdentityOctet(c byte) bool {
	return (c >= '0' && c <= '9') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		c == '+' || c == '-' || c == '_' || c == '.'
}
