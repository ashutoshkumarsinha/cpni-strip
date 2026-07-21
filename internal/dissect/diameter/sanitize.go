package diameter

import (
	"bytes"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// SanitizeOptions controls Diameter message sanitization.
type SanitizeOptions struct {
	Profile  *config.DiameterProfile
	Action   transform.Action
	MaskChar byte
	Hasher   transform.Hasher
}

// SanitizeStats counts Diameter mutations.
type SanitizeStats struct {
	AVPsMasked        int
	AVPsStripped      int
	AuthVectorsZeroed int
	GroupedWalks      int
	LengthRewrote     bool
}

// SanitizeMessage sanitizes a complete Diameter message in buf[off:off+len].
// Returns a possibly new buffer (same length unless allow_length_change strip).
func SanitizeMessage(buf []byte, off int, opts SanitizeOptions) ([]byte, SanitizeStats, error) {
	var stats SanitizeStats
	if off < 0 || off >= len(buf) || !LooksLike(buf[off:]) {
		return buf, stats, nil
	}
	msg, err := ParseMessage(buf, off)
	if err != nil {
		return buf, stats, err
	}

	hop, end := msg.HopByHop, msg.EndToEnd
	mc := opts.MaskChar
	if mc == 0 {
		mc = 'X'
	}
	action := opts.Action
	if action == "" {
		action = transform.ActionMask
	}
	prof := opts.Profile
	allowLen := prof != nil && prof.AllowLengthChange
	if prof != nil {
		if prof.MaskChar != "" {
			mc = prof.MaskChar[0]
		}
		if action == transform.ActionMask && prof.Action != "" {
			action = transform.Action(prof.Action)
		}
	}

	out := append([]byte(nil), buf...)
	want := resolveWant(prof)
	eng := &transform.Engine{MaskChar: mc, Hasher: opts.Hasher}

	// Always zero auth vectors (CK/IK/SIP-Authorization) regardless of mode.
	zeroAuthVectors(out, msg.AVPs, &stats)

	fields := []transform.FieldRef{}
	collectFields(out, msg.AVPs, want, prof, &fields)
	// Remove auth vector fields from mask set (already zeroed).
	filtered := fields[:0]
	for _, f := range fields {
		if f.Kind == "diameter.auth_vector" {
			continue
		}
		filtered = append(filtered, f)
	}
	fields = filtered

	if action == transform.ActionStrip && allowLen {
		var rebuilt []byte
		rebuilt, stats.AVPsStripped, err = stripAVPsRebuild(out, off, msg, want, prof)
		if err != nil {
			return nil, stats, err
		}
		out = rebuilt
		stats.LengthRewrote = true
	} else {
		res, err := eng.Apply(out, fields, action)
		if err != nil {
			return nil, stats, err
		}
		stats.AVPsMasked = res.Fields
	}

	stats.GroupedWalks = countGrouped(msg.AVPs)

	if binaryU32(out[off+12:off+16]) != hop || binaryU32(out[off+16:off+20]) != end {
		putU32(out[off+12:off+16], hop)
		putU32(out[off+16:off+20], end)
	}

	return out, stats, nil
}

func zeroAuthVectors(buf []byte, avps []AVP, stats *SanitizeStats) {
	for _, a := range avps {
		if len(a.Children) > 0 {
			zeroAuthVectors(buf, a.Children, stats)
		}
		switch a.Code {
		case AVPConfidentialityKey, AVPIntegrityKey, AVPSIPAuthorization:
			for i := 0; i < a.DataLen; i++ {
				buf[a.DataOff+i] = 0
			}
			stats.AuthVectorsZeroed++
		}
	}
}

func countGrouped(avps []AVP) int {
	n := 0
	for _, a := range avps {
		if len(a.Children) > 0 {
			n++
			n += countGrouped(a.Children)
		}
	}
	return n
}

func binaryU32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func putU32(b []byte, v uint32) {
	b[0] = byte(v >> 24)
	b[1] = byte(v >> 16)
	b[2] = byte(v >> 8)
	b[3] = byte(v)
}

// stripAVPsRebuild rebuilds the message replacing identity AVP data with "anonymous".
func stripAVPsRebuild(buf []byte, off int, msg *Message, want map[uint32]struct{}, prof *config.DiameterProfile) ([]byte, int, error) {
	stripped := 0
	var avpBytes bytes.Buffer
	for _, a := range msg.AVPs {
		b, n, err := rebuildAVP(buf, a, want, prof)
		if err != nil {
			return nil, 0, err
		}
		stripped += n
		avpBytes.Write(b)
	}
	newLen := 20 + avpBytes.Len()
	out := make([]byte, off+newLen)
	copy(out, buf[:off])
	copy(out[off:off+20], buf[off:off+20])
	WriteMessageLength(out, off, newLen)
	copy(out[off+20:], avpBytes.Bytes())
	return out, stripped, nil
}

func rebuildAVP(buf []byte, a AVP, want map[uint32]struct{}, prof *config.DiameterProfile) ([]byte, int, error) {
	_, hit := want[a.Code]
	stripped := 0

	// Auth vectors: keep header, zero-length or empty data? Prefer keep length zeros already applied —
	// for strip rebuild, emit AVP with zero-length data where protocol allows; keep original for keys.
	if a.Code == AVPConfidentialityKey || a.Code == AVPIntegrityKey || a.Code == AVPSIPAuthorization {
		return copyAVPRaw(buf, a), 0, nil
	}

	if len(a.Children) > 0 {
		var body bytes.Buffer
		for _, c := range a.Children {
			cb, n, err := rebuildAVP(buf, c, want, prof)
			if err != nil {
				return nil, 0, err
			}
			stripped += n
			body.Write(cb)
		}
		headerLen := 8
		if a.Flags&FlagVendor != 0 {
			headerLen = 12
		}
		total := headerLen + body.Len()
		padded := PaddedAVPLength(total)
		out := make([]byte, padded)
		if a.Flags&FlagVendor != 0 {
			EncodeVendorAVPHeader(out, a.Code, a.VendorID, a.Flags, total)
		} else {
			EncodeAVPHeader(out, a.Code, a.Flags, total)
		}
		copy(out[headerLen:], body.Bytes())
		return out, stripped, nil
	}

	if hit && shouldStripIdentity(a.Code) {
		anon := []byte("anonymous")
		headerLen := 8
		if a.Flags&FlagVendor != 0 {
			headerLen = 12
		}
		total := headerLen + len(anon)
		padded := PaddedAVPLength(total)
		out := make([]byte, padded)
		if a.Flags&FlagVendor != 0 {
			EncodeVendorAVPHeader(out, a.Code, a.VendorID, a.Flags, total)
		} else {
			EncodeAVPHeader(out, a.Code, a.Flags, total)
		}
		copy(out[headerLen:], anon)
		return out, 1, nil
	}
	return copyAVPRaw(buf, a), stripped, nil
}

func shouldStripIdentity(code uint32) bool {
	switch code {
	case AVPUserName, AVPSubscriptionIdData, AVPPublicIdentity, AVPMSISDN,
		AVPCallingStationId, AVPCalledStationId,
		AVPWildcardedPublicID, AVPWildcardedIMPU:
		return true
	default:
		return false
	}
}

func copyAVPRaw(buf []byte, a AVP) []byte {
	out := make([]byte, a.PaddedLen)
	copy(out, buf[a.HeaderOff:a.HeaderOff+a.PaddedLen])
	return out
}
