package transform

import (
	"bytes"
)

// NormalizeE164 extracts digits for phone-like identities so +12025550199 and
// 12025550199 hash to the same digest when NormalizeE164 is enabled.
// Non-phone values (too few digits) are returned unchanged.
func NormalizeE164(b []byte) []byte {
	digits := make([]byte, 0, len(b))
	for _, c := range b {
		if c >= '0' && c <= '9' {
			digits = append(digits, c)
		}
	}
	if len(digits) < 8 {
		return append([]byte(nil), b...)
	}
	return digits
}

// ReplaceField splices newVal into buf at offset/len, returning a new buffer.
func ReplaceField(buf []byte, offset, length int, newVal []byte) []byte {
	if offset < 0 || length < 0 || offset+length > len(buf) {
		return buf
	}
	out := make([]byte, 0, len(buf)-length+len(newVal))
	out = append(out, buf[:offset]...)
	out = append(out, newVal...)
	out = append(out, buf[offset+length:]...)
	return out
}

// SortFieldsDescending sorts field refs by offset descending (for length-changing edits).
func SortFieldsDescending(fields []FieldRef) {
	for i := 0; i < len(fields); i++ {
		for j := i + 1; j < len(fields); j++ {
			if fields[j].Offset > fields[i].Offset {
				fields[i], fields[j] = fields[j], fields[i]
			}
		}
	}
}

// BytesEqual reports whether a and b are identical.
func BytesEqual(a, b []byte) bool {
	return bytes.Equal(a, b)
}
