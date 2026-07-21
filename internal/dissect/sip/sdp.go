package sip

import (
	"bytes"
)

// SanitizeSDP mutates an SDP body.
//
// When allowLengthChange is false, sensitive fields are masked in place.
// When true, i=/p=/e= and key lines are removed; o= username is masked.
func SanitizeSDP(body []byte, allowLengthChange bool, maskChar byte) ([]byte, int) {
	if maskChar == 0 {
		maskChar = 'X'
	}
	if len(body) == 0 {
		return body, 0
	}
	if !allowLengthChange {
		return sanitizeSDPInPlace(body, maskChar)
	}
	return sanitizeSDPStripLines(body, maskChar)
}

func sanitizeSDPInPlace(body []byte, maskChar byte) ([]byte, int) {
	n := 0
	start := 0
	for start <= len(body) {
		nl := bytes.IndexByte(body[start:], '\n')
		var line []byte
		if nl < 0 {
			line = body[start:]
			if mutateSDPLine(bytes.TrimRight(line, "\r"), maskChar) {
				n++
			}
			break
		}
		line = body[start : start+nl]
		if mutateSDPLine(bytes.TrimRight(line, "\r"), maskChar) {
			n++
		}
		start += nl + 1
	}
	return body, n
}

func sanitizeSDPStripLines(body []byte, maskChar byte) ([]byte, int) {
	lines := splitLinesKeepNL(body)
	var out bytes.Buffer
	n := 0
	for _, line := range lines {
		trim := bytes.TrimRight(line, "\r\n")
		if shouldDropSDPLine(trim) {
			n++
			continue
		}
		dup := append([]byte(nil), line...)
		contentLen := len(bytes.TrimRight(dup, "\r\n"))
		if mutateSDPLine(dup[:contentLen], maskChar) {
			n++
		}
		out.Write(dup)
	}
	return out.Bytes(), n
}

func shouldDropSDPLine(line []byte) bool {
	if len(line) < 2 || line[1] != '=' {
		return false
	}
	switch line[0] {
	case 'i', 'p', 'e':
		return true
	case 'a':
		lower := bytes.ToLower(line)
		return bytes.HasPrefix(lower, []byte("a=crypto:")) ||
			bytes.HasPrefix(lower, []byte("a=key-mgmt:")) ||
			bytes.HasPrefix(lower, []byte("a=identity:"))
	}
	return false
}

func mutateSDPLine(line []byte, maskChar byte) bool {
	if len(line) < 2 || line[1] != '=' {
		return false
	}
	switch line[0] {
	case 'o':
		return maskSDPOwnerUsername(line, maskChar)
	case 'i', 'p', 'e':
		return maskAfterEquals(line, maskChar)
	case 'a':
		lower := bytes.ToLower(line)
		if bytes.HasPrefix(lower, []byte("a=crypto:")) ||
			bytes.HasPrefix(lower, []byte("a=key-mgmt:")) ||
			bytes.HasPrefix(lower, []byte("a=identity:")) {
			return maskAfterEquals(line, maskChar)
		}
	}
	return false
}

func maskSDPOwnerUsername(line []byte, maskChar byte) bool {
	eq := bytes.IndexByte(line, '=')
	if eq < 0 || eq+1 >= len(line) {
		return false
	}
	start := eq + 1
	end := start
	for end < len(line) && line[end] != ' ' {
		end++
	}
	if end == start {
		return false
	}
	for i := start; i < end; i++ {
		line[i] = maskChar
	}
	return true
}

func maskAfterEquals(line []byte, maskChar byte) bool {
	eq := bytes.IndexByte(line, '=')
	if eq < 0 || eq+1 >= len(line) {
		return false
	}
	touched := false
	for i := eq + 1; i < len(line); i++ {
		if line[i] == '\r' || line[i] == '\n' {
			break
		}
		line[i] = maskChar
		touched = true
	}
	return touched
}

func splitLinesKeepNL(body []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i := 0; i < len(body); i++ {
		if body[i] == '\n' {
			lines = append(lines, body[start:i+1])
			start = i + 1
		}
	}
	if start < len(body) {
		lines = append(lines, body[start:])
	}
	return lines
}
