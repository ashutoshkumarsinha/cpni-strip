package pcapio

import (
	"bytes"
	"regexp"
	"unicode"
)

var (
	e164Pattern = regexp.MustCompile(`(?i)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}|\+\d{8,15}`)
	sipURIUser  = regexp.MustCompile(`(?i)(sip[s]?):([^@;>\s]+)@`)
	telURI      = regexp.MustCompile(`(?i)(tel:)([+0-9][0-9\-.]{6,})`)
)

// RedactCPNIInText masks phone numbers and SIP/tel userinfo in free-form text (comments).
func RedactCPNIInText(s []byte, mask byte) ([]byte, int) {
	if mask == 0 {
		mask = 'X'
	}
	if len(s) == 0 {
		return s, 0
	}
	out := append([]byte(nil), s...)
	n := 0
	n += redactRegexp(out, e164Pattern, mask)
	n += redactSIPUser(out, mask)
	n += redactRegexpSubmatch(out, telURI, 2, mask)
	return out, n
}

func redactRegexp(buf []byte, re *regexp.Regexp, mask byte) int {
	n := 0
	for _, loc := range re.FindAllIndex(buf, -1) {
		for i := loc[0]; i < loc[1]; i++ {
			if unicode.IsDigit(rune(buf[i])) || buf[i] == '+' {
				buf[i] = mask
			}
		}
		n++
	}
	return n
}

func redactSIPUser(buf []byte, mask byte) int {
	n := 0
	for _, m := range sipURIUser.FindAllSubmatchIndex(buf, -1) {
		// m[4]:m[5] is userinfo group
		if len(m) < 6 {
			continue
		}
		for i := m[4]; i < m[5]; i++ {
			if isIdentByte(buf[i]) {
				buf[i] = mask
			}
		}
		n++
	}
	return n
}

func redactRegexpSubmatch(buf []byte, re *regexp.Regexp, group int, mask byte) int {
	n := 0
	for _, m := range re.FindAllSubmatchIndex(buf, -1) {
		if len(m) < (group+1)*2 {
			continue
		}
		a, b := m[group*2], m[group*2+1]
		for i := a; i < b; i++ {
			if isIdentByte(buf[i]) {
				buf[i] = mask
			}
		}
		n++
	}
	return n
}

func isIdentByte(c byte) bool {
	return (c >= '0' && c <= '9') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		c == '+' || c == '-' || c == '_' || c == '.'
}

// ContainsCPNI reports whether text still has an E.164-like or sip:+ pattern.
func ContainsCPNI(s []byte) bool {
	if e164Pattern.Match(s) {
		return true
	}
	if bytes.Contains(bytes.ToLower(s), []byte("sip:+")) || bytes.Contains(bytes.ToLower(s), []byte("tel:+")) {
		return true
	}
	return false
}
