package sip

import (
	"bytes"
	"strings"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// DefaultHeaders are always-in-scope CPNI headers from spec §2.1.3.
var DefaultHeaders = []string{
	"From", "To", "Contact",
	"P-Asserted-Identity", "P-Preferred-Identity", "P-Called-Party-ID",
	"Remote-Party-ID", "History-Info", "P-Served-User",
	"Diversion", "P-Associated-URI",
	"Authorization", "Proxy-Authorization",
	"Identity",
}

// LooksLike reports whether payload starts like a SIP message.
func LooksLike(payload []byte) bool {
	if len(payload) < 7 {
		return false
	}
	upper := bytes.ToUpper(payload[:min(32, len(payload))])
	if bytes.HasPrefix(upper, []byte("SIP/2.0 ")) {
		return true
	}
	methods := [][]byte{
		[]byte("INVITE "), []byte("REGISTER "), []byte("BYE "),
		[]byte("ACK "), []byte("CANCEL "), []byte("OPTIONS "),
		[]byte("SUBSCRIBE "), []byte("NOTIFY "), []byte("PUBLISH "),
		[]byte("MESSAGE "), []byte("INFO "), []byte("PRACK "),
		[]byte("UPDATE "), []byte("REFER "),
	}
	for _, m := range methods {
		if bytes.HasPrefix(upper, m) {
			return true
		}
	}
	return false
}

// Dissect finds CPNI FieldRefs inside a SIP message buffer.
// payloadOff is the absolute offset of payload within the packet.
func Dissect(packet []byte, payloadOff int, profile *config.SIPProfile) []transform.FieldRef {
	if payloadOff < 0 || payloadOff >= len(packet) {
		return nil
	}
	payload := packet[payloadOff:]
	if !LooksLike(payload) {
		return nil
	}

	headers := DefaultHeaders
	if profile != nil && len(profile.TargetHeaders) > 0 {
		headers = profile.TargetHeaders
	}
	want := map[string]struct{}{}
	for _, h := range headers {
		want[strings.ToLower(h)] = struct{}{}
	}
	if profile == nil || !profile.PreserveCallID {
		// Call-ID only when explicitly not preserving — default preserve means skip.
	}

	var fields []transform.FieldRef
	// Request-URI on first line: METHOD sip:user@host SIP/2.0
	if lineEnd := bytes.Index(payload, []byte("\r\n")); lineEnd > 0 {
		line := payload[:lineEnd]
		fields = append(fields, uriUserinfoFields(packet, payloadOff, line, "sip.request_uri")...)
	}

	off := 0
	for off < len(payload) {
		eol := bytes.Index(payload[off:], []byte("\r\n"))
		if eol < 0 {
			break
		}
		if eol == 0 {
			// End of headers
			break
		}
		line := payload[off : off+eol]
		name, value, ok := splitHeader(line)
		if ok {
			key := strings.ToLower(compactExpand(name))
			if _, hit := want[key]; hit {
				abs := payloadOff + off
				// Prefer userinfo within URI; also mask display name.
				fields = append(fields, displayNameField(packet, abs, line, key)...)
				fields = append(fields, uriUserinfoFields(packet, abs, line, "sip."+key)...)
				if key == "authorization" || key == "proxy-authorization" {
					fields = append(fields, digestUsernameField(packet, abs, line)...)
				}
				_ = value
			}
		}
		off += eol + 2
	}
	return fields
}

func splitHeader(line []byte) (name, value string, ok bool) {
	i := bytes.IndexByte(line, ':')
	if i <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(string(line[:i])), strings.TrimSpace(string(line[i+1:])), true
}

func compactExpand(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "f":
		return "From"
	case "t":
		return "To"
	case "m":
		return "Contact"
	case "i":
		return "Call-ID"
	case "v":
		return "Via"
	default:
		return name
	}
}

func uriUserinfoFields(packet []byte, lineAbs int, line []byte, kind string) []transform.FieldRef {
	var out []transform.FieldRef
	search := line
	base := 0
	for {
		idx := bytes.Index(bytes.ToLower(search), []byte("sip:"))
		tel := bytes.Index(bytes.ToLower(search), []byte("tel:"))
		start := -1
		schemeLen := 4
		if idx >= 0 && (tel < 0 || idx <= tel) {
			start = idx
		} else if tel >= 0 {
			start = tel
			schemeLen = 4
		}
		if start < 0 {
			break
		}
		uriStart := start + schemeLen
		rest := search[uriStart:]
		end := len(rest)
		for i, c := range rest {
			if c == '@' || c == '>' || c == ';' || c == ' ' || c == '\t' || c == ',' {
				end = i
				break
			}
		}
		// userinfo is up to @ ; for tel: whole number until delimiter
		userLen := end
		at := bytes.IndexByte(rest[:end], '@')
		if at >= 0 {
			userLen = at
		}
		if userLen > 0 {
			absOff := lineAbs + base + uriStart
			out = append(out, transform.FieldRef{
				Layer:    "sip",
				Offset:   absOff,
				Len:      userLen,
				Encoding: transform.EncodingSIPURI,
				Kind:     kind + ".userinfo",
			})
		}
		next := start + schemeLen + end
		if next >= len(search) {
			break
		}
		base += next
		search = search[next:]
	}
	_ = packet
	return out
}

func displayNameField(packet []byte, lineAbs int, line []byte, header string) []transform.FieldRef {
	// "Display" <sip:...>
	if len(line) == 0 || line[0] != '"' {
		return nil
	}
	end := bytes.IndexByte(line[1:], '"')
	if end < 0 {
		return nil
	}
	return []transform.FieldRef{{
		Layer:    "sip",
		Offset:   lineAbs + 1,
		Len:      end,
		Encoding: transform.EncodingUTF8,
		Kind:     "sip." + header + ".display",
	}}
}

func digestUsernameField(packet []byte, lineAbs int, line []byte) []transform.FieldRef {
	lower := bytes.ToLower(line)
	key := []byte("username=\"")
	idx := bytes.Index(lower, key)
	if idx < 0 {
		return nil
	}
	start := idx + len(key)
	rest := line[start:]
	end := bytes.IndexByte(rest, '"')
	if end <= 0 {
		return nil
	}
	return []transform.FieldRef{{
		Layer:    "sip",
		Offset:   lineAbs + start,
		Len:      end,
		Encoding: transform.EncodingUTF8,
		Kind:     "sip.authorization.username",
	}}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
