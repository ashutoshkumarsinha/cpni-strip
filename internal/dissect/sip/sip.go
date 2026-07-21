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
	"Diversion", "P-Associated-URI", "CC-Diversion",
	"Authorization", "Proxy-Authorization",
	"Identity",
}

// LooksLike reports whether payload starts like a SIP message.
func LooksLike(payload []byte) bool {
	if len(payload) < 7 {
		return false
	}
	upper := bytes.ToUpper(payload[:min(48, len(payload))])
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

	var fields []transform.FieldRef

	// Request-URI / status line
	if lineEnd := bytes.Index(payload, []byte("\r\n")); lineEnd > 0 {
		line := payload[:lineEnd]
		spans := FindURIUserinfos(line, "sip.request_uri")
		fields = append(fields, SpansToFields(payloadOff, spans)...)
	}

	// Walk headers with unfolding support
	off := 0
	for off < len(payload) {
		line, next, ok := readHeaderLine(payload, off)
		if !ok {
			break
		}
		if len(line) == 0 {
			break // end of headers
		}
		name, valueOff, ok := splitHeaderOffsets(line)
		if ok {
			key := strings.ToLower(CompactExpand(name))
			if _, hit := want[key]; hit {
				abs := payloadOff + off
				fields = append(fields, SpansToFields(abs, FindDisplayName(line, valueOff, "sip."+key+".display"))...)
				fields = append(fields, SpansToFields(abs, FindURIUserinfos(line, "sip."+key))...)
				if key == "authorization" || key == "proxy-authorization" {
					fields = append(fields, SpansToFields(abs, FindDigestUsername(line, "sip.authorization.username"))...)
				}
			}
		}
		off = next
	}
	return fields
}

// readHeaderLine returns one logical header (unfolded), the next offset, and ok.
func readHeaderLine(payload []byte, off int) (line []byte, next int, ok bool) {
	if off >= len(payload) {
		return nil, off, false
	}
	if off+1 < len(payload) && payload[off] == '\r' && payload[off+1] == '\n' {
		return nil, off + 2, true // empty → end of headers
	}
	var buf bytes.Buffer
	for off < len(payload) {
		eol := bytes.Index(payload[off:], []byte("\r\n"))
		if eol < 0 {
			buf.Write(payload[off:])
			return buf.Bytes(), len(payload), true
		}
		buf.Write(payload[off : off+eol])
		off += eol + 2
		// Folded continuation: CRLF + WSP
		if off < len(payload) && (payload[off] == ' ' || payload[off] == '\t') {
			buf.WriteByte(' ')
			off++ // skip one WSP; more WSP stay as part of value
			continue
		}
		break
	}
	return buf.Bytes(), off, true
}

func splitHeader(line []byte) (name, value string, ok bool) {
	i := bytes.IndexByte(line, ':')
	if i <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(string(line[:i])), strings.TrimSpace(string(line[i+1:])), true
}

func splitHeaderOffsets(line []byte) (name string, valueOff int, ok bool) {
	i := bytes.IndexByte(line, ':')
	if i <= 0 {
		return "", 0, false
	}
	return strings.TrimSpace(string(line[:i])), i + 1, true
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
