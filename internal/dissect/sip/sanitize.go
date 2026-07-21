package sip

import (
	"bytes"
	"strings"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// SanitizeOptions controls SIP message sanitization.
type SanitizeOptions struct {
	Profile           *config.SIPProfile
	Action            transform.Action
	MaskChar          byte
	Hasher            transform.Hasher
	AllowLengthChange bool // UDP: strip SDP lines; TCP: false (in-place)
	PreserveCallID    bool
	ScanBodies        bool
}

// SanitizeStats counts mutations applied to one message.
type SanitizeStats struct {
	URIsObfuscated    int
	DisplayMasked     int
	AuthUserMasked    int
	SDPLinesTouched   int
	HeadersTouched    int
	ContentLenRewrote bool
}

// SanitizeMessage sanitizes a complete SIP message and returns the result.
func SanitizeMessage(msg []byte, opts SanitizeOptions) ([]byte, SanitizeStats, error) {
	var stats SanitizeStats
	if len(msg) == 0 || !LooksLike(msg) {
		return msg, stats, nil
	}
	mc := opts.MaskChar
	if mc == 0 {
		mc = 'X'
	}
	action := opts.Action
	if action == "" {
		action = transform.ActionMask
	}

	prof := opts.Profile
	preserveCallID := true
	scanBodies := true
	if prof != nil {
		preserveCallID = prof.PreserveCallID
		scanBodies = prof.ScanBodies || opts.ScanBodies
	} else if opts.ScanBodies {
		scanBodies = true
	}

	out := unfoldHeaderSection(append([]byte(nil), msg...))
	headerEnd := bytes.Index(out, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		return out, stats, nil
	}

	fields := Dissect(out, 0, prof)
	if !preserveCallID {
		fields = append(fields, findCallIDField(out)...)
	}

	eng := &transform.Engine{
		MaskChar:       mc,
		Hasher:         opts.Hasher,
		PreserveDomain: true,
	}
	if prof != nil {
		eng.PreserveDomain = prof.PreserveDomain
	}
	res, err := eng.Apply(out, fields, action)
	if err != nil {
		return nil, stats, err
	}
	stats.HeadersTouched = res.Fields
	for k, n := range res.Kinds {
		switch {
		case strings.Contains(k, "display"):
			stats.DisplayMasked += n
		case strings.Contains(k, "authorization"):
			stats.AuthUserMasked += n
		case strings.Contains(k, "userinfo"):
			stats.URIsObfuscated += n
		}
	}

	bodyStart := headerEnd + 4
	if bodyStart < len(out) && scanBodies {
		ct := contentType(out[:headerEnd])
		body := out[bodyStart:]
		if isSDP(ct, body) {
			newBody, n := SanitizeSDP(append([]byte(nil), body...), opts.AllowLengthChange, mc)
			stats.SDPLinesTouched = n
			if opts.AllowLengthChange && len(newBody) != len(body) {
				var rebuilt bytes.Buffer
				rebuilt.Write(out[:headerEnd])
				rebuilt.WriteString("\r\n\r\n")
				rebuilt.Write(newBody)
				updated, err := SetContentLength(rebuilt.Bytes(), len(newBody))
				if err != nil {
					return nil, stats, err
				}
				stats.ContentLenRewrote = true
				return updated, stats, nil
			}
			copy(out[bodyStart:], newBody)
			if len(newBody) < len(body) {
				out = out[:bodyStart+len(newBody)]
			}
		} else {
			spans := FindURIUserinfos(body, "sip.body")
			bodyFields := SpansToFields(bodyStart, spans)
			bres, _ := eng.Apply(out, bodyFields, action)
			stats.URIsObfuscated += bres.Fields
		}
	}

	return out, stats, nil
}

// unfoldHeaderSection replaces CRLF+WSP folds with a single WSP in the header block.
func unfoldHeaderSection(msg []byte) []byte {
	headerEnd := bytes.Index(msg, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		return msg
	}
	var out bytes.Buffer
	i := 0
	for i < headerEnd {
		if i+2 < headerEnd && msg[i] == '\r' && msg[i+1] == '\n' && (msg[i+2] == ' ' || msg[i+2] == '\t') {
			out.WriteByte(msg[i+2])
			i += 3
			continue
		}
		out.WriteByte(msg[i])
		i++
	}
	out.Write(msg[headerEnd:])
	return out.Bytes()
}

func findCallIDField(msg []byte) []transform.FieldRef {
	headerEnd := bytes.Index(msg, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		headerEnd = len(msg)
	}
	off := 0
	for off < headerEnd {
		eol := bytes.Index(msg[off:], []byte("\r\n"))
		if eol < 0 {
			break
		}
		if eol == 0 {
			break
		}
		line := msg[off : off+eol]
		name, _, ok := splitHeader(line)
		if ok && strings.EqualFold(CompactExpand(name), "Call-ID") {
			colon := bytes.IndexByte(line, ':')
			if colon > 0 {
				vStart := colon + 1
				for vStart < len(line) && (line[vStart] == ' ' || line[vStart] == '\t') {
					vStart++
				}
				return []transform.FieldRef{{
					Layer:    "sip",
					Offset:   off + vStart,
					Len:      len(line) - vStart,
					Encoding: transform.EncodingUTF8,
					Kind:     "sip.call-id",
				}}
			}
		}
		off += eol + 2
	}
	return nil
}

func contentType(headers []byte) string {
	off := 0
	for off < len(headers) {
		eol := bytes.Index(headers[off:], []byte("\r\n"))
		if eol < 0 {
			break
		}
		line := headers[off : off+eol]
		name, val, ok := splitHeader(line)
		if ok && strings.EqualFold(CompactExpand(name), "Content-Type") {
			return strings.ToLower(strings.TrimSpace(val))
		}
		off += eol + 2
	}
	return ""
}

func isSDP(ct string, body []byte) bool {
	if strings.Contains(ct, "application/sdp") {
		return true
	}
	// Heuristic: starts with v=0
	return bytes.HasPrefix(bytes.TrimLeft(body, "\r\n"), []byte("v=0"))
}
