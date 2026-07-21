package sip

import (
	"bytes"
	"strings"

	"github.com/deeproot/cpni-strip/internal/transform"
)

// URISpan locates a CPNI-bearing span inside a SIP URI or tel URI.
type URISpan struct {
	Offset int // relative to the buffer passed to Find*
	Len    int
	Kind   string
}

// FindDisplayName finds a quoted display-name before a <sip:...> URI in a header value.
// headerLine is the full logical header line; valueOff is offset of value within line.
func FindDisplayName(headerLine []byte, valueOff int, kind string) []URISpan {
	if valueOff < 0 || valueOff >= len(headerLine) {
		return nil
	}
	val := headerLine[valueOff:]
	i := 0
	for i < len(val) && (val[i] == ' ' || val[i] == '\t') {
		i++
	}
	if i >= len(val) || val[i] != '"' {
		return nil
	}
	start := i + 1
	endRel := bytes.IndexByte(val[start:], '"')
	if endRel < 0 {
		return nil
	}
	return []URISpan{{
		Offset: valueOff + start,
		Len:    endRel,
		Kind:   kind,
	}}
}

// FindDigestUsername finds username="..." inside Authorization / Proxy-Authorization.
func FindDigestUsername(headerLine []byte, kind string) []URISpan {
	lower := bytes.ToLower(headerLine)
	key := []byte("username=\"")
	idx := bytes.Index(lower, key)
	if idx < 0 {
		return nil
	}
	start := idx + len(key)
	if start >= len(headerLine) {
		return nil
	}
	endRel := bytes.IndexByte(headerLine[start:], '"')
	if endRel <= 0 {
		return nil
	}
	return []URISpan{{
		Offset: start,
		Len:    endRel,
		Kind:   kind,
	}}
}

// SpansToFields converts URI spans with a base absolute offset into FieldRefs.
func SpansToFields(base int, spans []URISpan) []transform.FieldRef {
	out := make([]transform.FieldRef, 0, len(spans))
	for _, s := range spans {
		out = append(out, transform.FieldRef{
			Layer:    "sip",
			Offset:   base + s.Offset,
			Len:      s.Len,
			Encoding: transform.EncodingSIPURI,
			Kind:     s.Kind,
		})
	}
	return out
}

// CompactExpand expands compact SIP header names to canonical form.
func CompactExpand(name string) string {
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
	case "l":
		return "Content-Length"
	default:
		return name
	}
}
