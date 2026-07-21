package sip

import (
	"bytes"
)

// FindURIUserinfos finds sip:/sips:/tel: userinfo (or telephone-subscriber) spans.
// Host, parameters, headers, and dialog tags outside the URI are not included.
func FindURIUserinfos(buf []byte, kindPrefix string) []URISpan {
	var out []URISpan
	lower := bytes.ToLower(buf)
	searchFrom := 0
	for searchFrom < len(buf) {
		rel, schemeLen := findNextURIScheme(lower[searchFrom:])
		if rel < 0 {
			break
		}
		absScheme := searchFrom + rel
		userStart := absScheme + schemeLen
		if userStart > len(buf) {
			break
		}

		isTel := schemeLen == 4 && lower[absScheme] == 't'
		end := userStart
		for end < len(buf) {
			c := buf[end]
			if c == '>' || c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' {
				break
			}
			if isTel && (c == ';' || c == '?') {
				break
			}
			if !isTel && (c == ';' || c == '?') {
				break
			}
			end++
		}

		userLen := end - userStart
		if !isTel {
			at := bytes.IndexByte(buf[userStart:end], '@')
			if at >= 0 {
				userLen = at
			} else {
				userLen = 0
			}
			// Also handle userinfo that ends at ; before @? shouldn't happen
		}
		if userLen > 0 {
			out = append(out, URISpan{
				Offset: userStart,
				Len:    userLen,
				Kind:   kindPrefix + ".userinfo",
			})
		}
		// Advance past '@host' portion so params don't re-match
		next := end
		if !isTel {
			at := bytes.IndexByte(buf[userStart:], '@')
			if at >= 0 {
				hostStart := userStart + at + 1
				hostEnd := hostStart
				for hostEnd < len(buf) {
					c := buf[hostEnd]
					if c == '>' || c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' || c == ';' || c == '?' {
						break
					}
					hostEnd++
				}
				next = hostEnd
			}
		}
		if next <= searchFrom {
			next = searchFrom + schemeLen
		}
		searchFrom = next
	}
	return out
}

func findNextURIScheme(lower []byte) (rel, schemeLen int) {
	sips := bytes.Index(lower, []byte("sips:"))
	tel := bytes.Index(lower, []byte("tel:"))
	sip := bytes.Index(lower, []byte("sip:"))

	type cand struct{ idx, slen int }
	var best *cand
	consider := func(idx, slen int) {
		if idx < 0 {
			return
		}
		// Don't treat the "sip:" inside "sips:" as sip:
		if slen == 4 && idx+5 <= len(lower) && bytes.Equal(lower[idx:idx+5], []byte("sips:")) {
			return
		}
		if best == nil || idx < best.idx {
			best = &cand{idx, slen}
		}
	}
	consider(sips, 5)
	consider(sip, 4)
	consider(tel, 4)
	if best == nil {
		return -1, 0
	}
	return best.idx, best.slen
}
