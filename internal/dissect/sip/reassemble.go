package sip

import (
	"bytes"
	"time"
)

// FlowKey identifies a TCP direction for SIP reassembly.
type FlowKey struct {
	SrcIP   string
	DstIP   string
	SrcPort uint16
	DstPort uint16
}

const defaultMaxStreams = 4096

// Reassembler accumulates TCP payloads into complete SIP messages.
type Reassembler struct {
	maxBytes   int64
	used       int64
	ttl        time.Duration
	maxStreams int
	now        func() time.Time
	streams    map[FlowKey]*streamBuf
}

type streamBuf struct {
	buf  []byte
	last time.Time
}

// NewReassembler caps total buffered bytes across all streams.
// ttlSecs <= 0 defaults to 300. Incomplete streams older than TTL are evicted;
// when stream count exceeds the ceiling, the oldest streams are dropped (LRU).
func NewReassembler(maxBytes int64, ttlSecs int) *Reassembler {
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	if ttlSecs <= 0 {
		ttlSecs = 300
	}
	return &Reassembler{
		maxBytes:   maxBytes,
		ttl:        time.Duration(ttlSecs) * time.Second,
		maxStreams: defaultMaxStreams,
		now:        time.Now,
		streams:    make(map[FlowKey]*streamBuf),
	}
}

// SetMaxStreams overrides the stream ceiling (≤0 keeps default).
func (r *Reassembler) SetMaxStreams(n int) {
	if n > 0 {
		r.maxStreams = n
	}
}

// SetClock overrides the time source (tests).
func (r *Reassembler) SetClock(fn func() time.Time) {
	if fn != nil {
		r.now = fn
	}
}

// HasStream reports whether an incomplete stream exists for key (tests / metrics).
func (r *Reassembler) HasStream(key FlowKey) bool {
	_, ok := r.streams[key]
	return ok
}

// ErrBudgetExceeded is returned when max_reassembly_bytes is hit.
var ErrBudgetExceeded = errBudget{}

type errBudget struct{}

func (errBudget) Error() string { return "sip reassembly budget exceeded" }

// Feed appends TCP payload data for a flow. Returns complete SIP messages
// extracted (may be multiple), and whether the budget was exceeded.
func (r *Reassembler) Feed(key FlowKey, payload []byte) (messages [][]byte, budgetExceeded bool) {
	if len(payload) == 0 {
		return nil, false
	}
	r.sweep()
	sb := r.streams[key]
	if sb == nil {
		r.evictOldestIfNeeded(1)
		sb = &streamBuf{}
		r.streams[key] = sb
	}
	if r.used+int64(len(payload)) > r.maxBytes {
		return nil, true
	}
	sb.buf = append(sb.buf, payload...)
	sb.last = r.now()
	r.used += int64(len(payload))

	for {
		msg, rest, ok := extractSIPMessage(sb.buf)
		if !ok {
			break
		}
		messages = append(messages, msg)
		freed := len(sb.buf) - len(rest)
		r.used -= int64(freed)
		if r.used < 0 {
			r.used = 0
		}
		sb.buf = rest
	}
	if len(sb.buf) == 0 {
		delete(r.streams, key)
	}
	return messages, false
}

// StreamCount reports active incomplete TCP streams (testing / metrics).
func (r *Reassembler) StreamCount() int { return len(r.streams) }

// UsedBytes reports buffered payload bytes across streams.
func (r *Reassembler) UsedBytes() int64 { return r.used }

func (r *Reassembler) sweep() {
	now := r.now()
	for k, sb := range r.streams {
		if now.Sub(sb.last) > r.ttl {
			r.used -= int64(len(sb.buf))
			delete(r.streams, k)
		}
	}
	if r.used < 0 {
		r.used = 0
	}
}

func (r *Reassembler) evictOldestIfNeeded(need int) {
	for len(r.streams)+need > r.maxStreams {
		var oldest FlowKey
		var oldestTime time.Time
		first := true
		for k, sb := range r.streams {
			if first || sb.last.Before(oldestTime) {
				oldest = k
				oldestTime = sb.last
				first = false
			}
		}
		if first {
			return
		}
		sb := r.streams[oldest]
		r.used -= int64(len(sb.buf))
		delete(r.streams, oldest)
	}
	if r.used < 0 {
		r.used = 0
	}
}

// extractSIPMessage tries to pull one complete SIP message from buf.
func extractSIPMessage(buf []byte) (msg, rest []byte, ok bool) {
	if !LooksLike(buf) {
		// Skip until we find a SIP-looking start (best-effort).
		return nil, buf, false
	}
	headerEnd := bytes.Index(buf, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		return nil, buf, false
	}
	cl := parseContentLength(buf[:headerEnd])
	total := headerEnd + 4 + cl
	if len(buf) < total {
		return nil, buf, false
	}
	msg = append([]byte(nil), buf[:total]...)
	rest = buf[total:]
	return msg, rest, true
}

func parseContentLength(headers []byte) int {
	off := 0
	for off <= len(headers) {
		eol := bytes.Index(headers[off:], []byte("\r\n"))
		var line []byte
		if eol < 0 {
			line = headers[off:]
			off = len(headers) + 1 // done after this line
		} else {
			line = headers[off : off+eol]
			off += eol + 2
		}
		if len(line) == 0 {
			if eol < 0 {
				break
			}
			continue
		}
		name, val, ok := splitHeader(line)
		if ok && stringsEqualFold(CompactExpand(name), "Content-Length") {
			n := 0
			started := false
			for _, c := range val {
				if c == ' ' || c == '\t' {
					if started {
						break
					}
					continue
				}
				if c < '0' || c > '9' {
					break
				}
				started = true
				n = n*10 + int(c-'0')
			}
			return n
		}
		if eol < 0 {
			break
		}
	}
	return 0
}
