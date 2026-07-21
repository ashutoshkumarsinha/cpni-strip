package media

import (
	"bytes"
	"strconv"
	"sync"
	"time"
)

// PortKind distinguishes RTP vs RTCP bindings learned from SDP.
type PortKind uint8

const (
	KindRTP PortKind = iota
	KindRTCP
)

const defaultMaxPorts = 8192

// Table maps SDP-offered media ports with TTL eviction.
// Safe for concurrent Learn (writer) and Lookup (readers).
type Table struct {
	mu       sync.RWMutex
	ttl      time.Duration
	maxPorts int
	now      func() time.Time
	ports    map[uint16]entry
}

type entry struct {
	kind    PortKind
	expires time.Time
}

// NewTable creates a session table. ttlSecs <= 0 defaults to 300.
// When the port map exceeds the ceiling, oldest-expiring entries are evicted (LRU-by-TTL).
func NewTable(ttlSecs int) *Table {
	if ttlSecs <= 0 {
		ttlSecs = 300
	}
	return &Table{
		ttl:      time.Duration(ttlSecs) * time.Second,
		maxPorts: defaultMaxPorts,
		now:      time.Now,
		ports:    make(map[uint16]entry),
	}
}

// SetMaxPorts overrides the port-map ceiling (≤0 keeps default).
func (t *Table) SetMaxPorts(n int) {
	if n > 0 {
		t.maxPorts = n
	}
}

// SetClock overrides the time source (tests).
func (t *Table) SetClock(fn func() time.Time) {
	if fn != nil {
		t.now = fn
	}
}

// LearnFromSIP extracts an SDP body from a SIP message and registers media ports.
// A SIP BYE clears all bindings for this simple single-dialog table.
func (t *Table) LearnFromSIP(msg []byte) {
	if isBYE(msg) {
		t.Clear()
		return
	}
	sdp := ExtractSDPBody(msg)
	if len(sdp) == 0 {
		return
	}
	t.LearnSDP(sdp)
}

// LearnSDP registers RTP/RTCP ports from SDP m= / a=rtcp: lines.
func (t *Table) LearnSDP(sdp []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked()
	exp := t.now().Add(t.ttl)
	for _, line := range bytes.Split(sdp, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if len(line) < 2 {
			continue
		}
		lower := bytes.ToLower(line)
		if bytes.HasPrefix(lower, []byte("m=")) {
			port, ok := parseMLinePort(line)
			if !ok || port == 0 {
				continue
			}
			t.putLocked(port, KindRTP, exp)
			t.putLocked(port+1, KindRTCP, exp)
			continue
		}
		if bytes.HasPrefix(lower, []byte("a=rtcp:")) {
			port, ok := parseARtcpPort(line)
			if ok && port != 0 {
				t.putLocked(port, KindRTCP, exp)
			}
		}
	}
}

func (t *Table) putLocked(port uint16, kind PortKind, exp time.Time) {
	if _, exists := t.ports[port]; !exists {
		t.evictOldestLocked(1)
	}
	t.ports[port] = entry{kind: kind, expires: exp}
}

func (t *Table) evictOldestLocked(need int) {
	for len(t.ports)+need > t.maxPorts {
		var oldestPort uint16
		var oldestExp time.Time
		first := true
		for p, e := range t.ports {
			if first || e.expires.Before(oldestExp) {
				oldestPort = p
				oldestExp = e.expires
				first = false
			}
		}
		if first {
			return
		}
		delete(t.ports, oldestPort)
	}
}

// Clear drops all bindings (e.g. after BYE).
func (t *Table) Clear() {
	t.mu.Lock()
	t.ports = make(map[uint16]entry)
	t.mu.Unlock()
}

// Len returns the number of active port bindings.
func (t *Table) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.ports)
}

// Lookup returns whether sport or dport is a known media port and its kind.
func (t *Table) Lookup(sport, dport uint16) (kind PortKind, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked()
	if e, found := t.ports[dport]; found {
		return e.kind, true
	}
	if e, found := t.ports[sport]; found {
		return e.kind, true
	}
	return 0, false
}

func (t *Table) sweepLocked() {
	now := t.now()
	for p, e := range t.ports {
		if now.After(e.expires) {
			delete(t.ports, p)
		}
	}
}

// ExtractSDPBody returns the body when Content-Type is application/sdp.
func ExtractSDPBody(msg []byte) []byte {
	sep := bytes.Index(msg, []byte("\r\n\r\n"))
	if sep < 0 {
		return nil
	}
	headers := bytes.ToLower(msg[:sep])
	if !bytes.Contains(headers, []byte("content-type:")) {
		return nil
	}
	if !bytes.Contains(headers, []byte("application/sdp")) {
		return nil
	}
	return msg[sep+4:]
}

func parseMLinePort(line []byte) (uint16, bool) {
	parts := bytes.Fields(line)
	if len(parts) < 3 {
		return 0, false
	}
	portField := parts[1]
	if i := bytes.IndexByte(portField, '/'); i >= 0 {
		portField = portField[:i]
	}
	n, err := strconv.ParseUint(string(portField), 10, 16)
	if err != nil {
		return 0, false
	}
	return uint16(n), true
}

func parseARtcpPort(line []byte) (uint16, bool) {
	eq := bytes.IndexByte(line, ':')
	if eq < 0 || eq+1 >= len(line) {
		return 0, false
	}
	rest := line[eq+1:]
	fields := bytes.Fields(rest)
	if len(fields) == 0 {
		return 0, false
	}
	n, err := strconv.ParseUint(string(fields[0]), 10, 16)
	if err != nil {
		return 0, false
	}
	return uint16(n), true
}

func isBYE(msg []byte) bool {
	lineEnd := bytes.Index(msg, []byte("\r\n"))
	if lineEnd < 0 {
		lineEnd = len(msg)
	}
	start := bytes.TrimLeft(msg[:lineEnd], " \t")
	return bytes.HasPrefix(bytes.ToUpper(start), []byte("BYE "))
}
