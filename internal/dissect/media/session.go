package media

import (
	"bytes"
	"strconv"
	"time"
)

// PortKind distinguishes RTP vs RTCP bindings learned from SDP.
type PortKind uint8

const (
	KindRTP PortKind = iota
	KindRTCP
)

// Table maps SDP-offered media ports with TTL eviction.
type Table struct {
	ttl   time.Duration
	now   func() time.Time
	ports map[uint16]entry
}

type entry struct {
	kind    PortKind
	expires time.Time
}

// NewTable creates a session table. ttlSecs <= 0 defaults to 300.
func NewTable(ttlSecs int) *Table {
	if ttlSecs <= 0 {
		ttlSecs = 300
	}
	return &Table{
		ttl:   time.Duration(ttlSecs) * time.Second,
		now:   time.Now,
		ports: make(map[uint16]entry),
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
	t.sweep()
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
			t.ports[port] = entry{kind: KindRTP, expires: exp}
			// Default RTCP is next odd port (RTP+1) unless overridden by a=rtcp.
			t.ports[port+1] = entry{kind: KindRTCP, expires: exp}
			continue
		}
		if bytes.HasPrefix(lower, []byte("a=rtcp:")) {
			port, ok := parseARtcpPort(line)
			if ok && port != 0 {
				t.ports[port] = entry{kind: KindRTCP, expires: exp}
			}
		}
	}
}

// Clear drops all bindings (e.g. after BYE).
func (t *Table) Clear() {
	t.ports = make(map[uint16]entry)
}

// Lookup returns whether sport or dport is a known media port and its kind.
func (t *Table) Lookup(sport, dport uint16) (kind PortKind, ok bool) {
	t.sweep()
	if e, found := t.ports[dport]; found {
		return e.kind, true
	}
	if e, found := t.ports[sport]; found {
		return e.kind, true
	}
	return 0, false
}

func (t *Table) sweep() {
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
	// m=<media> <port>[/<nports>] <proto> ...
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
	// a=rtcp:5005 or a=rtcp:5005 IN IP4 ...
	rest := line[len("a=rtcp:"):]
	if len(rest) > 0 && (rest[0] == 'A' || rest[0] == 'a') {
		// already sliced case-insensitively via caller using original line
	}
	// Re-find after '='
	eq := bytes.IndexByte(line, ':')
	if eq < 0 || eq+1 >= len(line) {
		return 0, false
	}
	rest = line[eq+1:]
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
