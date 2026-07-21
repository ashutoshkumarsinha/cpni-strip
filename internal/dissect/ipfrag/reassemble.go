package ipfrag

import (
	"encoding/binary"
	"errors"
	"time"
)

// ErrBudgetExceeded is returned when fragment buffering exceeds the configured budget.
var ErrBudgetExceeded = errors.New("ip fragment reassembly budget exceeded")

const defaultMaxFlows = 4096

// Reassembler buffers IPv4 fragments until a full datagram is available.
type Reassembler struct {
	maxBytes int64
	used     int64
	ttl      time.Duration
	maxFlows int
	now      func() time.Time
	flows    map[fragKey]*fragBuf
}

type fragKey struct {
	src, dst [4]byte
	id       uint16
	proto    byte
}

type fragBuf struct {
	parts    map[uint16][]byte // offset → payload after IP header
	total    int               // expected datagram size once last fragment seen
	haveLast bool
	bytes    int
	last     time.Time
}

// New creates a reassembler. maxBytes <= 0 defaults to 64 MiB.
// ttlSecs <= 0 defaults to 300; incomplete flows older than TTL are evicted.
func New(maxBytes int64, ttlSecs int) *Reassembler {
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	if ttlSecs <= 0 {
		ttlSecs = 300
	}
	return &Reassembler{
		maxBytes: maxBytes,
		ttl:      time.Duration(ttlSecs) * time.Second,
		maxFlows: defaultMaxFlows,
		now:      time.Now,
		flows:    make(map[fragKey]*fragBuf),
	}
}

// SetMaxFlows overrides the incomplete-flow ceiling (≤0 keeps default).
func (r *Reassembler) SetMaxFlows(n int) {
	if n > 0 {
		r.maxFlows = n
	}
}

// SetClock overrides the time source (tests).
func (r *Reassembler) SetClock(fn func() time.Time) {
	if fn != nil {
		r.now = fn
	}
}

// Result of feeding one IPv4 packet (starting at the IP header).
type Result struct {
	// Complete is set when a full datagram was assembled (IP header + payload).
	Complete []byte
	// Unreassembled is true when this packet is a fragment that could not yet
	// (or will not) be reassembled; caller should emit the original unchanged.
	Unreassembled bool
	// BudgetExceeded is true when this fragment was not buffered due to budget.
	BudgetExceeded bool
}

// Feed accepts an Ethernet or raw frame's IPv4 header slice (data[l3Offset:]).
// linkPrefix is L2 bytes to prepend on a completed datagram (may be empty).
func (r *Reassembler) Feed(linkPrefix []byte, ipPkt []byte) Result {
	if len(ipPkt) < 20 {
		return Result{}
	}
	ihl := int(ipPkt[0]&0x0f) * 4
	if ihl < 20 || len(ipPkt) < ihl {
		return Result{}
	}
	fragOff := binary.BigEndian.Uint16(ipPkt[6:8])
	mf := (fragOff & 0x2000) != 0
	offset := (fragOff & 0x1fff) * 8
	if !mf && offset == 0 {
		// Not fragmented.
		return Result{}
	}

	r.sweep()

	var key fragKey
	copy(key.src[:], ipPkt[12:16])
	copy(key.dst[:], ipPkt[16:20])
	key.id = binary.BigEndian.Uint16(ipPkt[4:6])
	key.proto = ipPkt[9]

	payload := ipPkt[ihl:]
	need := int64(len(payload))
	fb := r.flows[key]
	if fb == nil {
		if r.used+need > r.maxBytes {
			return Result{Unreassembled: true, BudgetExceeded: true}
		}
		r.evictOldestIfNeeded(1)
		fb = &fragBuf{parts: make(map[uint16][]byte), last: r.now()}
		r.flows[key] = fb
	}

	fb.last = r.now()
	if _, exists := fb.parts[offset]; !exists {
		if r.used+need > r.maxBytes {
			return Result{Unreassembled: true, BudgetExceeded: true}
		}
		cp := append([]byte(nil), payload...)
		fb.parts[offset] = cp
		fb.bytes += len(cp)
		r.used += int64(len(cp))
	}

	if !mf {
		fb.haveLast = true
		fb.total = int(offset) + len(payload)
	}

	if !fb.haveLast || fb.total <= 0 {
		return Result{Unreassembled: true}
	}

	// Check contiguity from 0.
	assembled := make([]byte, 0, fb.total)
	var pos uint16
	for pos < uint16(fb.total) {
		part, ok := fb.parts[pos]
		if !ok {
			return Result{Unreassembled: true}
		}
		assembled = append(assembled, part...)
		pos += uint16(len(part))
	}
	if len(assembled) < fb.total {
		return Result{Unreassembled: true}
	}
	assembled = assembled[:fb.total]

	// Build a non-fragmented IPv4 packet.
	outIP := make([]byte, ihl+len(assembled))
	copy(outIP, ipPkt[:ihl])
	copy(outIP[ihl:], assembled)
	// Clear fragment flags/offset.
	outIP[6] = 0
	outIP[7] = 0
	binary.BigEndian.PutUint16(outIP[2:4], uint16(len(outIP)))

	complete := append(append([]byte(nil), linkPrefix...), outIP...)
	r.release(key, fb)
	return Result{Complete: complete}
}

func (r *Reassembler) release(key fragKey, fb *fragBuf) {
	r.used -= int64(fb.bytes)
	if r.used < 0 {
		r.used = 0
	}
	delete(r.flows, key)
}

func (r *Reassembler) sweep() {
	now := r.now()
	for k, fb := range r.flows {
		if now.Sub(fb.last) > r.ttl {
			r.release(k, fb)
		}
	}
}

func (r *Reassembler) evictOldestIfNeeded(need int) {
	for len(r.flows)+need > r.maxFlows {
		var oldest fragKey
		var oldestTime time.Time
		first := true
		for k, fb := range r.flows {
			if first || fb.last.Before(oldestTime) {
				oldest = k
				oldestTime = fb.last
				first = false
			}
		}
		if first {
			return
		}
		r.release(oldest, r.flows[oldest])
	}
}

// UsedBytes reports current buffered fragment payload bytes.
func (r *Reassembler) UsedBytes() int64 { return r.used }

// FlowCount reports incomplete fragment assemblies (testing / metrics).
func (r *Reassembler) FlowCount() int { return len(r.flows) }
