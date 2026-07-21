package sip_test

import (
	"testing"
	"time"

	"github.com/deeproot/cpni-strip/internal/dissect/sip"
)

func TestReassembler_LRUEvictsOldest(t *testing.T) {
	r := sip.NewReassembler(1<<20, 300)
	r.SetMaxStreams(2)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rNow := base
	r.SetClock(func() time.Time { return rNow })

	partial := []byte("INVITE sip:a@b SIP/2.0\r\nContent-Length: 100\r\n\r\n")
	_, _ = r.Feed(sip.FlowKey{SrcPort: 1}, partial)
	rNow = base.Add(time.Second)
	_, _ = r.Feed(sip.FlowKey{SrcPort: 2}, partial)
	if r.StreamCount() != 2 {
		t.Fatalf("streams=%d", r.StreamCount())
	}
	rNow = base.Add(2 * time.Second)
	_, _ = r.Feed(sip.FlowKey{SrcPort: 3}, partial)
	if r.StreamCount() != 2 {
		t.Fatalf("after LRU streams=%d", r.StreamCount())
	}
	if r.HasStream(sip.FlowKey{SrcPort: 1}) {
		t.Fatal("oldest stream (port 1) should be evicted")
	}
	if !r.HasStream(sip.FlowKey{SrcPort: 3}) {
		t.Fatal("newest stream should remain")
	}
}

func TestReassembler_TTLSweep(t *testing.T) {
	r := sip.NewReassembler(1<<20, 1) // 1s TTL
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rNow := base
	r.SetClock(func() time.Time { return rNow })
	partial := []byte("INVITE sip:a@b SIP/2.0\r\nContent-Length: 100\r\n\r\n")
	_, _ = r.Feed(sip.FlowKey{SrcPort: 9}, partial)
	if !r.HasStream(sip.FlowKey{SrcPort: 9}) {
		t.Fatal("expected stream")
	}
	rNow = base.Add(2 * time.Second)
	_, _ = r.Feed(sip.FlowKey{SrcPort: 10}, []byte("REGISTER sip:x SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
	if r.HasStream(sip.FlowKey{SrcPort: 9}) {
		t.Fatal("stale stream should be swept")
	}
}
