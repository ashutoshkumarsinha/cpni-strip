package media_test

import (
	"testing"
	"time"

	"github.com/deeproot/cpni-strip/internal/dissect/media"
)

func TestTable_MaxPortsLRU(t *testing.T) {
	tbl := media.NewTable(300)
	tbl.SetMaxPorts(4) // RTP+RTCP pairs → 2 m= lines fill the table
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base
	tbl.SetClock(func() time.Time { return now })

	now = base
	tbl.LearnSDP([]byte("m=audio 1000 RTP/AVP 0\r\n"))
	now = base.Add(time.Second)
	tbl.LearnSDP([]byte("m=audio 2000 RTP/AVP 0\r\n"))
	if tbl.Len() != 4 {
		t.Fatalf("len=%d want 4", tbl.Len())
	}
	now = base.Add(2 * time.Second)
	tbl.LearnSDP([]byte("m=audio 3000 RTP/AVP 0\r\n"))
	if tbl.Len() > 4 {
		t.Fatalf("len=%d exceeds max", tbl.Len())
	}
	if _, ok := tbl.Lookup(0, 1000); ok {
		t.Fatal("oldest RTP port should be evicted")
	}
	if _, ok := tbl.Lookup(0, 3000); !ok {
		t.Fatal("newest RTP port should remain")
	}
}

func TestTable_TTLSweep(t *testing.T) {
	tbl := media.NewTable(1)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base
	tbl.SetClock(func() time.Time { return now })
	tbl.LearnSDP([]byte("m=audio 4000 RTP/AVP 0\r\n"))
	now = base.Add(2 * time.Second)
	if _, ok := tbl.Lookup(0, 4000); ok {
		t.Fatal("expired port should be swept on lookup")
	}
}
