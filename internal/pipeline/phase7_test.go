package pipeline_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/pipeline"
	"github.com/deeproot/cpni-strip/internal/testutil"
)

// T7.1 — -t 8 output SHA-256 == -t 1 for corpus fixtures.
func TestParallelMatchesSequential(t *testing.T) {
	fixtures := []string{
		"sip_invite_sdp.pcap",
		"sip_ims_register.pcap",
		"radius_access.pcap",
		"gtp_create_session.pcap",
		"isup_iam.pcap",
		"rtp_g711.pcap",
	}
	root := filepath.Clean(filepath.Join("..", "..", "testdata"))
	for _, name := range fixtures {
		path := filepath.Join(root, name)
		if _, err := os.Stat(path); err != nil {
			t.Skipf("missing fixture %s", name)
		}
		t.Run(name, func(t *testing.T) {
			h1 := runHash(t, path, 1)
			h8 := runHash(t, path, 8)
			if h1 != h8 {
				t.Fatalf("SHA-256 mismatch t=1 %s vs t=8 %s", h1, h8)
			}
		})
	}
}

func runHash(t *testing.T, input string, threads int) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out.pcap")
	eng := config.DefaultEngine()
	eng.Threads = threads
	eng.ReorderWindowPackets = 256
	_, err := pipeline.Run(pipeline.Options{
		Input: input, Output: out, Mode: config.ModeMask, Engine: eng,
	}, metrics.NewCollector())
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// T7.2 — Reorder window full → no deadlock (timeout test).
func TestReorderWindowNoDeadlock(t *testing.T) {
	// Many small packets with a tiny reorder window.
	var pkts []*pcapio.Packet
	for i := 0; i < 200; i++ {
		payload := []byte{byte(i), 1, 2, 3, 4, 5, 6, 7}
		pkts = append(pkts, pktUDPv4(payload, 10000, 10001))
	}
	in := testutil.WriteTempPCAP(t, 1, pkts)
	out := filepath.Join(t.TempDir(), "out.pcap")
	eng := config.DefaultEngine()
	eng.Threads = 8
	eng.ReorderWindowPackets = 4 // tiny window → heavy backpressure

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := pipeline.Run(pipeline.Options{
			Input: in, Output: out, Mode: config.ModeMask, Engine: eng, Context: ctx,
		}, metrics.NewCollector())
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil && err != context.DeadlineExceeded && err != pipeline.ErrInterrupted {
			t.Fatal(err)
		}
		if err == context.DeadlineExceeded || ctx.Err() == context.DeadlineExceeded {
			t.Fatal("deadlocked: timed out with small reorder window")
		}
	case <-time.After(12 * time.Second):
		t.Fatal("deadlocked: test harness timeout")
	}
	_, _, outPkts := testutil.LoadPCAP(t, out)
	if len(outPkts) != 200 {
		t.Fatalf("packets=%d want 200", len(outPkts))
	}
}

// T7.3 — Benchmark gate (fail soft): documents throughput; does not fail CI.
func BenchmarkPipelineMask(b *testing.B) {
	sipMsg := []byte("INVITE sip:+12025550143@ims.example.com SIP/2.0\r\n" +
		"From: <sip:+12025550143@ims.example.com>;tag=a\r\n" +
		"To: <sip:bob@ims.example.com>\r\n" +
		"Call-ID: bench@host\r\n" +
		"Content-Length: 0\r\n\r\n")
	var pkts []*pcapio.Packet
	for i := 0; i < 200; i++ {
		pkts = append(pkts, pktUDPv4(sipMsg, 5060, 5060))
	}
	dir := b.TempDir()
	in := filepath.Join(dir, "in.pcap")
	w, err := pcapio.OpenWriter(in, pcapio.FormatPCAP, 1)
	if err != nil {
		b.Fatal(err)
	}
	for _, p := range pkts {
		if err := w.Write(p); err != nil {
			b.Fatal(err)
		}
	}
	_ = w.Close()
	eng := config.DefaultEngine()
	eng.Threads = 4
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := filepath.Join(dir, "out.pcap")
		_, err := pipeline.Run(pipeline.Options{
			Input: in, Output: out, Mode: config.ModeMask, Engine: eng,
		}, metrics.NewCollector())
		if err != nil {
			b.Fatal(err)
		}
	}
}

func TestBenchmarkGateDocumented(t *testing.T) {
	// Soft gate: ensure docs exist; perf targets are aspirational until v1.0.
	root := filepath.Clean(filepath.Join("..", ".."))
	doc := filepath.Join(root, "docs", "BENCHMARKS.md")
	data, err := os.ReadFile(doc)
	if err != nil {
		t.Fatalf("BENCHMARKS.md missing: %v", err)
	}
	if len(data) < 100 {
		t.Fatal("BENCHMARKS.md too short")
	}
}
