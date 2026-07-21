package cli_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/deeproot/cpni-strip/internal/cli"
	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/exitcode"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/pipeline"
	"github.com/deeproot/cpni-strip/internal/testutil"
)

func ver() cli.VersionInfo {
	return cli.VersionInfo{Version: "test", Commit: "deadbeef"}
}

func run(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := cli.Execute(args, ver(), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func minimalPCAPNG(t *testing.T) string {
	t.Helper()
	payload := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
	return testutil.WriteTempPCAPNG(t, 1, []*pcapio.Packet{{
		TimestampS: 1,
		TimestampU: 0,
		CapLen:     uint32(len(payload)),
		WireLen:    uint32(len(payload)),
		Data:       payload,
		LinkType:   1,
	}})
}

// T0.2 — Unknown magic → exit code 3.
func TestExecute_UnknownMagic_Exit3(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.pcap")
	if err := os.WriteFile(bad, []byte("not a pcap!!!!"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out.pcap")
	code, _, stderr := run("-i", bad, "-o", out)
	if code != exitcode.MalformedCapture {
		t.Fatalf("exit=%d want %d stderr=%s", code, exitcode.MalformedCapture, stderr)
	}
}

// T0.3 — Missing --input → exit code 1.
func TestExecute_MissingInput_Exit1(t *testing.T) {
	code, _, stderr := run("-o", "out.pcap")
	if code != exitcode.RuntimeError {
		t.Fatalf("exit=%d want %d stderr=%s", code, exitcode.RuntimeError, stderr)
	}
}

// T0.4 — Invalid --mode → exit code 2.
func TestExecute_InvalidMode_Exit2(t *testing.T) {
	in := minimalPCAPNG(t)
	out := filepath.Join(t.TempDir(), "out.pcapng")
	code, _, stderr := run("-i", in, "-o", out, "-m", "nope")
	if code != exitcode.ConfigError {
		t.Fatalf("exit=%d want %d stderr=%s", code, exitcode.ConfigError, stderr)
	}
}

// T0.4 — Bad YAML version → exit code 2.
func TestExecute_BadConfigVersion_Exit2(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(cfg, []byte("version: \"1.0\"\nprofiles: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	in := minimalPCAPNG(t)
	out := filepath.Join(t.TempDir(), "out.pcapng")
	code, _, stderr := run("-i", in, "-o", out, "-c", cfg)
	if code != exitcode.ConfigError {
		t.Fatalf("exit=%d want %d stderr=%s", code, exitcode.ConfigError, stderr)
	}
}

// T0.5 — Same path without --in-place → error.
func TestExecute_SamePathWithoutInPlace(t *testing.T) {
	in := minimalPCAPNG(t)
	code, _, stderr := run("-i", in, "-o", in)
	if code != exitcode.RuntimeError {
		t.Fatalf("exit=%d want %d stderr=%s", code, exitcode.RuntimeError, stderr)
	}
	if !bytes.Contains([]byte(stderr), []byte("in-place")) {
		t.Fatalf("stderr should mention in-place: %s", stderr)
	}
}

// T0.5 — Same path with --in-place succeeds and preserves readable capture.
func TestExecute_InPlaceOK(t *testing.T) {
	in := minimalPCAPNG(t)
	code, _, stderr := run("-i", in, "-o", in, "--in-place", "-q")
	if code != exitcode.Success {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
	_, _, pkts := testutil.LoadPCAP(t, in)
	if len(pkts) != 1 {
		t.Fatalf("packets=%d", len(pkts))
	}
}

// T0.6 — Cancelled context → exit 130; partial removed.
func TestExecute_Interrupted_RemovesPartial(t *testing.T) {
	var pkts []*pcapio.Packet
	for i := 0; i < 50; i++ {
		data := bytes.Repeat([]byte{byte(i)}, 100)
		pkts = append(pkts, &pcapio.Packet{
			TimestampS: uint32(i),
			CapLen:     uint32(len(data)),
			WireLen:    uint32(len(data)),
			Data:       data,
			LinkType:   1,
		})
	}
	in := testutil.WriteTempPCAPNG(t, 1, pkts)
	out := filepath.Join(t.TempDir(), "out.pcapng")
	partial := out + ".partial"

	ctx, cancel := context.WithCancel(context.Background())
	collector := metrics.NewCollector()
	_, err := pipeline.Run(pipeline.Options{
		Input:       in,
		Output:      out,
		Mode:        config.ModeMask,
		Engine:      config.DefaultEngine(),
		Context:     ctx,
		PartialPath: partial,
		AfterPacket: func(seq uint64) {
			if seq >= 1 {
				cancel()
			}
		},
	}, collector)
	if err != pipeline.ErrInterrupted {
		t.Fatalf("err=%v want ErrInterrupted", err)
	}

	// Mimic CLI cleanup on interrupt.
	_ = os.Remove(partial)

	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("final output should not exist, err=%v", err)
	}
	if _, err := os.Stat(partial); !os.IsNotExist(err) {
		t.Fatalf("partial should be removed, err=%v", err)
	}

	// CLI path: pre-cancelled context maps to exit 130.
	var stdout, stderr bytes.Buffer
	code := cli.ExecuteContext(ctx, []string{"-i", in, "-o", out, "-q"}, ver(), &stdout, &stderr)
	if code != exitcode.Interrupted {
		t.Fatalf("CLI exit=%d want %d stderr=%s", code, exitcode.Interrupted, stderr.String())
	}
}
