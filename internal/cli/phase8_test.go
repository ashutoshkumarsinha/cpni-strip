package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deeproot/cpni-strip/internal/exitcode"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/testutil"
)

// T8.1 — -j JSON unmarshals to metrics.Report; required keys present.
func TestExecute_JSONMetrics_Schema(t *testing.T) {
	in := minimalPCAPNG(t)
	out := filepath.Join(t.TempDir(), "out.pcapng")
	code, _, stderr := run("-i", in, "-o", out, "-j", "-q")
	if code != exitcode.Success {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
	line := strings.TrimSpace(stderr)
	if line == "" {
		t.Fatal("expected JSON on stderr")
	}
	var report metrics.Report
	if err := json.Unmarshal([]byte(line), &report); err != nil {
		t.Fatalf("unmarshal: %v raw=%s", err, line)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range metrics.RequiredReportKeys {
		if _, ok := raw[k]; !ok {
			t.Fatalf("missing required key %q in %s", k, line)
		}
	}
	if report.Status != "SUCCESS" {
		t.Fatalf("status=%q", report.Status)
	}
	if report.ToolVersion == "" {
		t.Fatal("empty tool_version")
	}
	if report.Metrics.Sanitization == nil || report.Metrics.Warnings == nil {
		t.Fatal("nil sanitization/warnings maps")
	}
	for _, k := range metrics.KnownSanitizationKeys {
		if _, ok := report.Metrics.Sanitization[k]; !ok {
			t.Fatalf("missing sanitization_counts.%s", k)
		}
	}
	for _, k := range metrics.KnownWarningKeys {
		if _, ok := report.Metrics.Warnings[k]; !ok {
			t.Fatalf("missing warnings.%s", k)
		}
	}
	if report.Metrics.PacketsTotal < 1 {
		t.Fatalf("packets_total=%d", report.Metrics.PacketsTotal)
	}
}

// T8.2 — Unknown protocols.foo via CLI → exit 2.
func TestExecute_UnknownProtocolKey_Exit2(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "bad.yaml")
	body := `version: "2.0"
profiles:
  - name: test
    protocols:
      foo:
        action: mask
`
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	in := minimalPCAPNG(t)
	out := filepath.Join(t.TempDir(), "out.pcapng")
	code, _, stderr := run("-i", in, "-o", out, "-c", cfg)
	if code != exitcode.ConfigError {
		t.Fatalf("exit=%d want %d stderr=%s", code, exitcode.ConfigError, stderr)
	}
	if !strings.Contains(stderr, "protocols.foo") {
		t.Fatalf("stderr=%s", stderr)
	}
}

func TestExecute_DryRun_NoWrite_SameMetrics(t *testing.T) {
	payload := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
	in := testutil.WriteTempPCAPNG(t, 1, []*pcapio.Packet{{
		TimestampS: 1,
		CapLen:     uint32(len(payload)),
		WireLen:    uint32(len(payload)),
		Data:       payload,
		LinkType:   1,
	}})
	out := filepath.Join(t.TempDir(), "out.pcapng")

	codeW, _, stderrW := run("-i", in, "-o", out, "-j", "-q")
	if codeW != exitcode.Success {
		t.Fatalf("write exit=%d stderr=%s", codeW, stderrW)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("expected output file: %v", err)
	}

	codeD, _, stderrD := run("-i", in, "-n", "-j", "-q")
	if codeD != exitcode.Success {
		t.Fatalf("dry-run exit=%d stderr=%s", codeD, stderrD)
	}

	var writeRep, dryRep metrics.Report
	if err := json.Unmarshal([]byte(strings.TrimSpace(stderrW)), &writeRep); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stderrD)), &dryRep); err != nil {
		t.Fatal(err)
	}
	if writeRep.Metrics.PacketsTotal != dryRep.Metrics.PacketsTotal {
		t.Fatalf("packets_total write=%d dry=%d", writeRep.Metrics.PacketsTotal, dryRep.Metrics.PacketsTotal)
	}
	if writeRep.Metrics.PacketsTransformed != dryRep.Metrics.PacketsTransformed {
		t.Fatalf("transformed write=%d dry=%d", writeRep.Metrics.PacketsTransformed, dryRep.Metrics.PacketsTransformed)
	}
	for _, k := range metrics.KnownSanitizationKeys {
		if writeRep.Metrics.Sanitization[k] != dryRep.Metrics.Sanitization[k] {
			t.Fatalf("sanitization[%s] write=%d dry=%d", k,
				writeRep.Metrics.Sanitization[k], dryRep.Metrics.Sanitization[k])
		}
	}
	if dryRep.Metrics.BytesWritten != 0 {
		t.Fatalf("dry-run bytes_written=%d want 0", dryRep.Metrics.BytesWritten)
	}
}
