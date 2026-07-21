package metrics_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/deeproot/cpni-strip/internal/metrics"
)

func TestWriteJSON_StableSchema(t *testing.T) {
	var buf bytes.Buffer
	r := metrics.Report{
		Timestamp:   "2026-07-21T00:00:00Z",
		ToolVersion: "test",
		Status:      "SUCCESS",
		Mode:        "mask",
		Metrics:     metrics.NewCollector().Snapshot(),
	}
	if err := metrics.WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	var decoded metrics.Report
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	decoded.Metrics.EnsureSchema()
	for _, k := range metrics.KnownSanitizationKeys {
		if _, ok := decoded.Metrics.Sanitization[k]; !ok {
			t.Fatalf("missing %s", k)
		}
	}
	for _, k := range metrics.KnownWarningKeys {
		if _, ok := decoded.Metrics.Warnings[k]; !ok {
			t.Fatalf("missing warning %s", k)
		}
	}
}
