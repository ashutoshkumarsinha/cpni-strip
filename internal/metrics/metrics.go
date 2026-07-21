package metrics

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Report is the compliance audit payload emitted on stderr (§6.2).
type Report struct {
	Timestamp           string   `json:"timestamp"`
	ToolVersion         string   `json:"tool_version"`
	Status              string   `json:"status"`
	Input               PathInfo `json:"input"`
	Output              PathInfo `json:"output"`
	Profile             string   `json:"profile,omitempty"`
	Mode                string   `json:"mode"`
	Metrics             Counters `json:"metrics"`
	ExecutionDurationMs int64    `json:"execution_duration_ms"`
	ThroughputPPS       float64  `json:"throughput_pps,omitempty"`
	SaltFingerprint     string   `json:"salt_fingerprint,omitempty"`
}

type PathInfo struct {
	Path    string `json:"path"`
	Format  string `json:"format,omitempty"`
	Packets uint64 `json:"packets,omitempty"`
}

type Counters struct {
	PacketsTotal       uint64            `json:"packets_total"`
	PacketsTransformed uint64            `json:"packets_transformed"`
	PacketsSkipped     uint64            `json:"packets_skipped"`
	BytesRead          uint64            `json:"bytes_read"`
	BytesWritten       uint64            `json:"bytes_written"`
	Sanitization       map[string]uint64 `json:"sanitization_counts"`
	Warnings           map[string]uint64 `json:"warnings"`
}

// Collector accumulates counters during a run (safe for concurrent writers).
type Collector struct {
	mu    sync.Mutex
	start time.Time
	c     Counters
}

func NewCollector() *Collector {
	return &Collector{
		start: time.Now(),
		c: Counters{
			Sanitization: map[string]uint64{},
			Warnings:     map[string]uint64{},
		},
	}
}

func (c *Collector) Add(key string, n uint64) {
	c.mu.Lock()
	c.c.Sanitization[key] += n
	c.mu.Unlock()
}

func (c *Collector) Warn(key string, n uint64) {
	c.mu.Lock()
	c.c.Warnings[key] += n
	c.mu.Unlock()
}

func (c *Collector) SetPackets(total, transformed, skipped uint64) {
	c.mu.Lock()
	c.c.PacketsTotal = total
	c.c.PacketsTransformed = transformed
	c.c.PacketsSkipped = skipped
	c.mu.Unlock()
}

func (c *Collector) SetBytes(read, written uint64) {
	c.mu.Lock()
	c.c.BytesRead = read
	c.c.BytesWritten = written
	c.mu.Unlock()
}

func (c *Collector) Snapshot() Counters {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.c
	out.Sanitization = copyMap(c.c.Sanitization)
	out.Warnings = copyMap(c.c.Warnings)
	return out
}

func (c *Collector) Duration() time.Duration {
	return time.Since(c.start)
}

func copyMap(m map[string]uint64) map[string]uint64 {
	n := make(map[string]uint64, len(m))
	for k, v := range m {
		n[k] = v
	}
	return n
}

// WriteJSON emits a single-line JSON report with a stable §6.2 counter schema.
func WriteJSON(w io.Writer, r Report) error {
	r.Metrics.EnsureSchema()
	enc := json.NewEncoder(w)
	return enc.Encode(r)
}

func NowUTC() string {
	return time.Now().UTC().Format(time.RFC3339)
}
