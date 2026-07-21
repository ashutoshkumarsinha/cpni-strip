package testutil

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/deeproot/cpni-strip/internal/pcapio"
)

// LoadPCAP reads all packets from a capture file.
func LoadPCAP(t *testing.T, path string) (pcapio.Format, uint32, []*pcapio.Packet) {
	t.Helper()
	r, err := pcapio.OpenReader(path)
	if err != nil {
		t.Fatalf("OpenReader(%s): %v", path, err)
	}
	defer r.Close()

	var pkts []*pcapio.Packet
	for {
		p, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		pkts = append(pkts, p)
	}
	return r.Format(), r.LinkType(), pkts
}

// WriteTempPCAPNG writes packets to a temp PCAPNG and returns its path.
func WriteTempPCAPNG(t *testing.T, linkType uint32, pkts []*pcapio.Packet) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "out.pcapng")
	w, err := pcapio.OpenWriter(path, pcapio.FormatPCAPNG, linkType)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	for _, p := range pkts {
		if err := w.Write(p); err != nil {
			_ = w.Close()
			t.Fatalf("Write: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return path
}

// WriteTempPCAP writes packets to a temp classic PCAP and returns its path.
func WriteTempPCAP(t *testing.T, linkType uint32, pkts []*pcapio.Packet) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "out.pcap")
	w, err := pcapio.OpenWriter(path, pcapio.FormatPCAP, linkType)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	for _, p := range pkts {
		if err := w.Write(p); err != nil {
			_ = w.Close()
			t.Fatalf("Write: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return path
}

// MustSalt returns a fixed 32-byte salt for deterministic hash tests.
func MustSalt(t *testing.T) []byte {
	t.Helper()
	return bytes.Repeat([]byte{0xA5}, 32)
}

// WriteSaltFile writes MustSalt bytes to a temp file and returns the path.
func WriteSaltFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.salt")
	if err := os.WriteFile(path, MustSalt(t), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// AssertNoMatch fails if pattern appears in the file bytes.
func AssertNoMatch(t *testing.T, path, pattern string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(pattern)) {
		t.Fatalf("pattern %q still present in %s", pattern, path)
	}
}
