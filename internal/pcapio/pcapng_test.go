package pcapio_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/testutil"
)

// T0.1 — Round-trip minimal PCAPNG EPB; CapLen preserved.
func TestPCAPNGRoundTrip_PreservesCapLen(t *testing.T) {
	payload := bytes.Repeat([]byte{0xAB}, 61) // not multiple of 4 → exercises padding
	in := []*pcapio.Packet{{
		TimestampS: 1_700_000_000,
		TimestampU: 123456,
		CapLen:     uint32(len(payload)),
		WireLen:    uint32(len(payload)),
		Data:       payload,
		LinkType:   1,
	}}

	path := testutil.WriteTempPCAPNG(t, 1, in)

	format, linkType, out := testutil.LoadPCAP(t, path)
	if format != pcapio.FormatPCAPNG {
		t.Fatalf("format=%v want pcapng", format)
	}
	if linkType != 1 {
		t.Fatalf("linkType=%d want 1", linkType)
	}
	if len(out) != 1 {
		t.Fatalf("packets=%d want 1", len(out))
	}
	if out[0].CapLen != uint32(len(payload)) {
		t.Fatalf("CapLen=%d want %d", out[0].CapLen, len(payload))
	}
	if out[0].WireLen != uint32(len(payload)) {
		t.Fatalf("WireLen=%d want %d", out[0].WireLen, len(payload))
	}
	if !bytes.Equal(out[0].Data, payload) {
		t.Fatalf("payload mismatch")
	}
}

func TestPCAPNGRoundTrip_MultiplePackets(t *testing.T) {
	var in []*pcapio.Packet
	for i := 0; i < 5; i++ {
		data := bytes.Repeat([]byte{byte(i)}, 10+i)
		in = append(in, &pcapio.Packet{
			TimestampS: uint32(i),
			TimestampU: uint32(i * 1000),
			CapLen:     uint32(len(data)),
			WireLen:    uint32(len(data)),
			Data:       data,
			LinkType:   1,
		})
	}
	path := testutil.WriteTempPCAPNG(t, 1, in)
	_, _, out := testutil.LoadPCAP(t, path)
	if len(out) != len(in) {
		t.Fatalf("got %d packets want %d", len(out), len(in))
	}
	for i := range in {
		if !bytes.Equal(out[i].Data, in[i].Data) {
			t.Fatalf("packet %d data mismatch", i)
		}
	}
}

func TestOpenReader_UnrecognizedMagic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.pcap")
	if err := os.WriteFile(path, []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00}, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := pcapio.OpenReader(path)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "magic") {
		t.Fatalf("want magic error, got %v", err)
	}
}
