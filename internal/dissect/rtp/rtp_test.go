package rtp_test

import (
	"testing"

	"github.com/deeproot/cpni-strip/internal/dissect/rtp"
)

func TestTruncatePayload(t *testing.T) {
	hdr := make([]byte, 12)
	hdr[0] = 0x80 // V=2
	hdr[1] = 0    // PT=0 PCMU
	payload := append(hdr, bytesOf(100)...)
	out, n, ok := rtp.TruncatePayload(payload)
	if !ok || n != 100 || len(out) != 12 {
		t.Fatalf("ok=%v n=%d len=%d", ok, n, len(out))
	}
}

func TestHeaderLenWithExtension(t *testing.T) {
	b := make([]byte, 12+4+8+20) // hdr + ext hdr + 2 words + payload
	b[0] = 0x90                  // V=2, X=1
	b[14] = 0
	b[15] = 2 // extension length = 2 words
	n := rtp.HeaderLen(b)
	if n != 12+4+8 {
		t.Fatalf("header len=%d want %d", n, 24)
	}
}

func bytesOf(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}
