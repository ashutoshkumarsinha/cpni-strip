package transform_test

import (
	"bytes"
	"testing"

	"github.com/deeproot/cpni-strip/internal/crypto"
	"github.com/deeproot/cpni-strip/internal/transform"
)

func TestNormalizeE164(t *testing.T) {
	a := transform.NormalizeE164([]byte("+12025550199"))
	b := transform.NormalizeE164([]byte("12025550199"))
	if !bytes.Equal(a, b) {
		t.Fatalf("%q vs %q", a, b)
	}
	if string(a) != "12025550199" {
		t.Fatalf("got %q", a)
	}
	// Non-phone left intact
	c := transform.NormalizeE164([]byte("alice"))
	if string(c) != "alice" {
		t.Fatalf("non-phone got %q", c)
	}
}

// T6.2 — normalize_e164: +12025550199 and 12025550199 → same HMAC.
func TestHashNormalizeE164Equivalent(t *testing.T) {
	salt := []byte("0123456789abcdef0123456789abcdef")
	h := &crypto.HMACHasher{Salt: salt}
	eng := &transform.Engine{Hasher: h, NormalizeE164: true, MaskChar: 'X'}

	buf1 := []byte("+12025550199")
	b2 := []byte("12025550199")
	f1 := []transform.FieldRef{{Offset: 0, Len: len(buf1), Encoding: transform.EncodingUTF8, Kind: "t"}}
	f2 := transform.FieldRef{Offset: 0, Len: len(b2), Encoding: transform.EncodingUTF8, Kind: "t"}

	r1, err := eng.Apply(buf1, f1, transform.ActionHash)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := eng.Apply(b2, []transform.FieldRef{f2}, transform.ActionHash)
	if err != nil {
		t.Fatal(err)
	}
	if !r1.Transformed || !r2.Transformed {
		t.Fatal("expected transforms")
	}
	// Digests truncated to respective field lengths — shared prefix of min len must match.
	n := len(b2)
	if len(buf1) < n {
		n = len(buf1)
	}
	if !bytes.Equal(buf1[:n], b2[:n]) {
		t.Fatalf("digests differ: %q vs %q", buf1, b2)
	}
}
