package crypto_test

import (
	"testing"

	"github.com/deeproot/cpni-strip/internal/crypto"
)

func TestCryptoPAn_PrefixPreserving24(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef") // 32 bytes
	pan := crypto.NewCryptoPAn(key, nil)

	a := [4]byte{203, 0, 113, 1}
	b := [4]byte{203, 0, 113, 99}
	c := [4]byte{203, 0, 114, 1}

	aa := pan.AnonymizeIPv4(a)
	ab := pan.AnonymizeIPv4(b)
	ac := pan.AnonymizeIPv4(c)

	// Same /24 → same anonymized /24
	if aa[0] != ab[0] || aa[1] != ab[1] || aa[2] != ab[2] {
		t.Fatalf("/24 not preserved: %v vs %v", aa, ab)
	}
	if aa[3] == ab[3] {
		t.Fatalf("host bits should differ: %v vs %v", aa, ab)
	}
	// Different /24 → different anonymized /24
	if aa[0] == ac[0] && aa[1] == ac[1] && aa[2] == ac[2] {
		t.Fatalf("different /24 should not share anonymized /24: %v vs %v", aa, ac)
	}
	// Deterministic
	if pan.AnonymizeIPv4(a) != aa {
		t.Fatal("not deterministic")
	}
}

func TestCryptoPAn_PreserveSubnets(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	pan := crypto.NewCryptoPAn(key, []string{"10.0.0.0/8"})

	in := [4]byte{10, 1, 2, 3}
	out := pan.AnonymizeIPv4(in)
	if out != in {
		t.Fatalf("10/8 should be preserved: got %v", out)
	}
	pub := [4]byte{8, 8, 8, 8}
	anon := pan.AnonymizeIPv4(pub)
	if anon == pub {
		t.Fatal("public IP should be anonymized")
	}
}

func TestCryptoPAn_IPv6Prefix(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	pan := crypto.NewCryptoPAn(key, nil)
	var a, b [16]byte
	a[0], a[1] = 0x20, 0x01
	b[0], b[1] = 0x20, 0x01
	a[15] = 1
	b[15] = 2
	aa := pan.AnonymizeIPv6(a)
	ab := pan.AnonymizeIPv6(b)
	// Share at least the first bit decisions for shared prefix — check first 16 bits of /16
	if aa[0] != ab[0] || aa[1] != ab[1] {
		t.Fatalf("IPv6 /16 prefix not preserved: %v vs %v", aa, ab)
	}
}
