package ipfrag_test

import (
	"encoding/binary"
	"testing"

	"github.com/deeproot/cpni-strip/internal/dissect/ipfrag"
)

func TestReassembleTwoFragments(t *testing.T) {
	r := ipfrag.New(1<<20, 300)
	// Two fragments of UDP-ish payload "HELLOWORLD!!!!" (14 bytes) → 8 + 6
	full := []byte("HELLOWORLD!!!!")
	ip1 := buildFrag(true, 0, full[:8])
	ip2 := buildFrag(false, 1, full[8:]) // offset 1 * 8 = 8

	res1 := r.Feed(nil, ip1)
	if !res1.Unreassembled || len(res1.Complete) != 0 {
		t.Fatalf("first frag: %+v", res1)
	}
	res2 := r.Feed(nil, ip2)
	if len(res2.Complete) == 0 {
		t.Fatal("expected complete datagram")
	}
	payload := res2.Complete[20:] // after IP header
	if string(payload) != string(full) {
		t.Fatalf("payload=%q", payload)
	}
}

func TestBudgetExceeded(t *testing.T) {
	r := ipfrag.New(16, 300) // tiny
	ip1 := buildFrag(true, 0, make([]byte, 64))
	res := r.Feed(nil, ip1)
	if !res.BudgetExceeded || !res.Unreassembled {
		t.Fatalf("want budget exceeded: %+v", res)
	}
}

func buildFrag(more bool, offsetWords uint16, payload []byte) []byte {
	ip := make([]byte, 20+len(payload))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[4:], 0x1234) // id
	flags := offsetWords
	if more {
		flags |= 0x2000
	}
	binary.BigEndian.PutUint16(ip[6:], flags)
	ip[9] = 17
	copy(ip[12:], []byte{10, 0, 0, 1})
	copy(ip[16:], []byte{10, 0, 0, 2})
	copy(ip[20:], payload)
	return ip
}
