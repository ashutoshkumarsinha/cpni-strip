package rtcp_test

import (
	"encoding/binary"
	"testing"

	"github.com/deeproot/cpni-strip/internal/dissect/rtcp"
)

func TestSanitizeSDES_ZerosCNAME(t *testing.T) {
	// Compound: SR (empty-ish) + SDES with CNAME
	sr := make([]byte, 28) // SR with no report blocks: RC=0, length=6 (7*4=28)
	sr[0] = 0x80           // V=2, RC=0
	sr[1] = 200            // SR
	binary.BigEndian.PutUint16(sr[2:], 6)
	binary.BigEndian.PutUint32(sr[4:], 0x11111111) // SSRC
	// sender info zeros ok
	copy(sr[20:], []byte{0xAA, 0xBB, 0xCC, 0xDD}) // octet count marker

	cname := []byte("user@host.example.com")
	sdesBody := []byte{1, byte(len(cname))} // CNAME + len
	sdesBody = append(sdesBody, cname...)
	sdesBody = append(sdesBody, 0) // END
	for len(sdesBody)%4 != 0 {
		sdesBody = append(sdesBody, 0)
	}
	sdes := make([]byte, 8+len(sdesBody))
	sdes[0] = 0x81 // V=2, SC=1
	sdes[1] = 202
	binary.BigEndian.PutUint16(sdes[2:], uint16((len(sdes)/4)-1))
	binary.BigEndian.PutUint32(sdes[4:], 0x11111111)
	copy(sdes[8:], sdesBody)

	pkt := append(sr, sdes...)
	n := rtcp.Sanitize(pkt)
	if n < 1 {
		t.Fatal("expected bytes zeroed")
	}
	// SR octet count preserved
	if pkt[20] != 0xAA || pkt[21] != 0xBB || pkt[22] != 0xCC || pkt[23] != 0xDD {
		t.Fatalf("SR stats corrupted: %v", pkt[20:24])
	}
	// CNAME value zeroed (after type+len at offset 8+0 of sdes → pkt offset 28+8=36)
	cnameOff := len(sr) + 8 + 2
	for i := 0; i < len(cname); i++ {
		if pkt[cnameOff+i] != 0 {
			t.Fatalf("CNAME byte %d not zero: %q", i, pkt[cnameOff:cnameOff+len(cname)])
		}
	}
}
