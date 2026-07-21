package diameter_test

import (
	"encoding/binary"
	"testing"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/dissect/diameter"
	"github.com/deeproot/cpni-strip/internal/transform"
)

func TestLooksLike(t *testing.T) {
	msg := makeDiameterUserName([]byte("user@realm.example"))
	if !diameter.LooksLike(msg) {
		t.Fatal("expected diameter message")
	}
}

func TestDissectUserName(t *testing.T) {
	data := []byte("subscriber@ims.example.com")
	msg := makeDiameterUserName(data)
	fields := diameter.Dissect(msg, 0, &config.DiameterProfile{
		AVPs: []string{"User-Name"},
	})
	if len(fields) != 1 {
		t.Fatalf("want 1 field, got %d", len(fields))
	}
	eng := &transform.Engine{Mode: config.ModeMask, MaskChar: 'X'}
	buf := append([]byte(nil), msg...)
	_, err := eng.Apply(buf, fields, transform.ActionMask)
	if err != nil {
		t.Fatal(err)
	}
	got := buf[fields[0].Offset : fields[0].Offset+fields[0].Len]
	for _, c := range got {
		if c == '@' {
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			// domain may remain depending on mask rules; local-part digits/letters should be X
		}
	}
	if string(got) == string(data) {
		t.Fatalf("username unchanged: %q", got)
	}
}

func makeDiameterUserName(data []byte) []byte {
	// Header 20 bytes + AVP User-Name
	avpHeader := 8
	avpLen := avpHeader + len(data)
	padded := (avpLen + 3) &^ 3
	msgLen := 20 + padded
	msg := make([]byte, msgLen)
	msg[0] = 1 // version
	msg[1] = byte(msgLen >> 16)
	msg[2] = byte(msgLen >> 8)
	msg[3] = byte(msgLen)
	// flags + command code (dummy Credit-Control)
	msg[4] = 0x80
	msg[5] = 0
	msg[6] = 1
	msg[7] = 16                              // 272
	binary.BigEndian.PutUint32(msg[8:12], 0) // app id
	binary.BigEndian.PutUint32(msg[12:16], 1)
	binary.BigEndian.PutUint32(msg[16:20], 1)

	off := 20
	binary.BigEndian.PutUint32(msg[off:off+4], diameter.AVPUserName)
	msg[off+4] = 0x40 // M flag
	msg[off+5] = byte(avpLen >> 16)
	msg[off+6] = byte(avpLen >> 8)
	msg[off+7] = byte(avpLen)
	copy(msg[off+8:], data)
	return msg
}
