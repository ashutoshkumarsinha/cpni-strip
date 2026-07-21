package sip_test

import (
	"github.com/deeproot/cpni-strip/internal/dissect/sip"
	"testing"
)

func TestContentLengthParseViaReasm(t *testing.T) {
	body := []byte("v=0\r\no=a 1 1 IN IP4 1.1.1.1\r\n")
	msg := append([]byte("INVITE sip:a@b SIP/2.0\r\nContent-Length: "+itoa(len(body))+"\r\n\r\n"), body...)
	r := sip.NewReassembler(1<<20, 300)
	key := sip.FlowKey{SrcPort: 1, DstPort: 2}
	msgs, _ := r.Feed(key, msg)
	if len(msgs) != 1 {
		t.Fatalf("msgs=%d", len(msgs))
	}
	if len(msgs[0]) != len(msg) {
		t.Fatalf("got %d want %d", len(msgs[0]), len(msg))
	}
}
