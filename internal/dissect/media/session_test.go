package media_test

import (
	"testing"

	"github.com/deeproot/cpni-strip/internal/dissect/media"
)

func TestLearnSDPPorts(t *testing.T) {
	tbl := media.NewTable(300)
	sdp := []byte("v=0\r\nm=audio 49170 RTP/AVP 0\r\na=rtcp:49171\r\n")
	tbl.LearnSDP(sdp)
	kind, ok := tbl.Lookup(0, 49170)
	if !ok || kind != media.KindRTP {
		t.Fatalf("RTP port lookup ok=%v kind=%v", ok, kind)
	}
	kind, ok = tbl.Lookup(49171, 0)
	if !ok || kind != media.KindRTCP {
		t.Fatalf("RTCP port lookup ok=%v kind=%v", ok, kind)
	}
}

func TestBYEClears(t *testing.T) {
	tbl := media.NewTable(300)
	invite := []byte("INVITE sip:a@b SIP/2.0\r\nContent-Type: application/sdp\r\nContent-Length: 28\r\n\r\nm=audio 4000 RTP/AVP 0\r\n")
	tbl.LearnFromSIP(invite)
	if _, ok := tbl.Lookup(0, 4000); !ok {
		t.Fatal("expected port after INVITE")
	}
	bye := []byte("BYE sip:a@b SIP/2.0\r\nContent-Length: 0\r\n\r\n")
	tbl.LearnFromSIP(bye)
	if _, ok := tbl.Lookup(0, 4000); ok {
		t.Fatal("ports should clear on BYE")
	}
}
