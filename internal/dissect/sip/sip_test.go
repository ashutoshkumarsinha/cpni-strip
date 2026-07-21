package sip_test

import (
	"bytes"
	"testing"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/dissect/sip"
	"github.com/deeproot/cpni-strip/internal/transform"
)

func TestLooksLike(t *testing.T) {
	if !sip.LooksLike([]byte("INVITE sip:+12025550143@ims.example.com SIP/2.0\r\n")) {
		t.Fatal("expected INVITE to look like SIP")
	}
	if !sip.LooksLike([]byte("SIP/2.0 200 OK\r\n")) {
		t.Fatal("expected response to look like SIP")
	}
	if sip.LooksLike([]byte("GET / HTTP/1.1\r\n")) {
		t.Fatal("HTTP must not look like SIP")
	}
}

func TestDissectUserinfo(t *testing.T) {
	msg := []byte("INVITE sip:+12025550143@ims.example.com SIP/2.0\r\n" +
		"From: \"Alice\" <sip:+12025550143@ims.example.com>;tag=a9B8\r\n" +
		"To: <sip:+12025550999@10.0.1.5;user=phone>\r\n" +
		"Call-ID: abc123@host\r\n" +
		"\r\n")
	prof := &config.SIPProfile{
		TargetHeaders:  []string{"From", "To"},
		PreserveDomain: true,
	}
	fields := sip.Dissect(msg, 0, prof)
	if len(fields) < 2 {
		t.Fatalf("expected userinfo fields, got %d", len(fields))
	}

	eng := &transform.Engine{Mode: config.ModeMask, MaskChar: 'X'}
	buf := append([]byte(nil), msg...)
	res, err := eng.Apply(buf, fields, transform.ActionMask)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Transformed {
		t.Fatal("expected transform")
	}
	if bytes.Contains(buf, []byte("+12025550143")) {
		t.Fatalf("CPNI still present: %s", buf)
	}
	if !bytes.Contains(buf, []byte("@ims.example.com")) {
		t.Fatal("domain should be preserved")
	}
}
