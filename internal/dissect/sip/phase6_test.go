package sip_test

import (
	"bytes"
	"testing"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/dissect/sip"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// T6.1 — Strip SIP From → sip:anonymous@… when domain preserved.
func TestStripFromAnonymous(t *testing.T) {
	msg := []byte("INVITE sip:bob@ex.com SIP/2.0\r\n" +
		"From: <sip:+12025550143@ims.example.com>;tag=a9B8\r\n" +
		"To: <sip:+12025550999@ims.example.com>\r\n" +
		"Call-ID: c1\r\n" +
		"Content-Length: 0\r\n\r\n")
	out, stats, err := sip.SanitizeMessage(msg, sip.SanitizeOptions{
		Action:            transform.ActionStrip,
		AllowLengthChange: true,
		PreserveCallID:    true,
		Profile: &config.SIPProfile{
			PreserveDomain: true,
			TargetHeaders:  []string{"From", "To"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.URIsObfuscated < 1 {
		t.Fatalf("uris=%d", stats.URIsObfuscated)
	}
	if !bytes.Contains(out, []byte("sip:anonymous@ims.example.com")) {
		t.Fatalf("expected anonymous@domain, got:\n%s", out)
	}
	if bytes.Contains(out, []byte("+12025550143")) {
		t.Fatal("pre-image remains")
	}
	// Domain preserved
	if !bytes.Contains(out, []byte("@ims.example.com")) {
		t.Fatal("domain lost")
	}
}
