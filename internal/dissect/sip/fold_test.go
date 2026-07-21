package sip_test

import (
	"bytes"
	"testing"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/dissect/sip"
	"github.com/deeproot/cpni-strip/internal/transform"
)

func TestFoldedHeaderUserinfo(t *testing.T) {
	msg := []byte("INVITE sip:bob@ex.com SIP/2.0\r\n" +
		"From: \"Alice\"\r\n" +
		" <sip:+12025550143@ims.example.com>;tag=a9B8\r\n" +
		"\r\n")
	out, stats, err := sip.SanitizeMessage(msg, sip.SanitizeOptions{
		Action: transform.ActionMask, MaskChar: 'X',
		Profile: &config.SIPProfile{
			TargetHeaders:  []string{"From"},
			PreserveDomain: true,
			ScanBodies:     false,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.URIsObfuscated < 1 && stats.DisplayMasked < 1 {
		t.Fatalf("expected folded From sanitized, stats=%+v out=%s", stats, out)
	}
	if bytes.Contains(out, []byte("+12025550143")) {
		t.Fatalf("E.164 remains: %s", out)
	}
	if !bytes.Contains(out, []byte("@ims.example.com")) {
		t.Fatal("domain lost")
	}
}
