package sip_test

import (
	"testing"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/dissect/sip"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// T9.1 — Fuzz SIP sanitization: mutated inputs must not panic.
func FuzzSanitizeMessage(f *testing.F) {
	seed := []byte("INVITE sip:+12025550143@ims.example.com SIP/2.0\r\n" +
		"From: \"Alice\" <sip:+12025550143@ims.example.com>;tag=a\r\n" +
		"To: <sip:bob@ims.example.com>\r\n" +
		"Call-ID: fuzz@host\r\n" +
		"Content-Length: 0\r\n\r\n")
	f.Add(seed)
	f.Add([]byte("REGISTER sip:ims SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
	f.Add([]byte(""))
	f.Add([]byte{0xff, 0x00, 0x01})
	f.Fuzz(func(t *testing.T, msg []byte) {
		_, _, _ = sip.SanitizeMessage(msg, sip.SanitizeOptions{
			Action:   transform.ActionMask,
			MaskChar: 'X',
			Profile: &config.SIPProfile{
				Action:         "mask",
				PreserveDomain: true,
				PreserveCallID: true,
				ScanBodies:     true,
				TargetHeaders:  []string{"From", "To", "Contact", "P-Asserted-Identity"},
			},
		})
		_, _, _ = sip.SanitizeMessage(msg, sip.SanitizeOptions{
			Action:            transform.ActionStrip,
			AllowLengthChange: true,
		})
	})
}

func FuzzReassemblerFeed(f *testing.F) {
	f.Add([]byte("INVITE sip:a@b SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
	f.Add([]byte("not sip"))
	f.Fuzz(func(t *testing.T, chunk []byte) {
		r := sip.NewReassembler(1<<20, 60)
		_, _ = r.Feed(sip.FlowKey{SrcPort: 1, DstPort: 5060}, chunk)
	})
}
