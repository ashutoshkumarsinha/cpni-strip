package diameter_test

import (
	"testing"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/dissect/diameter"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// T9.1 — Fuzz Diameter parse/sanitize: mutated AVP trees must not panic.
func FuzzSanitizeMessage(f *testing.F) {
	seed := makeDiameterUserName([]byte("user@realm.example"))
	f.Add(seed)
	f.Add([]byte{1, 0, 0, 20})
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, msg []byte) {
		_, _ = diameter.ParseMessage(msg, 0)
		_, _, _ = diameter.SanitizeMessage(msg, 0, diameter.SanitizeOptions{
			Action:   transform.ActionMask,
			MaskChar: 'X',
			Profile: &config.DiameterProfile{
				AVPs:             []string{"User-Name", "MSISDN", "Public-Identity"},
				StripAuthVectors: true,
			},
		})
		_, _, _ = diameter.SanitizeMessage(msg, 0, diameter.SanitizeOptions{
			Action: transform.ActionStrip,
			Profile: &config.DiameterProfile{
				AllowLengthChange: true,
				AVPs:              []string{"User-Name"},
			},
		})
	})
}

func FuzzParseAVPs(f *testing.F) {
	seed := makeDiameterUserName([]byte("a@b"))
	f.Add(seed)
	f.Fuzz(func(t *testing.T, buf []byte) {
		if len(buf) < 20 {
			return
		}
		length := int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
		if length < 20 || length > len(buf) {
			length = len(buf)
		}
		_, _ = diameter.ParseAVPs(buf, 20, length, true)
	})
}
