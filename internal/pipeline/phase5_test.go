package pipeline_test

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/dissect/gtp"
	"github.com/deeproot/cpni-strip/internal/dissect/isup"
	"github.com/deeproot/cpni-strip/internal/dissect/layers"
	"github.com/deeproot/cpni-strip/internal/dissect/radius"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/pipeline"
	"github.com/deeproot/cpni-strip/internal/testutil"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// T5.1 — RADIUS User-Name / Calling-Station-Id masked.
func TestRADIUS_UserNameMasked(t *testing.T) {
	msg := buildRADIUSAccessRequest(
		[]byte("user+12025550143"),
		[]byte("12025550999"),
	)
	in := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{pktUDPv4(msg, 20000, 1812)})
	out := filepath.Join(t.TempDir(), "rad.pcap")
	col := metrics.NewCollector()
	_, err := pipeline.Run(pipeline.Options{
		Input: in, Output: out, Mode: config.ModeMask, Engine: config.DefaultEngine(),
	}, col)
	if err != nil {
		t.Fatal(err)
	}
	_, _, pkts := testutil.LoadPCAP(t, out)
	f, _ := layers.Parse(pkts[0].Data, 1)
	payload := pkts[0].Data[f.Payload:]
	if bytes.Contains(payload, []byte("12025550143")) || bytes.Contains(payload, []byte("12025550999")) {
		t.Fatalf("CPNI remains in RADIUS: %q", payload[20:])
	}
	if col.Snapshot().Sanitization["radius_attributes_dropped"] < 2 {
		t.Fatalf("metric=%v", col.Snapshot().Sanitization)
	}
	// Structure intact
	if !radius.LooksLike(payload) {
		t.Fatal("RADIUS shape broken")
	}
	writeFixture(t, in, "radius_access.pcap")
}

func TestRADIUS_UnitSanitize(t *testing.T) {
	msg := buildRADIUSAccessRequest([]byte("alice"), []byte("12025550100"))
	stats, err := radius.SanitizeMessage(msg, radius.SanitizeOptions{Action: transform.ActionMask, MaskChar: 'X'})
	if err != nil {
		t.Fatal(err)
	}
	if stats.AttrsMasked < 2 {
		t.Fatalf("masked=%d", stats.AttrsMasked)
	}
	if bytes.Contains(msg, []byte("alice")) || bytes.Contains(msg, []byte("12025550100")) {
		t.Fatal("values remain")
	}
}

// T5.2 — GTP Create Session IMSI/MSISDN masked; TEID identical.
func TestGTP_CreateSession(t *testing.T) {
	const teid = uint32(0xAABBCCDD)
	imsi := []byte{0x64, 0x10, 0x32, 0x54, 0x76, 0x98, 0xF0} // TBCD IMSI-ish
	msisdn := []byte{0x21, 0x02, 0x55, 0x50, 0x91}
	msg := buildGTPv2CreateSession(teid, imsi, msisdn)
	in := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{pktUDPv4(msg, 2123, 2123)})
	out := filepath.Join(t.TempDir(), "gtp.pcap")
	col := metrics.NewCollector()
	_, err := pipeline.Run(pipeline.Options{
		Input: in, Output: out, Mode: config.ModeMask, Engine: config.DefaultEngine(),
	}, col)
	if err != nil {
		t.Fatal(err)
	}
	_, _, pkts := testutil.LoadPCAP(t, out)
	f, _ := layers.Parse(pkts[0].Data, 1)
	payload := pkts[0].Data[f.Payload:]
	gotTEID := binary.BigEndian.Uint32(payload[4:8])
	if gotTEID != teid {
		t.Fatalf("TEID changed: got %x want %x", gotTEID, teid)
	}
	if bytes.Equal(payload, msg) {
		t.Fatal("expected IE sanitization")
	}
	// Original IMSI bytes should not remain
	if bytes.Contains(payload, imsi) {
		t.Fatal("IMSI TBCD remains")
	}
	if col.Snapshot().Sanitization["gtp_ies_masked"] < 1 {
		t.Fatalf("metric=%v", col.Snapshot().Sanitization)
	}
	writeFixture(t, in, "gtp_create_session.pcap")
}

func TestGTP_UnitTEIDPreserved(t *testing.T) {
	teid := uint32(0x11223344)
	msg := buildGTPv2CreateSession(teid, []byte{0x21, 0x43, 0x65}, []byte{0x21, 0x02, 0x55})
	before := append([]byte(nil), msg...)
	stats, err := gtp.SanitizeMessage(msg, gtp.SanitizeOptions{Action: transform.ActionMask})
	if err != nil {
		t.Fatal(err)
	}
	if stats.IEsMasked < 1 {
		t.Fatalf("masked=%d", stats.IEsMasked)
	}
	if binary.BigEndian.Uint32(msg[4:8]) != teid {
		t.Fatal("header TEID changed")
	}
	if !stats.TEIDIntact {
		t.Fatal("TEIDIntact false")
	}
	_ = before
}

// T5.3 — ISUP IAM called/calling party BCD masked; still Q.763-shaped.
func TestISUP_IAM(t *testing.T) {
	msg := buildISUPIAM(
		[]byte{0x21, 0x02, 0x55, 0x50, 0xF9}, // called digits TBCD/BCD
		[]byte{0x21, 0x02, 0x55, 0x10, 0xF4}, // calling
	)
	in := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{pktUDPv4(msg, 2905, 2905)})
	out := filepath.Join(t.TempDir(), "isup.pcap")
	col := metrics.NewCollector()
	_, err := pipeline.Run(pipeline.Options{
		Input: in, Output: out, Mode: config.ModeMask, Engine: config.DefaultEngine(),
		Profile: &config.Profile{
			Protocols: config.ProtocolProfiles{
				ISUP: &config.ISUPProfile{
					Action:         "mask",
					ParameterCodes: []int{0x04, 0x0A},
				},
			},
		},
	}, col)
	if err != nil {
		t.Fatal(err)
	}
	_, _, pkts := testutil.LoadPCAP(t, out)
	f, _ := layers.Parse(pkts[0].Data, 1)
	payload := pkts[0].Data[f.Payload:]
	if !isup.LooksLike(payload) {
		t.Fatal("ISUP shape broken")
	}
	if payload[2] != isup.MsgIAM {
		t.Fatal("message type changed")
	}
	if bytes.Contains(payload, []byte{0x21, 0x02, 0x55, 0x50, 0xF9}) {
		t.Fatal("called digits remain")
	}
	if col.Snapshot().Sanitization["isup_parameters_masked"] < 1 {
		t.Fatalf("metric=%v", col.Snapshot().Sanitization)
	}
	writeFixture(t, in, "isup_iam.pcap")
}

func TestISUP_UnitDigitsMasked(t *testing.T) {
	called := []byte{0x21, 0x43}
	msg := buildISUPIAM(called, []byte{0x21, 0x01})
	stats, err := isup.SanitizeMessage(msg, isup.SanitizeOptions{Action: transform.ActionMask})
	if err != nil {
		t.Fatal(err)
	}
	if stats.ParamsMasked < 1 {
		t.Fatalf("masked=%d", stats.ParamsMasked)
	}
	if bytes.Contains(msg, called) {
		t.Fatal("called digits remain")
	}
}

// --- builders ---

func buildRADIUSAccessRequest(user, calling []byte) []byte {
	attrs := encodeRADIUSAttr(radius.AttrUserName, user)
	attrs = append(attrs, encodeRADIUSAttr(radius.AttrCallingStationID, calling)...)
	msg := make([]byte, 20+len(attrs))
	msg[0] = 1 // Access-Request
	msg[1] = 1 // ident
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(msg)))
	// authenticator zeros
	copy(msg[20:], attrs)
	return msg
}

func encodeRADIUSAttr(t byte, val []byte) []byte {
	a := make([]byte, 2+len(val))
	a[0] = t
	a[1] = byte(2 + len(val))
	copy(a[2:], val)
	return a
}

func buildGTPv2CreateSession(teid uint32, imsi, msisdn []byte) []byte {
	// Header with T=1: flags, type=32 (Create Session Request), length, TEID, seq
	ies := encodeGTPv2IE(gtp.IEv2IMSI, imsi)
	ies = append(ies, encodeGTPv2IE(gtp.IEv2MSISDN, msisdn)...)
	// F-TEID with TEID that must be preserved
	fteid := []byte{0x80, 0x11, 0x22, 0x33, 0x44, 0x0A, 0x00, 0x00, 0x01} // flags+teid+ipv4
	ies = append(ies, encodeGTPv2IE(gtp.IEv2FTEID, fteid)...)

	hdr := make([]byte, 12)
	hdr[0] = 0x48 // version=2, T=1
	hdr[1] = 32   // Create Session Request
	binary.BigEndian.PutUint32(hdr[4:8], teid)
	// seq at 8..10
	msgLen := len(hdr) - 4 + len(ies) // length excludes first 4 octets
	binary.BigEndian.PutUint16(hdr[2:4], uint16(msgLen))
	return append(hdr, ies...)
}

func encodeGTPv2IE(t byte, val []byte) []byte {
	ie := make([]byte, 4+len(val))
	ie[0] = t
	binary.BigEndian.PutUint16(ie[1:3], uint16(len(val)))
	ie[3] = 0 // instance
	copy(ie[4:], val)
	return ie
}

func buildISUPIAM(calledDigits, callingDigits []byte) []byte {
	// Build IAM with called (mandatory var) + calling (optional 0x0A).
	calledContent := append([]byte{0x80, 0x10}, calledDigits...)
	callingContent := append([]byte{0x00, 0x11}, callingDigits...)

	fixed := []byte{
		0x00,       // nature of connection
		0x00, 0x00, // forward call indicators
		0x0A, // calling party category
		0x00, // transmission medium
	}
	calledParam := append([]byte{byte(len(calledContent))}, calledContent...)
	callingParam := append([]byte{isup.ParamCallingPartyNumber, byte(len(callingContent))}, callingContent...)
	callingParam = append(callingParam, 0x00) // end of optional parameters

	// Pointers at indices 8 and 9; called starts at 10 → ptrCalled=1.
	// Optional starts at 10+len(calledParam) → ptrOptional = start - 9 - 1 = len(calledParam).
	ptrCalled := byte(1)
	ptrOptional := byte(len(calledParam))

	var b bytes.Buffer
	b.Write([]byte{0x01, 0x00}) // CIC
	b.WriteByte(isup.MsgIAM)
	b.Write(fixed)
	b.WriteByte(ptrCalled)
	b.WriteByte(ptrOptional)
	b.Write(calledParam)
	b.Write(callingParam)
	return b.Bytes()
}

func TestWritePhase5Fixtures(t *testing.T) {
	// Ensure fixtures exist under testdata/ (idempotent via other tests).
	dir := filepath.Clean(filepath.Join("..", "..", "testdata"))
	for _, name := range []string{"radius_access.pcap", "gtp_create_session.pcap", "isup_iam.pcap"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Logf("fixture %s not yet written (run T5.x tests first)", name)
		}
	}
}
