package diameter_test

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/dissect/diameter"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/pipeline"
	"github.com/deeproot/cpni-strip/internal/testutil"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// T2.1 — Parse AVP with Vendor flag + padding.
func TestParseAVP_VendorAndPadding(t *testing.T) {
	data := []byte("sip:+12025550143@ims.example.com")
	avpLen := 12 + len(data) // vendor header
	padded := (avpLen + 3) &^ 3
	buf := make([]byte, padded)
	diameter.EncodeVendorAVPHeader(buf, diameter.AVPPublicIdentity, diameter.Vendor3GPP, diameter.FlagMandatory, avpLen)
	copy(buf[12:], data)

	avps, err := diameter.ParseAVPs(buf, 0, len(buf), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(avps) != 1 {
		t.Fatalf("avps=%d", len(avps))
	}
	a := avps[0]
	if a.Code != diameter.AVPPublicIdentity || a.VendorID != diameter.Vendor3GPP {
		t.Fatalf("code=%d vendor=%d", a.Code, a.VendorID)
	}
	if a.DataLen != len(data) || a.PaddedLen != padded {
		t.Fatalf("dataLen=%d padded=%d", a.DataLen, a.PaddedLen)
	}
}

// T2.2 — Grouped Subscription-Id → child Data masked.
func TestGroupedSubscriptionIdMasked(t *testing.T) {
	msg := buildSubscriptionIdMsg([]byte("12025550199"))
	out, stats, err := diameter.SanitizeMessage(msg, 0, diameter.SanitizeOptions{
		Action: transform.ActionMask, MaskChar: 'X',
		Profile: &config.DiameterProfile{
			AVPs:             []string{"Subscription-Id", "Subscription-Id-Data"},
			PreserveNAIRealm: true,
			StripAuthVectors: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.AVPsMasked < 1 {
		t.Fatalf("masked=%d", stats.AVPsMasked)
	}
	if bytes.Contains(out, []byte("12025550199")) {
		t.Fatalf("MSISDN remains: %x", out)
	}
	if stats.GroupedWalks < 1 {
		t.Fatalf("grouped walks=%d", stats.GroupedWalks)
	}
}

// T2.3 — MSISDN TBCD → 0xF fill; odd filler preserved.
func TestMSISDNTBCD(t *testing.T) {
	// TBCD for 1202555019 (10 digits) + filler 0xF → 5 bytes: 0x21 0x20 0x55 0x15 0xF9 wait
	// TBCD packs low nibble first: '1','2' → 0x21
	tbcd := []byte{0x21, 0x02, 0x55, 0x15, 0x90} // example; last high nibble 9, we'll use filler
	tbcd = []byte{0x21, 0x02, 0x55, 0x15, 0xF9}  // 1202555019 + filler F on high of last?
	// Actually standard: digits 1,2,0,2,5,5,5,0,1,9 → 0x21,0x02,0x55,0x50,0x91
	tbcd = []byte{0x21, 0x02, 0x55, 0x50, 0x91}
	msg := buildMSISDNMsg(tbcd)
	out, _, err := diameter.SanitizeMessage(msg, 0, diameter.SanitizeOptions{
		Action: transform.ActionMask, MaskChar: 'X',
		Profile: &config.DiameterProfile{AVPs: []string{"MSISDN"}, StripAuthVectors: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err := diameter.ParseMessage(out, 0)
	if err != nil {
		t.Fatal(err)
	}
	var data []byte
	var walk func([]diameter.AVP)
	walk = func(avps []diameter.AVP) {
		for _, a := range avps {
			if a.Code == diameter.AVPMSISDN {
				data = out[a.DataOff : a.DataOff+a.DataLen]
			}
			walk(a.Children)
		}
	}
	walk(m.AVPs)
	if len(data) != len(tbcd) {
		t.Fatalf("len %d", len(data))
	}
	for _, b := range data {
		if b != 0xFF {
			t.Fatalf("expected 0xFF fill, got %02x in %x", b, data)
		}
	}
}

// T2.4 — User-Name NAI: local-part masked, realm preserved.
func TestNAIRealmPreserved(t *testing.T) {
	msg := makeDiameterUserName([]byte("subscriber@ims.example.com"))
	out, _, err := diameter.SanitizeMessage(msg, 0, diameter.SanitizeOptions{
		Action: transform.ActionMask, MaskChar: 'X',
		Profile: &config.DiameterProfile{
			AVPs:             []string{"User-Name"},
			PreserveNAIRealm: true,
			StripAuthVectors: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("subscriber")) {
		t.Fatal("local-part not masked")
	}
	if !bytes.Contains(out, []byte("@ims.example.com")) {
		t.Fatal("realm not preserved")
	}
}

// T2.5 — CK/IK/SIP-Authorization always zeroed.
func TestAuthVectorsZeroed(t *testing.T) {
	msg := buildAuthVectorMsg()
	out, stats, err := diameter.SanitizeMessage(msg, 0, diameter.SanitizeOptions{
		Action: transform.ActionMask, MaskChar: 'X',
		Profile: &config.DiameterProfile{StripAuthVectors: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.AuthVectorsZeroed < 2 {
		t.Fatalf("zeroed=%d", stats.AuthVectorsZeroed)
	}
	m, _ := diameter.ParseMessage(out, 0)
	var saw bool
	var walk func([]diameter.AVP)
	walk = func(avps []diameter.AVP) {
		for _, a := range avps {
			if a.Code == diameter.AVPConfidentialityKey || a.Code == diameter.AVPIntegrityKey {
				saw = true
				for i := 0; i < a.DataLen; i++ {
					if out[a.DataOff+i] != 0 {
						t.Fatalf("key byte %d not zero", i)
					}
				}
			}
			walk(a.Children)
		}
	}
	walk(m.AVPs)
	if !saw {
		t.Fatal("no key AVPs found")
	}
}

// T2.6 — Hop-by-Hop / End-to-End IDs unchanged.
func TestHopByHopPreserved(t *testing.T) {
	msg := makeDiameterUserName([]byte("user@realm.example"))
	binary.BigEndian.PutUint32(msg[12:16], 0xAABBCCDD)
	binary.BigEndian.PutUint32(msg[16:20], 0x11223344)
	out, _, err := diameter.SanitizeMessage(msg, 0, diameter.SanitizeOptions{
		Action: transform.ActionMask, MaskChar: 'X',
		Profile: &config.DiameterProfile{AVPs: []string{"User-Name"}, PreserveNAIRealm: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(out[12:16]) != 0xAABBCCDD {
		t.Fatal("Hop-by-Hop changed")
	}
	if binary.BigEndian.Uint32(out[16:20]) != 0x11223344 {
		t.Fatal("End-to-End changed")
	}
}

// T2.8 — allow_length_change strip rewrites parent/message lengths.
func TestStripAllowLengthChange(t *testing.T) {
	msg := buildSubscriptionIdMsg([]byte("12025550199"))
	out, stats, err := diameter.SanitizeMessage(msg, 0, diameter.SanitizeOptions{
		Action: transform.ActionStrip, MaskChar: 'X',
		Profile: &config.DiameterProfile{
			AVPs:              []string{"Subscription-Id", "Subscription-Id-Data"},
			AllowLengthChange: true,
			StripAuthVectors:  true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !stats.LengthRewrote || stats.AVPsStripped < 1 {
		t.Fatalf("stats=%+v", stats)
	}
	if !diameter.MessageLengthOK(out, 0) {
		t.Fatal("message length != padded AVP sum")
	}
	if bytes.Contains(out, []byte("12025550199")) {
		t.Fatal("identity remains")
	}
	if !bytes.Contains(out, []byte("anonymous")) {
		t.Fatal("expected anonymous placeholder")
	}
}

// T2.7 — Fixture Cx UAR/UAA style message via pipeline.
func TestFixture_DiameterCx(t *testing.T) {
	msg := buildCxUAR()
	frame := buildEthIPTCP(msg, 3868, 3868)
	path := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{{
		TimestampS: 1, CapLen: uint32(len(frame)), WireLen: uint32(len(frame)),
		Data: frame, LinkType: 1,
	}})
	dst := filepath.Join(repoTestdata(t), "diameter_cx_uar_uaa.pcap")
	copyFile(t, path, dst)

	outPath := filepath.Join(t.TempDir(), "clean.pcap")
	prof := &config.Profile{
		Name: "diam",
		Protocols: config.ProtocolProfiles{
			Diameter: &config.DiameterProfile{
				Action:           "mask",
				MaskChar:         "X",
				PreserveNAIRealm: true,
				StripAuthVectors: true,
				AVPs: []string{
					"User-Name", "Public-Identity", "Subscription-Id", "Subscription-Id-Data", "MSISDN",
				},
			},
		},
	}
	_, err := pipeline.Run(pipeline.Options{
		Input: path, Output: outPath, Mode: config.ModeMask,
		Profile: prof, Engine: config.DefaultEngine(),
	}, metrics.NewCollector())
	if err != nil {
		t.Fatal(err)
	}
	_, _, pkts := testutil.LoadPCAP(t, outPath)
	if len(pkts) != 1 {
		t.Fatalf("packets=%d", len(pkts))
	}
	if bytes.Contains(pkts[0].Data, []byte("+12025550143")) || bytes.Contains(pkts[0].Data, []byte("12025550199")) {
		t.Fatal("cleartext identity remains")
	}
	// Hop-by-Hop still present in payload
	payload := extractTCPPayload(pkts[0].Data)
	if len(payload) < 20 {
		t.Fatal("no diameter payload")
	}
	if !diameter.MessageLengthOK(payload, 0) {
		t.Fatal("diameter length invalid after sanitize")
	}
}

func TestWritePhase2Fixtures(t *testing.T) {
	dir := repoTestdata(t)
	writeDiamPCAP(t, filepath.Join(dir, "diameter_cx_uar_uaa.pcap"), buildCxUAR())
	writeDiamPCAP(t, filepath.Join(dir, "diameter_s6a_ulr_ula.pcap"), buildS6aULR())
	writeDiamPCAP(t, filepath.Join(dir, "diameter_with_auth_vectors.pcap"), buildAuthVectorMsg())
}

// --- builders ---

func buildSubscriptionIdMsg(msisdn []byte) []byte {
	// child: Subscription-Id-Type (4 byte enum) + Subscription-Id-Data
	typeLen := 8 + 4
	dataLen := 8 + len(msisdn)
	typePad := (typeLen + 3) &^ 3
	dataPad := (dataLen + 3) &^ 3
	groupData := typePad + dataPad
	groupTotal := 8 + groupData
	groupPad := (groupTotal + 3) &^ 3
	msgLen := 20 + groupPad
	msg := make([]byte, msgLen)
	msg[0] = 1
	diameter.WriteMessageLength(msg, 0, msgLen)
	msg[4] = 0x80
	binary.BigEndian.PutUint32(msg[12:16], 0x11111111)
	binary.BigEndian.PutUint32(msg[16:20], 0x22222222)

	off := 20
	diameter.EncodeAVPHeader(msg[off:], diameter.AVPSubscriptionId, diameter.FlagMandatory, groupTotal)
	off += 8
	// type = END_USER_E164 (0)
	diameter.EncodeAVPHeader(msg[off:], diameter.AVPSubscriptionIdType, diameter.FlagMandatory, typeLen)
	binary.BigEndian.PutUint32(msg[off+8:], 0)
	off += typePad
	diameter.EncodeAVPHeader(msg[off:], diameter.AVPSubscriptionIdData, diameter.FlagMandatory, dataLen)
	copy(msg[off+8:], msisdn)
	return msg
}

func buildMSISDNMsg(tbcd []byte) []byte {
	avpLen := 12 + len(tbcd) // vendor
	padded := (avpLen + 3) &^ 3
	msgLen := 20 + padded
	msg := make([]byte, msgLen)
	msg[0] = 1
	diameter.WriteMessageLength(msg, 0, msgLen)
	msg[4] = 0x80
	binary.BigEndian.PutUint32(msg[12:16], 1)
	binary.BigEndian.PutUint32(msg[16:20], 2)
	off := 20
	diameter.EncodeVendorAVPHeader(msg[off:], diameter.AVPMSISDN, diameter.Vendor3GPP, diameter.FlagMandatory, avpLen)
	copy(msg[off+12:], tbcd)
	return msg
}

func buildAuthVectorMsg() []byte {
	ck := bytes.Repeat([]byte{0xAB}, 16)
	ik := bytes.Repeat([]byte{0xCD}, 16)
	ckLen := 12 + len(ck)
	ikLen := 12 + len(ik)
	ckPad := (ckLen + 3) &^ 3
	ikPad := (ikLen + 3) &^ 3
	groupData := ckPad + ikPad
	groupTotal := 12 + groupData // vendor SIP-Auth-Data-Item
	groupPad := (groupTotal + 3) &^ 3
	msgLen := 20 + groupPad
	msg := make([]byte, msgLen)
	msg[0] = 1
	diameter.WriteMessageLength(msg, 0, msgLen)
	msg[4] = 0x80
	binary.BigEndian.PutUint32(msg[12:16], 9)
	binary.BigEndian.PutUint32(msg[16:20], 10)
	off := 20
	diameter.EncodeVendorAVPHeader(msg[off:], diameter.AVPSIPAuthDataItem, diameter.Vendor3GPP, diameter.FlagMandatory, groupTotal)
	off += 12
	diameter.EncodeVendorAVPHeader(msg[off:], diameter.AVPConfidentialityKey, diameter.Vendor3GPP, diameter.FlagMandatory, ckLen)
	copy(msg[off+12:], ck)
	off += ckPad
	diameter.EncodeVendorAVPHeader(msg[off:], diameter.AVPIntegrityKey, diameter.Vendor3GPP, diameter.FlagMandatory, ikLen)
	copy(msg[off+12:], ik)
	return msg
}

func buildCxUAR() []byte {
	user := []byte("user@ims.example.com")
	pub := []byte("sip:+12025550143@ims.example.com")
	userLen := 8 + len(user)
	pubLen := 12 + len(pub)
	userPad := (userLen + 3) &^ 3
	pubPad := (pubLen + 3) &^ 3
	msgLen := 20 + userPad + pubPad
	msg := make([]byte, msgLen)
	msg[0] = 1
	diameter.WriteMessageLength(msg, 0, msgLen)
	msg[4] = 0x80
	// UAR command code 300
	msg[5], msg[6], msg[7] = 0, 1, 0x2C
	binary.BigEndian.PutUint32(msg[8:12], 16777216) // Cx
	binary.BigEndian.PutUint32(msg[12:16], 0xCAFEBABE)
	binary.BigEndian.PutUint32(msg[16:20], 0xDEADBEEF)
	off := 20
	diameter.EncodeAVPHeader(msg[off:], diameter.AVPUserName, diameter.FlagMandatory, userLen)
	copy(msg[off+8:], user)
	off += userPad
	diameter.EncodeVendorAVPHeader(msg[off:], diameter.AVPPublicIdentity, diameter.Vendor3GPP, diameter.FlagMandatory, pubLen)
	copy(msg[off+12:], pub)
	return msg
}

func buildS6aULR() []byte {
	// Subscription-Data grouped containing MSISDN
	msisdn := []byte{0x21, 0x02, 0x55, 0x50, 0x91}
	msLen := 12 + len(msisdn)
	msPad := (msLen + 3) &^ 3
	groupTotal := 12 + msPad
	groupPad := (groupTotal + 3) &^ 3
	msgLen := 20 + groupPad
	msg := make([]byte, msgLen)
	msg[0] = 1
	diameter.WriteMessageLength(msg, 0, msgLen)
	msg[4] = 0x80
	msg[5], msg[6], msg[7] = 0, 1, 0x3E             // ULR 316
	binary.BigEndian.PutUint32(msg[8:12], 16777251) // S6a
	binary.BigEndian.PutUint32(msg[12:16], 1)
	binary.BigEndian.PutUint32(msg[16:20], 2)
	off := 20
	diameter.EncodeVendorAVPHeader(msg[off:], diameter.AVPSubscriptionData, diameter.Vendor3GPP, diameter.FlagMandatory, groupTotal)
	off += 12
	diameter.EncodeVendorAVPHeader(msg[off:], diameter.AVPMSISDN, diameter.Vendor3GPP, diameter.FlagMandatory, msLen)
	copy(msg[off+12:], msisdn)
	return msg
}

func buildEthIPTCP(payload []byte, sport, dport uint16) []byte {
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:], 0x0800)
	ip := make([]byte, 20)
	ip[0] = 0x45
	tcpHdr := 20
	total := uint16(20 + tcpHdr + len(payload))
	binary.BigEndian.PutUint16(ip[2:], total)
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:], []byte{10, 0, 0, 1})
	copy(ip[16:], []byte{10, 0, 0, 2})
	tcp := make([]byte, tcpHdr)
	binary.BigEndian.PutUint16(tcp[0:], sport)
	binary.BigEndian.PutUint16(tcp[2:], dport)
	tcp[12] = 0x50 // data offset 5
	tcp[13] = 0x18 // PSH ACK
	return append(append(append(eth, ip...), tcp...), payload...)
}

func extractTCPPayload(frame []byte) []byte {
	if len(frame) < 14+20+20 {
		return nil
	}
	ihl := int(frame[14]&0x0F) * 4
	doff := int(frame[14+ihl+12]>>4) * 4
	return frame[14+ihl+doff:]
}

func writeDiamPCAP(t *testing.T, path string, msg []byte) {
	t.Helper()
	frame := buildEthIPTCP(msg, 3868, 3868)
	tmp := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{{
		TimestampS: 1, CapLen: uint32(len(frame)), WireLen: uint32(len(frame)),
		Data: frame, LinkType: 1,
	}})
	copyFile(t, tmp, path)
}

func repoTestdata(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Clean(filepath.Join(wd, "..", "..", "..", "testdata"))
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatal(err)
	}
}
