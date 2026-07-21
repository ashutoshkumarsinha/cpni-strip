package sip_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/deeproot/cpni-strip/internal/dissect/sip"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/testutil"
)

// Writes Phase 1 corpus fixtures under testdata/ (idempotent).
func TestWritePhase1Fixtures(t *testing.T) {
	dir := repoTestdata(t)

	invite := buildInviteSDP()
	writePCAP(t, filepath.Join(dir, "sip_invite_sdp.pcap"), invite)

	register := []byte("REGISTER sip:ims.example.com SIP/2.0\r\n" +
		"From: <sip:+12025550143@ims.example.com>;tag=reg1\r\n" +
		"To: <sip:+12025550143@ims.example.com>\r\n" +
		"Contact: <sip:+12025550143@10.0.0.5:5060>;+sip.instance=\"<urn:uuid:00000000-0000-1000-8000-AABBCCDDEEFF>\"\r\n" +
		"P-Associated-URI: <sip:+12025550143@ims.example.com>\r\n" +
		`Authorization: Digest username="+12025550143", realm="ims.example.com", nonce="n", response="r"` + "\r\n" +
		"Call-ID: reg-fixture@host\r\n" +
		"Content-Length: 0\r\n\r\n")
	writePCAP(t, filepath.Join(dir, "sip_ims_register.pcap"), register)

	hist := []byte("INVITE sip:+12025550999@ims.example.com SIP/2.0\r\n" +
		"From: <sip:+12025550143@ims.example.com>;tag=h1\r\n" +
		"History-Info: <sip:+12025550222@ims.example.com>;index=1.1,\r\n" +
		" <sip:+12025550333@ims.example.com>;index=1.2\r\n" +
		"Diversion: <sip:+12025550444@ims.example.com>;reason=unconditional\r\n" +
		"Content-Length: 0\r\n\r\n")
	writePCAP(t, filepath.Join(dir, "sip_history_info_diversion.pcap"), hist)

	// Segmented TCP: store as two UDP packets is wrong; store full message as single
	// frame for corpus + rely on unit TestTCPReassemblySanitize for segmentation.
	// Also write a two-packet PCAP with consecutive TCP-like payloads for manual tests.
	sdp := "v=0\r\no=alice 1 1 IN IP4 10.0.0.1\r\nm=audio 9 RTP/AVP 0\r\n"
	body := []byte(sdp)
	full := append([]byte(
		"INVITE sip:+12025550143@ims.example.com SIP/2.0\r\n"+
			"From: <sip:+12025550143@ims.example.com>;tag=a\r\n"+
			"To: <sip:+12025550999@ims.example.com>\r\n"+
			"Content-Type: application/sdp\r\n"+
			"Content-Length: "+itoa(len(body))+"\r\n\r\n"), body...)
	mid := len(full) / 2
	pkts := []*pcapio.Packet{
		{TimestampS: 1, CapLen: uint32(len(buildEthernetIPv4UDP(full[:mid], 5060, 5060))), WireLen: uint32(len(buildEthernetIPv4UDP(full[:mid], 5060, 5060))), Data: buildEthernetIPv4UDP(full[:mid], 5060, 5060), LinkType: 1},
		{TimestampS: 2, CapLen: uint32(len(buildEthernetIPv4UDP(full[mid:], 5060, 5060))), WireLen: uint32(len(buildEthernetIPv4UDP(full[mid:], 5060, 5060))), Data: buildEthernetIPv4UDP(full[mid:], 5060, 5060), LinkType: 1},
	}
	// Note: stored as UDP segments for corpus visibility; reassembly unit test covers TCP.
	_ = sip.LooksLike(full)
	path := filepath.Join(dir, "sip_tcp_segmented.pcap")
	wpath := testutil.WriteTempPCAP(t, 1, pkts)
	data, err := os.ReadFile(wpath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writePCAP(t *testing.T, path string, sipMsg []byte) {
	t.Helper()
	frame := buildEthernetIPv4UDP(sipMsg, 5060, 5060)
	tmp := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{{
		TimestampS: 1,
		CapLen:     uint32(len(frame)),
		WireLen:    uint32(len(frame)),
		Data:       frame,
		LinkType:   1,
	}})
	data, err := os.ReadFile(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}
