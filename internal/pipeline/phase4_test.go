package pipeline_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/deeproot/cpni-strip/internal/checksum"
	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/crypto"
	"github.com/deeproot/cpni-strip/internal/dissect/layers"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/pipeline"
	"github.com/deeproot/cpni-strip/internal/testutil"
)

// T4.1 — SDP offers port N → later UDP/N RTP truncated to header.
func TestStripMedia_SDPtoRTP(t *testing.T) {
	const mediaPort = 49170
	sdp := "v=0\r\no=x 1 1 IN IP4 10.0.0.1\r\nm=audio 49170 RTP/AVP 0\r\n"
	invite := []byte("INVITE sip:bob@ex.com SIP/2.0\r\n" +
		"From: <sip:alice@ex.com>;tag=a\r\n" +
		"To: <sip:bob@ex.com>\r\n" +
		"Call-ID: c1\r\n" +
		"Content-Type: application/sdp\r\n" +
		"Content-Length: " + itoa(len(sdp)) + "\r\n\r\n" + sdp)

	rtpPayload := make([]byte, 12+160)
	rtpPayload[0] = 0x80
	copy(rtpPayload[12:], bytes.Repeat([]byte{0x7F}, 160))

	pkts := []*pcapio.Packet{
		pktUDPv4(invite, 5060, 5060),
		pktUDPv4(rtpPayload, 40000, mediaPort),
	}
	in := testutil.WriteTempPCAP(t, 1, pkts)
	out := filepath.Join(t.TempDir(), "out.pcap")
	col := metrics.NewCollector()
	_, err := pipeline.Run(pipeline.Options{
		Input: in, Output: out, Mode: config.ModeMask,
		Engine: config.DefaultEngine(), StripMedia: true,
	}, col)
	if err != nil {
		t.Fatal(err)
	}
	_, _, outPkts := testutil.LoadPCAP(t, out)
	if len(outPkts) != 2 {
		t.Fatalf("packets=%d", len(outPkts))
	}
	f, ok := layers.Parse(outPkts[1].Data, 1)
	if !ok {
		t.Fatal("parse rtp packet")
	}
	payload := outPkts[1].Data[f.Payload:]
	if len(payload) != 12 {
		t.Fatalf("RTP payload len=%d want 12", len(payload))
	}
	snap := col.Snapshot()
	if snap.Sanitization["rtp_payload_bytes_stripped"] < 160 {
		t.Fatalf("strip metric=%d", snap.Sanitization["rtp_payload_bytes_stripped"])
	}
	writeFixture(t, in, "rtp_g711.pcap")
}

// T4.5 — IPv6 UDP checksum valid after URI mask.
func TestIPv6UDPChecksumAfterMask(t *testing.T) {
	sipMsg := []byte("INVITE sip:+12025550143@ims.example.com SIP/2.0\r\n" +
		"From: <sip:+12025550143@ims.example.com>;tag=a\r\n" +
		"To: <sip:+12025550999@ims.example.com>\r\n" +
		"Call-ID: v6\r\n" +
		"Content-Length: 0\r\n\r\n")
	frame := buildEthernetIPv6UDP(sipMsg, 5060, 5060)
	// Set a valid checksum before sanitize
	f, ok := layers.Parse(frame, 1)
	if !ok {
		t.Fatal("parse")
	}
	checksum.UDP(f.SrcIP, f.DstIP, frame[f.L4Offset:])

	in := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{{
		TimestampS: 1, CapLen: uint32(len(frame)), WireLen: uint32(len(frame)),
		Data: frame, LinkType: 1,
	}})
	out := filepath.Join(t.TempDir(), "v6.pcap")
	_, err := pipeline.Run(pipeline.Options{
		Input: in, Output: out, Mode: config.ModeMask, Engine: config.DefaultEngine(),
	}, metrics.NewCollector())
	if err != nil {
		t.Fatal(err)
	}
	_, _, pkts := testutil.LoadPCAP(t, out)
	f2, ok := layers.Parse(pkts[0].Data, 1)
	if !ok {
		t.Fatal("parse out")
	}
	udp := append([]byte(nil), pkts[0].Data[f2.L4Offset:]...)
	got := binary.BigEndian.Uint16(udp[6:8])
	checksum.UDP(f2.SrcIP, f2.DstIP, udp)
	want := binary.BigEndian.Uint16(udp[6:8])
	if got != want {
		t.Fatalf("udp checksum got=0x%04x want=0x%04x", got, want)
	}
	if bytes.Contains(pkts[0].Data[f2.Payload:], []byte("+12025550143")) {
		t.Fatal("CPNI still present")
	}
}

// T4.6 — Fragment budget exceeded → warning; --strict → ErrResourceLimit.
func TestFragmentBudget(t *testing.T) {
	eng := config.DefaultEngine()
	eng.MaxReassemblyBytes = 32

	var pkts []*pcapio.Packet
	for i := 0; i < 4; i++ {
		payload := bytes.Repeat([]byte{byte(i)}, 64)
		pkts = append(pkts, pktIPv4Frag(true, uint16(i), payload))
	}
	in := testutil.WriteTempPCAP(t, 1, pkts)
	out := filepath.Join(t.TempDir(), "frag.pcap")
	col := metrics.NewCollector()
	_, err := pipeline.Run(pipeline.Options{
		Input: in, Output: out, Mode: config.ModeMask, Engine: eng,
	}, col)
	if err != nil {
		t.Fatal(err)
	}
	if col.Snapshot().Warnings["reassembly_budget_exceeded"] < 1 {
		t.Fatalf("warnings=%v", col.Snapshot().Warnings)
	}

	col2 := metrics.NewCollector()
	_, err = pipeline.Run(pipeline.Options{
		Input: in, Output: filepath.Join(t.TempDir(), "frag2.pcap"),
		Mode: config.ModeMask, Engine: eng, Strict: true,
	}, col2)
	if !errors.Is(err, pipeline.ErrResourceLimit) {
		t.Fatalf("strict err=%v", err)
	}
	writeFixture(t, in, "ipv4_fragments.pcap")
}

func TestAnonIPs_PreserveAndPrefix(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	pan := crypto.NewCryptoPAn(key, []string{"10.0.0.0/8"})
	frame := buildEthernetIPv4UDP([]byte("x"), 1, 2)
	// src 10.0.0.1 dst 8.8.8.8
	copy(frame[26:30], []byte{10, 0, 0, 1})
	copy(frame[30:34], []byte{8, 8, 8, 8})
	in := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{{
		TimestampS: 1, CapLen: uint32(len(frame)), WireLen: uint32(len(frame)),
		Data: frame, LinkType: 1,
	}})
	out := filepath.Join(t.TempDir(), "anon.pcap")
	_, err := pipeline.Run(pipeline.Options{
		Input: in, Output: out, Mode: config.ModeMask, Engine: config.DefaultEngine(),
		AnonIPs: true, CryptoPAn: pan,
	}, metrics.NewCollector())
	if err != nil {
		t.Fatal(err)
	}
	_, _, pkts := testutil.LoadPCAP(t, out)
	src := pkts[0].Data[26:30]
	dst := pkts[0].Data[30:34]
	if !bytes.Equal(src, []byte{10, 0, 0, 1}) {
		t.Fatalf("10/8 should preserve src=%v", src)
	}
	if bytes.Equal(dst, []byte{8, 8, 8, 8}) {
		t.Fatal("dst should be anonymized")
	}
}

// --- helpers ---

func pktUDPv4(payload []byte, sport, dport uint16) *pcapio.Packet {
	d := buildEthernetIPv4UDP(payload, sport, dport)
	return &pcapio.Packet{
		TimestampS: 1, CapLen: uint32(len(d)), WireLen: uint32(len(d)),
		Data: d, LinkType: 1,
	}
}

func pktIPv4Frag(more bool, offsetWords uint16, payload []byte) *pcapio.Packet {
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:], 0x0800)
	ip := make([]byte, 20+len(payload))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[4:], 0xabcd)
	flags := offsetWords
	if more {
		flags |= 0x2000
	}
	binary.BigEndian.PutUint16(ip[6:], flags)
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:], []byte{10, 0, 0, 1})
	copy(ip[16:], []byte{10, 0, 0, 2})
	copy(ip[20:], payload)
	d := append(eth, ip...)
	return &pcapio.Packet{
		TimestampS: 1, CapLen: uint32(len(d)), WireLen: uint32(len(d)),
		Data: d, LinkType: 1,
	}
}

func buildEthernetIPv4UDP(payload []byte, sport, dport uint16) []byte {
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:], 0x0800)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+8+len(payload)))
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:], []byte{10, 0, 0, 1})
	copy(ip[16:], []byte{10, 0, 0, 2})
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:], sport)
	binary.BigEndian.PutUint16(udp[2:], dport)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	copy(udp[8:], payload)
	out := append(append(eth, ip...), udp...)
	f, ok := layers.Parse(out, 1)
	if ok {
		checksum.IPv4Header(out[f.L3Offset:])
		checksum.UDP(f.SrcIP, f.DstIP, out[f.L4Offset:])
	}
	return out
}

func buildEthernetIPv6UDP(payload []byte, sport, dport uint16) []byte {
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:], 0x86DD)
	ip := make([]byte, 40)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:], uint16(8+len(payload))) // payload len
	ip[6] = 17                                                 // next header UDP
	ip[7] = 64
	// src 2001:db8::1 dst 2001:db8::2
	ip[8], ip[9] = 0x20, 0x01
	ip[10], ip[11] = 0x0d, 0xb8
	ip[23] = 1
	ip[24], ip[25] = 0x20, 0x01
	ip[26], ip[27] = 0x0d, 0xb8
	ip[39] = 2
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:], sport)
	binary.BigEndian.PutUint16(udp[2:], dport)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	copy(udp[8:], payload)
	return append(append(eth, ip...), udp...)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func writeFixture(t *testing.T, src, name string) {
	t.Helper()
	root := filepath.Clean(filepath.Join("..", ".."))
	dst := filepath.Join(root, "testdata", name)
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Dir(dst), 0o755)
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatal(err)
	}
}
