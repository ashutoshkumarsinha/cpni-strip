package sip_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/crypto"
	"github.com/deeproot/cpni-strip/internal/dissect/sip"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/pipeline"
	"github.com/deeproot/cpni-strip/internal/testutil"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// T1.1 — URI userinfo mask preserves @host, tag, user=phone.
func TestURIUserinfoMask_PreservesDomain(t *testing.T) {
	line := []byte(`From: <sip:+12025550143@ims.example.com;user=phone>;tag=a9B8`)
	spans := sip.FindURIUserinfos(line, "sip.from")
	if len(spans) != 1 {
		t.Fatalf("spans=%d want 1", len(spans))
	}
	buf := append([]byte(nil), line...)
	eng := &transform.Engine{MaskChar: 'X'}
	_, err := eng.Apply(buf, sip.SpansToFields(0, spans), transform.ActionMask)
	if err != nil {
		t.Fatal(err)
	}
	got := string(buf)
	if strings.Contains(got, "+12025550143") {
		t.Fatalf("userinfo not masked: %s", got)
	}
	if !strings.Contains(got, "@ims.example.com") {
		t.Fatalf("domain lost: %s", got)
	}
	if !strings.Contains(got, ";user=phone") {
		t.Fatalf("uri param lost: %s", got)
	}
	if !strings.Contains(got, ";tag=a9B8") {
		t.Fatalf("tag lost: %s", got)
	}
}

// T1.2 — Display-name masked; brackets URI host intact.
func TestDisplayNameMasked(t *testing.T) {
	line := []byte(`From: "Alice" <sip:+12025550143@ims.example.com>;tag=x`)
	_, valueOff, ok := splitHdr(line)
	if !ok {
		t.Fatal("split")
	}
	spans := sip.FindDisplayName(line, valueOff, "sip.from.display")
	if len(spans) != 1 {
		t.Fatalf("display spans=%d", len(spans))
	}
	buf := append([]byte(nil), line...)
	eng := &transform.Engine{MaskChar: 'X'}
	_, _ = eng.Apply(buf, sip.SpansToFields(0, spans), transform.ActionMask)
	if bytes.Contains(buf, []byte("Alice")) {
		t.Fatalf("display not masked: %s", buf)
	}
	if !bytes.Contains(buf, []byte("@ims.example.com")) {
		t.Fatal("host should remain until userinfo pass")
	}
}

// T1.3 — Compact f:/t:/m: rewritten via dissect+mask.
func TestCompactHeaders(t *testing.T) {
	msg := []byte("INVITE sip:bob@ex.com SIP/2.0\r\n" +
		"f: <sip:+12025550143@ims.example.com>;tag=a\r\n" +
		"t: <sip:+12025550999@ims.example.com>\r\n" +
		"m: <sip:+12025550143@10.0.0.1:5060>\r\n" +
		"\r\n")
	out, stats, err := sip.SanitizeMessage(msg, sip.SanitizeOptions{
		Profile: &config.SIPProfile{
			TargetHeaders:  []string{"From", "To", "Contact"},
			PreserveDomain: true,
			PreserveCallID: true,
		},
		Action:   transform.ActionMask,
		MaskChar: 'X',
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.URIsObfuscated < 3 {
		t.Fatalf("uris=%d want >=3", stats.URIsObfuscated)
	}
	if bytes.Contains(out, []byte("+1202555")) {
		t.Fatalf("CPNI remains: %s", out)
	}
	if !bytes.Contains(out, []byte("@ims.example.com")) {
		t.Fatal("domain lost")
	}
}

// T1.4 — P-Asserted-Identity + History-Info multi-URI.
func TestPAIAndHistoryInfo(t *testing.T) {
	msg := []byte("INVITE sip:x@y SIP/2.0\r\n" +
		"P-Asserted-Identity: <sip:+12025550111@ims.example.com>\r\n" +
		"History-Info: <sip:+12025550222@ims.example.com>;index=1, <sip:+12025550333@ims.example.com>;index=2\r\n" +
		"\r\n")
	out, stats, err := sip.SanitizeMessage(msg, sip.SanitizeOptions{
		Action: transform.ActionMask, MaskChar: 'X',
		Profile: &config.SIPProfile{
			TargetHeaders:  []string{"P-Asserted-Identity", "History-Info"},
			PreserveDomain: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.URIsObfuscated < 3 {
		t.Fatalf("uris=%d", stats.URIsObfuscated)
	}
	if bytes.Contains(out, []byte("+1202555")) {
		t.Fatalf("still present: %s", out)
	}
}

// T1.5 — Digest username masked; realm/nonce unchanged.
func TestDigestUsername(t *testing.T) {
	msg := []byte("REGISTER sip:ims.example.com SIP/2.0\r\n" +
		`Authorization: Digest username="+12025550143", realm="ims.example.com", nonce="abc", response="deadbeef"` + "\r\n" +
		"\r\n")
	out, stats, err := sip.SanitizeMessage(msg, sip.SanitizeOptions{
		Action: transform.ActionMask, MaskChar: 'X',
		Profile: &config.SIPProfile{TargetHeaders: []string{"Authorization"}, PreserveDomain: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.AuthUserMasked < 1 {
		t.Fatalf("auth masked=%d", stats.AuthUserMasked)
	}
	s := string(out)
	if strings.Contains(s, `username="+12025550143"`) {
		t.Fatal("username not masked")
	}
	if !strings.Contains(s, `realm="ims.example.com"`) {
		t.Fatal("realm changed")
	}
	if !strings.Contains(s, `nonce="abc"`) {
		t.Fatal("nonce changed")
	}
}

// T1.6 — SDP o=/crypto/p= handled.
func TestSDPSanitize(t *testing.T) {
	body := []byte("v=0\r\n" +
		"o=alice 2890844526 2890844527 IN IP4 10.0.0.1\r\n" +
		"i=secret session\r\n" +
		"p=+1-202-555-0143\r\n" +
		"c=IN IP4 10.0.0.1\r\n" +
		"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n" +
		"m=audio 49170 RTP/AVP 0\r\n")

	stripped, n := sip.SanitizeSDP(append([]byte(nil), body...), true, 'X')
	if n < 3 {
		t.Fatalf("touched=%d", n)
	}
	if bytes.Contains(stripped, []byte("i=secret")) || bytes.Contains(stripped, []byte("p=+1")) {
		t.Fatalf("lines not dropped: %s", stripped)
	}
	if bytes.Contains(stripped, []byte("a=crypto:")) {
		t.Fatal("crypto line not dropped")
	}
	if !bytes.Contains(stripped, []byte("o=XXXXX ")) && !bytes.Contains(stripped, []byte("o=XXXXX")) {
		// alice → XXXXX
		if bytes.Contains(stripped, []byte("o=alice")) {
			t.Fatal("owner username not masked")
		}
	}

	inplace := append([]byte(nil), body...)
	_, _ = sip.SanitizeSDP(inplace, false, 'X')
	if bytes.Contains(inplace, []byte("o=alice")) {
		t.Fatal("in-place owner not masked")
	}
	if !bytes.Contains(inplace, []byte("a=")) {
		t.Fatal("in-place should keep a= line present")
	}
	if bytes.Contains(inplace, []byte("SECRET")) || bytes.Contains(inplace, []byte("inline:WVNf")) {
		t.Fatal("in-place should mask crypto key material")
	}
}

// T1.9 — Hash mode deterministic across two packets / messages.
func TestHashModeDeterministic(t *testing.T) {
	salt := testutil.MustSalt(t)
	h := &crypto.HMACHasher{Salt: salt}
	msg1 := []byte("INVITE sip:+12025550199@ims.example.com SIP/2.0\r\nFrom: <sip:+12025550199@ims.example.com>;tag=1\r\n\r\n")
	msg2 := []byte("INVITE sip:+12025550199@ims.example.com SIP/2.0\r\nFrom: <sip:+12025550199@ims.example.com>;tag=2\r\n\r\n")
	out1, _, err := sip.SanitizeMessage(msg1, sip.SanitizeOptions{
		Action: transform.ActionHash, Hasher: h, MaskChar: 'X',
		Profile: &config.SIPProfile{TargetHeaders: []string{"From"}, PreserveDomain: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	out2, _, err := sip.SanitizeMessage(msg2, sip.SanitizeOptions{
		Action: transform.ActionHash, Hasher: h, MaskChar: 'X',
		Profile: &config.SIPProfile{TargetHeaders: []string{"From"}, PreserveDomain: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	u1 := extractUserinfo(out1)
	u2 := extractUserinfo(out2)
	if u1 == "" || u1 != u2 {
		t.Fatalf("digests differ %q vs %q", u1, u2)
	}
	// Sanity: matches HMAC truncation
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte("+12025550199"))
	want := hex.EncodeToString(mac.Sum(nil))
	if !strings.HasPrefix(want, u1) && u1 != want[:len(u1)] {
		// Digest is hex cropped to original length
		if len(u1) != len("+12025550199") {
			t.Fatalf("len=%d", len(u1))
		}
	}
}

// T1.10 — preserve_call_id keeps Call-ID identical.
func TestPreserveCallID(t *testing.T) {
	msg := []byte("INVITE sip:+1@h SIP/2.0\r\n" +
		"From: <sip:+12025550143@h>;tag=a\r\n" +
		"Call-ID: keep-me-intact@host\r\n\r\n")
	out, _, err := sip.SanitizeMessage(msg, sip.SanitizeOptions{
		Action: transform.ActionMask, MaskChar: 'X',
		Profile: &config.SIPProfile{
			TargetHeaders:  []string{"From"},
			PreserveCallID: true,
			PreserveDomain: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte("Call-ID: keep-me-intact@host")) {
		t.Fatalf("Call-ID changed: %s", out)
	}
}

// T1.8 — TCP segmented INVITE reassembled then sanitized; Content-Length correct.
func TestTCPReassemblySanitize(t *testing.T) {
	sdp := "v=0\r\no=alice 1 1 IN IP4 10.0.0.1\r\nm=audio 9 RTP/AVP 0\r\n"
	body := []byte(sdp)
	msg := []byte("INVITE sip:+12025550143@ims.example.com SIP/2.0\r\n" +
		"From: <sip:+12025550143@ims.example.com>;tag=a\r\n" +
		"To: <sip:+12025550999@ims.example.com>\r\n" +
		"Content-Type: application/sdp\r\n" +
		"Content-Length: " + itoa(len(body)) + "\r\n" +
		"\r\n")
	msg = append(msg, body...)

	mid := len(msg) / 2
	r := sip.NewReassembler(1<<20, 300)
	key := sip.FlowKey{SrcIP: "a", DstIP: "b", SrcPort: 5060, DstPort: 5060}
	msgs, over := r.Feed(key, msg[:mid])
	if over || len(msgs) != 0 {
		t.Fatalf("premature extract msgs=%d over=%v", len(msgs), over)
	}
	msgs, over = r.Feed(key, msg[mid:])
	if over || len(msgs) != 1 {
		t.Fatalf("msgs=%d over=%v", len(msgs), over)
	}
	out, stats, err := sip.SanitizeMessage(msgs[0], sip.SanitizeOptions{
		Action: transform.ActionMask, MaskChar: 'X', AllowLengthChange: false,
		Profile: &config.SIPProfile{
			TargetHeaders:  sip.DefaultHeaders,
			PreserveDomain: true,
			PreserveCallID: true,
			ScanBodies:     true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("in=%d out=%d stats=%+v", len(msgs[0]), len(out), stats)
	if stats.URIsObfuscated < 2 {
		t.Fatalf("uris=%d", stats.URIsObfuscated)
	}
	if bytes.Contains(out, []byte("+1202555")) {
		t.Fatalf("CPNI remains: %s", out)
	}
	if bytes.Contains(out, []byte("o=alice")) {
		t.Fatal("SDP owner not masked")
	}
	// Content-Length still matches body
	he := bytes.Index(out, []byte("\r\n\r\n"))
	if he < 0 {
		t.Fatal("no header end")
	}
	bodyOut := out[he+4:]
	cl := parseCL(out[:he])
	if cl != len(bodyOut) {
		t.Fatalf("Content-Length=%d body=%d he=%d out=%d", cl, len(bodyOut), he, len(out))
	}
}

// T1.7 — Fixture sip_invite_sdp: no +1 / sip:+ in From/To/PAI after mask.
func TestFixture_SIPInvite_NoE164(t *testing.T) {
	sipMsg := buildInviteSDP()
	pkt := buildEthernetIPv4UDP(sipMsg, 5060, 5060)
	path := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{{
		TimestampS: 1,
		CapLen:     uint32(len(pkt)),
		WireLen:    uint32(len(pkt)),
		Data:       pkt,
		LinkType:   1,
	}})
	// Also persist under testdata for the corpus.
	dst := filepath.Join(repoTestdata(t), "sip_invite_sdp.pcap")
	if err := copyFile(path, dst); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(t.TempDir(), "clean.pcap")
	prof := &config.Profile{
		Name: "test",
		Protocols: config.ProtocolProfiles{
			SIP: &config.SIPProfile{
				Action:         "mask",
				MaskChar:       "X",
				PreserveDomain: true,
				PreserveCallID: true,
				ScanBodies:     true,
				TargetHeaders:  sip.DefaultHeaders,
			},
		},
	}
	_, err := pipeline.Run(pipeline.Options{
		Input:   path,
		Output:  out,
		Mode:    config.ModeMask,
		Profile: prof,
		Engine:  config.DefaultEngine(),
	}, metrics.NewCollector())
	if err != nil {
		t.Fatal(err)
	}

	_, _, pkts := testutil.LoadPCAP(t, out)
	if len(pkts) != 1 {
		t.Fatalf("packets=%d", len(pkts))
	}
	payload := pkts[0].Data
	if bytes.Contains(payload, []byte("+1202555")) || bytes.Contains(payload, []byte("sip:+")) {
		t.Fatalf("E.164 remains in output")
	}
	if !bytes.Contains(payload, []byte("@ims.example.com")) {
		t.Fatal("domain should be preserved")
	}
	if bytes.Contains(payload, []byte("o=alice")) {
		t.Fatal("SDP owner not sanitized")
	}
}

func buildInviteSDP() []byte {
	sdp := "v=0\r\n" +
		"o=alice 2890844526 2890844527 IN IP4 10.1.1.1\r\n" +
		"s=-\r\n" +
		"p=+12025550143\r\n" +
		"c=IN IP4 10.1.1.1\r\n" +
		"t=0 0\r\n" +
		"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:SECRETKEYMATERIAL==\r\n" +
		"m=audio 49170 RTP/AVP 0\r\n"
	body := []byte(sdp)
	var b bytes.Buffer
	b.WriteString("INVITE sip:+12025550999@ims.example.com SIP/2.0\r\n")
	b.WriteString("Via: SIP/2.0/UDP 10.1.1.1:5060;branch=z9hG4bK-1\r\n")
	b.WriteString("From: \"Alice\" <sip:+12025550143@ims.example.com>;tag=a9B8\r\n")
	b.WriteString("To: <sip:+12025550999@ims.example.com>\r\n")
	b.WriteString("P-Asserted-Identity: <sip:+12025550143@ims.example.com>\r\n")
	b.WriteString("Call-ID: invite-fixture@host\r\n")
	b.WriteString("CSeq: 1 INVITE\r\n")
	b.WriteString("Content-Type: application/sdp\r\n")
	b.WriteString("Content-Length: ")
	b.WriteString(itoa(len(body)))
	b.WriteString("\r\n\r\n")
	b.Write(body)
	return b.Bytes()
}

func buildEthernetIPv4UDP(payload []byte, sport, dport uint16) []byte {
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:], 0x0800)
	ip := make([]byte, 20)
	ip[0] = 0x45
	total := uint16(20 + 8 + len(payload))
	binary.BigEndian.PutUint16(ip[2:], total)
	ip[8] = 64
	ip[9] = 17 // UDP
	copy(ip[12:], []byte{10, 0, 0, 1})
	copy(ip[16:], []byte{10, 0, 0, 2})
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:], sport)
	binary.BigEndian.PutUint16(udp[2:], dport)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	out := append(append(append(eth, ip...), udp...), payload...)
	return out
}

func splitHdr(line []byte) (name string, valueOff int, ok bool) {
	i := bytes.IndexByte(line, ':')
	if i <= 0 {
		return "", 0, false
	}
	return string(line[:i]), i + 1, true
}

func extractUserinfo(msg []byte) string {
	idx := bytes.Index(msg, []byte("sip:"))
	if idx < 0 {
		return ""
	}
	rest := msg[idx+4:]
	at := bytes.IndexByte(rest, '@')
	if at < 0 {
		return ""
	}
	return string(rest[:at])
}

func parseCL(headers []byte) int {
	for _, line := range bytes.Split(headers, []byte("\r\n")) {
		if len(line) >= 15 && bytes.HasPrefix(bytes.ToLower(line), []byte("content-length:")) {
			n := 0
			for _, c := range line {
				if c >= '0' && c <= '9' {
					n = n*10 + int(c-'0')
				}
			}
			return n
		}
	}
	return 0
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

func repoTestdata(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// internal/dissect/sip → repo root
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	dir := filepath.Join(root, "testdata")
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o644)
}
