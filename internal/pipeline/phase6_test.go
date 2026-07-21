package pipeline_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deeproot/cpni-strip/internal/cli"
	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/crypto"
	"github.com/deeproot/cpni-strip/internal/exitcode"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/pipeline"
	"github.com/deeproot/cpni-strip/internal/testutil"
)

// T6.4 — Twin runs -t 1 identical SHA-256 of output PCAP.
func TestDeterminismTwinRuns(t *testing.T) {
	sipMsg := []byte("INVITE sip:+12025550143@ims.example.com SIP/2.0\r\n" +
		"From: <sip:+12025550143@ims.example.com>;tag=a\r\n" +
		"To: <sip:+12025550999@ims.example.com>\r\n" +
		"Call-ID: det@host\r\n" +
		"Content-Length: 0\r\n\r\n")
	in := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{pktUDPv4(sipMsg, 5060, 5060)})
	salt := &crypto.Salt{Bytes: bytes.Repeat([]byte{0x42}, 32), Fingerprint: "deadbeef"}

	hashOnce := func() string {
		out := filepath.Join(t.TempDir(), "out.pcap")
		eng := config.DefaultEngine()
		eng.Threads = 1
		_, err := pipeline.Run(pipeline.Options{
			Input: in, Output: out, Mode: config.ModeMask, Engine: eng, Salt: salt,
			Profile: &config.Profile{NormalizeE164: true},
		}, metrics.NewCollector())
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	a, b := hashOnce(), hashOnce()
	if a != b {
		t.Fatalf("outputs differ: %s vs %s", a, b)
	}
}

// T6.5 — Re-sanitize output → sanitization counters all zero (idempotent).
func TestIdempotentResanitize(t *testing.T) {
	sipMsg := []byte("INVITE sip:+12025550143@ims.example.com SIP/2.0\r\n" +
		"From: <sip:+12025550143@ims.example.com>;tag=a\r\n" +
		"To: <sip:bob@ims.example.com>\r\n" +
		"Call-ID: idemp@host\r\n" +
		"Content-Length: 0\r\n\r\n")
	in := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{pktUDPv4(sipMsg, 5060, 5060)})
	out1 := filepath.Join(t.TempDir(), "pass1.pcap")
	col1 := metrics.NewCollector()
	_, err := pipeline.Run(pipeline.Options{
		Input: in, Output: out1, Mode: config.ModeMask, Engine: config.DefaultEngine(),
	}, col1)
	if err != nil {
		t.Fatal(err)
	}
	if col1.Snapshot().Sanitization["sip_uris_obfuscated"] < 1 {
		t.Fatalf("pass1 expected mutations: %v", col1.Snapshot().Sanitization)
	}

	out2 := filepath.Join(t.TempDir(), "pass2.pcap")
	col2 := metrics.NewCollector()
	_, err = pipeline.Run(pipeline.Options{
		Input: out1, Output: out2, Mode: config.ModeMask, Engine: config.DefaultEngine(),
	}, col2)
	if err != nil {
		t.Fatal(err)
	}
	snap := col2.Snapshot()
	for k, v := range snap.Sanitization {
		if v != 0 {
			t.Fatalf("pass2 sanitization[%s]=%d want 0 (full=%v)", k, v, snap.Sanitization)
		}
	}
	if snap.PacketsTransformed != 0 {
		t.Fatalf("pass2 transformed=%d", snap.PacketsTransformed)
	}
}

// T6.3 — Verbose log contains no pre-image digits / salt bytes.
func TestVerboseNoPreimage(t *testing.T) {
	preimage := "+12025550143"
	saltBytes := "SUPER_SECRET_SALT_MATERIAL_32b!!"
	sipMsg := []byte("INVITE sip:" + preimage + "@ims.example.com SIP/2.0\r\n" +
		"From: <sip:" + preimage + "@ims.example.com>;tag=a\r\n" +
		"To: <sip:bob@ims.example.com>\r\n" +
		"Call-ID: v@host\r\n" +
		"Content-Length: 0\r\n\r\n")
	in := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{pktUDPv4(sipMsg, 5060, 5060)})
	out := filepath.Join(t.TempDir(), "v.pcap")
	var verbose bytes.Buffer
	salt := &crypto.Salt{Bytes: []byte(saltBytes), Fingerprint: "abcd1234"}
	_, err := pipeline.Run(pipeline.Options{
		Input: in, Output: out, Mode: config.ModeMask, Engine: config.DefaultEngine(),
		Salt: salt, Verbose: true, VerboseWriter: &verbose,
	}, metrics.NewCollector())
	if err != nil {
		t.Fatal(err)
	}
	log := verbose.String()
	if log == "" {
		t.Fatal("expected verbose output")
	}
	if strings.Contains(log, preimage) || strings.Contains(log, "12025550143") {
		t.Fatalf("pre-image leaked in verbose:\n%s", log)
	}
	if strings.Contains(log, saltBytes) {
		t.Fatalf("salt leaked in verbose:\n%s", log)
	}
	if !strings.Contains(log, "fingerprint=") || !strings.Contains(log, "kind=") {
		t.Fatalf("expected kind/fingerprint lines:\n%s", log)
	}
}

func TestCLI_VerboseNoPreimage(t *testing.T) {
	preimage := "+12025550999"
	sipMsg := []byte("INVITE sip:a@b SIP/2.0\r\n" +
		"From: <sip:" + preimage + "@ims.example.com>;tag=a\r\n" +
		"To: <sip:bob@ims.example.com>\r\n" +
		"Content-Length: 0\r\n\r\n")
	in := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{pktUDPv4(sipMsg, 5060, 5060)})
	out := filepath.Join(t.TempDir(), "cli.pcap")
	var stdout, stderr bytes.Buffer
	code := cli.Execute([]string{"-i", in, "-o", out, "-m", "mask", "-v", "-q"},
		cli.VersionInfo{Version: "t", Commit: "t"}, &stdout, &stderr)
	if code != exitcode.Success {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
	if strings.Contains(stderr.String(), "12025550999") {
		t.Fatalf("pre-image in stderr: %s", stderr.String())
	}
}
