package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deeproot/cpni-strip/internal/cli"
	"github.com/deeproot/cpni-strip/internal/exitcode"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/testutil"
)

// T9.2 — Security: verbose stderr / JSON must not contain salt bytes or raw MSISDN.
func TestExecute_VerboseNoSaltOrMSISDN(t *testing.T) {
	msisdn := "+12025550143"
	digits := "12025550143"
	saltMaterial := "PHASE9_SECRET_SALT_BYTES_32CH!!" // 32 bytes
	saltPath := filepath.Join(t.TempDir(), "vault.salt")
	if err := os.WriteFile(saltPath, []byte(saltMaterial), 0o600); err != nil {
		t.Fatal(err)
	}

	sipMsg := []byte("INVITE sip:" + msisdn + "@ims.example.com SIP/2.0\r\n" +
		"From: <sip:" + msisdn + "@ims.example.com>;tag=a\r\n" +
		"To: <sip:bob@ims.example.com>\r\n" +
		"P-Asserted-Identity: <sip:" + msisdn + "@ims.example.com>\r\n" +
		"Call-ID: t9@host\r\n" +
		"Content-Length: 0\r\n\r\n")
	in := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{pktUDPv4CLI(sipMsg)})
	out := filepath.Join(t.TempDir(), "out.pcap")

	var stdout, stderr bytes.Buffer
	code := cli.Execute([]string{
		"-i", in, "-o", out, "-m", "hash", "--salt-file", saltPath, "-v", "-j",
	}, ver(), &stdout, &stderr)
	if code != exitcode.Success {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}

	log := stderr.String()
	for _, forbidden := range []string{saltMaterial, msisdn, digits} {
		if strings.Contains(log, forbidden) {
			t.Fatalf("forbidden %q found in stderr:\n%s", forbidden, log)
		}
	}
	if !strings.Contains(log, "fingerprint=") && !strings.Contains(log, "salt_fingerprint") {
		t.Fatalf("expected fingerprint-only audit trail:\n%s", log)
	}

	// JSON line must carry fingerprint, never raw salt.
	var report metrics.Report
	for _, line := range strings.Split(log, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "{") {
			if err := json.Unmarshal([]byte(line), &report); err != nil {
				t.Fatalf("json: %v", err)
			}
			break
		}
	}
	if report.SaltFingerprint == "" {
		t.Fatal("expected salt_fingerprint in JSON")
	}
	if strings.Contains(report.SaltFingerprint, saltMaterial) {
		t.Fatal("salt material in fingerprint field")
	}
}

// pktUDPv4CLI builds a minimal Ethernet/IPv4/UDP frame (duplicated lightly for cli_test).
func pktUDPv4CLI(payload []byte) *pcapio.Packet {
	eth := make([]byte, 14+20+8+len(payload))
	// Ethertype IPv4
	eth[12], eth[13] = 0x08, 0x00
	ip := eth[14:]
	ip[0] = 0x45
	ip[9] = 17 // UDP
	copy(ip[12:16], []byte{10, 0, 0, 1})
	copy(ip[16:20], []byte{10, 0, 0, 2})
	udp := ip[20:]
	udp[0], udp[1] = 0x13, 0xc4 // 5060
	udp[2], udp[3] = 0x13, 0xc4
	ulen := uint16(8 + len(payload))
	udp[4], udp[5] = byte(ulen>>8), byte(ulen)
	copy(udp[8:], payload)
	total := uint16(20 + 8 + len(payload))
	ip[2], ip[3] = byte(total>>8), byte(total)
	return &pcapio.Packet{
		TimestampS: 1,
		CapLen:     uint32(len(eth)),
		WireLen:    uint32(len(eth)),
		Data:       eth,
		LinkType:   1,
	}
}
