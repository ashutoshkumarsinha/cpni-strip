package pcapio_test

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/dissect/layers"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/pipeline"
	"github.com/deeproot/cpni-strip/internal/testutil"
	"github.com/klauspost/compress/zstd"
)

// T3.1 — PCAPNG with DSB → output has zero DSB blocks.
func TestPCAPNG_DSBDropped(t *testing.T) {
	in := buildPCAPNGWithExtras(t, true, false, "")
	out := filepath.Join(t.TempDir(), "out.pcapng")

	r, err := pcapio.OpenReaderOpts(in, pcapio.ReaderOptions{ScanComments: true})
	if err != nil {
		t.Fatal(err)
	}
	sr := r.(pcapio.StatsReader)
	for {
		_, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	st := sr.CaptureStats()
	_ = r.Close()
	if st.DSBDropped < 1 {
		t.Fatalf("DSBDropped=%d", st.DSBDropped)
	}

	_, err = pipeline.Run(pipeline.Options{
		Input: in, Output: out, Mode: config.ModeMask,
		Engine: config.DefaultEngine(), ScanComments: true,
	}, metrics.NewCollector())
	if err != nil {
		t.Fatal(err)
	}
	n, err := pcapio.CountBlocksOfType(out, 0x0000000a)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("output DSB count=%d want 0", n)
	}
	// Persist fixture
	copyToTestdata(t, in, "pcapng_with_secrets.pcapng")
}

// T3.2 — NRB dropped (hostnames treated as CPNI).
func TestPCAPNG_NRBDropped(t *testing.T) {
	in := buildPCAPNGWithExtras(t, false, true, "")
	r, err := pcapio.OpenReaderOpts(in, pcapio.ReaderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for {
		_, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	st := r.(pcapio.StatsReader).CaptureStats()
	if st.NRBDropped < 1 {
		t.Fatalf("NRBDropped=%d", st.NRBDropped)
	}
	out := filepath.Join(t.TempDir(), "out.pcapng")
	_, err = pipeline.Run(pipeline.Options{
		Input: in, Output: out, Mode: config.ModeMask, Engine: config.DefaultEngine(),
	}, metrics.NewCollector())
	if err != nil {
		t.Fatal(err)
	}
	n, err := pcapio.CountBlocksOfType(out, 0x00000004)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("output NRB count=%d", n)
	}
}

// T3.3 — Comment with E.164 redacted when scan-comments.
func TestCommentRedaction(t *testing.T) {
	raw := []byte("caller +12025550143 dialed sip:+12025550999@ims.example.com")
	out, n := pcapio.RedactCPNIInText(raw, 'X')
	if n < 1 {
		t.Fatal("expected redactions")
	}
	if pcapio.ContainsCPNI(out) {
		t.Fatalf("CPNI remains: %s", out)
	}

	in := buildPCAPNGWithExtras(t, false, false, "note: +12025550143 called")
	r, err := pcapio.OpenReaderOpts(in, pcapio.ReaderOptions{ScanComments: true})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for {
		_, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	st := r.(pcapio.StatsReader).CaptureStats()
	if st.CommentsRedacted < 1 {
		t.Fatalf("CommentsRedacted=%d", st.CommentsRedacted)
	}
}

// T3.4 — gzip round-trip.
func TestCompressGzipRoundTrip(t *testing.T) {
	payload := bytes.Repeat([]byte{0xAB}, 40)
	plain := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{{
		TimestampS: 1, CapLen: uint32(len(payload)), WireLen: uint32(len(payload)),
		Data: payload, LinkType: 1,
	}})
	gzPath := plain + ".gz"
	if err := gzipFile(plain, gzPath); err != nil {
		t.Fatal(err)
	}
	outGz := filepath.Join(t.TempDir(), "out.pcap.gz")
	col := metrics.NewCollector()
	_, err := pipeline.Run(pipeline.Options{
		Input: gzPath, Output: outGz, Mode: config.ModeMask,
		Engine: config.DefaultEngine(), Compress: "gzip",
	}, col)
	if err != nil {
		t.Fatal(err)
	}
	// Inflate and reopen
	plainOut := filepath.Join(t.TempDir(), "plain.pcap")
	if err := gunzipFile(outGz, plainOut); err != nil {
		t.Fatal(err)
	}
	_, _, pkts := testutil.LoadPCAP(t, plainOut)
	if len(pkts) != 1 || !bytes.Equal(pkts[0].Data, payload) {
		t.Fatalf("round-trip failed packets=%d", len(pkts))
	}
}

func TestCompressZstdRoundTrip(t *testing.T) {
	payload := bytes.Repeat([]byte{0xCD}, 32)
	plain := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{{
		TimestampS: 1, CapLen: uint32(len(payload)), WireLen: uint32(len(payload)),
		Data: payload, LinkType: 1,
	}})
	zstPath := plain + ".zst"
	if err := zstdFile(plain, zstPath); err != nil {
		t.Fatal(err)
	}
	outZ := filepath.Join(t.TempDir(), "out.pcap.zst")
	_, err := pipeline.Run(pipeline.Options{
		Input: zstPath, Output: outZ, Mode: config.ModeMask,
		Engine: config.DefaultEngine(), Compress: "zstd",
	}, metrics.NewCollector())
	if err != nil {
		t.Fatal(err)
	}
	plainOut := filepath.Join(t.TempDir(), "plain.pcap")
	if err := unzstdFile(outZ, plainOut); err != nil {
		t.Fatal(err)
	}
	_, _, pkts := testutil.LoadPCAP(t, plainOut)
	if len(pkts) != 1 {
		t.Fatalf("packets=%d", len(pkts))
	}
}

// T3.5 — stdin/stdout pipe round-trip via CLI.
func TestStdinStdoutPipe(t *testing.T) {
	payload := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	in := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{{
		TimestampS: 1, CapLen: 8, WireLen: 8, Data: payload, LinkType: 1,
	}})
	data, err := os.ReadFile(in)
	if err != nil {
		t.Fatal(err)
	}

	bin := buildBinary(t)
	cmd := exec.Command(bin, "-i", "-", "-o", "-", "-q")
	cmd.Stdin = bytes.NewReader(data)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("run: %v stderr=%s", err, stderr.String())
	}
	outPath := filepath.Join(t.TempDir(), "piped.pcap")
	if err := os.WriteFile(outPath, stdout.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, pkts := testutil.LoadPCAP(t, outPath)
	if len(pkts) != 1 || !bytes.Equal(pkts[0].Data, payload) {
		t.Fatalf("pipe round-trip failed")
	}
}

func TestSnaplenTruncate(t *testing.T) {
	payload := bytes.Repeat([]byte{0x11}, 100)
	in := testutil.WriteTempPCAP(t, 1, []*pcapio.Packet{{
		TimestampS: 1, CapLen: 100, WireLen: 100, Data: payload, LinkType: 1,
	}})
	out := filepath.Join(t.TempDir(), "snap.pcap")
	_, err := pipeline.Run(pipeline.Options{
		Input: in, Output: out, Mode: config.ModeMask,
		Engine: config.DefaultEngine(), Snaplen: 40,
	}, metrics.NewCollector())
	if err != nil {
		t.Fatal(err)
	}
	_, _, pkts := testutil.LoadPCAP(t, out)
	if pkts[0].CapLen != 40 {
		t.Fatalf("caplen=%d", pkts[0].CapLen)
	}
}

func TestLinuxSLLParse(t *testing.T) {
	// SLL header 16 bytes + IPv4/UDP minimal
	sll := make([]byte, 16)
	binary.BigEndian.PutUint16(sll[14:], 0x0800)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], 28)
	ip[9] = 17
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[4:], 8)
	frame := append(append(sll, ip...), udp...)
	f, ok := layers.Parse(frame, layers.LinkLinuxSLL)
	if !ok || f.L3Proto != 0x0800 || f.L4Proto != 17 {
		t.Fatalf("sll parse ok=%v frame=%+v", ok, f)
	}
}

func TestRawIPParse(t *testing.T) {
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], 20)
	ip[9] = 1 // ICMP
	f, ok := layers.Parse(ip, layers.LinkRaw)
	if !ok || f.L3Proto != layers.ProtoIPv4 {
		t.Fatalf("raw parse ok=%v", ok)
	}
}

// --- helpers ---

func buildPCAPNGWithExtras(t *testing.T, dsb, nrb bool, comment string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "extra.pcapng")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	writeSHB(f)
	writeIDB(f, 1, comment)
	if dsb {
		writeDSB(f)
	}
	if nrb {
		writeNRB(f)
	}
	payload := []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03}
	writeEPB(f, payload)
	return path
}

func writeSHB(w io.Writer) {
	b := make([]byte, 28)
	binary.LittleEndian.PutUint32(b[0:], 0x0a0d0d0a)
	binary.LittleEndian.PutUint32(b[4:], 28)
	binary.LittleEndian.PutUint32(b[8:], 0x1A2B3C4D)
	binary.LittleEndian.PutUint16(b[12:], 1)
	binary.LittleEndian.PutUint64(b[16:], 0xffffffffffffffff)
	binary.LittleEndian.PutUint32(b[24:], 28)
	_, _ = w.Write(b)
}

func writeIDB(w io.Writer, linkType uint16, comment string) {
	opt := encodeCommentOption(comment)
	bodyLen := 8 + len(opt) // linktype+res+snaplen + options
	blockLen := 8 + bodyLen + 4
	blockLen = (blockLen + 3) &^ 3
	buf := make([]byte, blockLen)
	binary.LittleEndian.PutUint32(buf[0:], 0x00000001)
	binary.LittleEndian.PutUint32(buf[4:], uint32(blockLen))
	binary.LittleEndian.PutUint16(buf[8:], linkType)
	binary.LittleEndian.PutUint32(buf[12:], 0)
	copy(buf[16:], opt)
	binary.LittleEndian.PutUint32(buf[blockLen-4:], uint32(blockLen))
	_, _ = w.Write(buf)
}

func encodeCommentOption(comment string) []byte {
	if comment == "" {
		// end of options
		return []byte{0, 0, 0, 0}
	}
	val := []byte(comment)
	padded := (len(val) + 3) &^ 3
	out := make([]byte, 4+padded+4)
	binary.LittleEndian.PutUint16(out[0:], 1) // opt_comment
	binary.LittleEndian.PutUint16(out[2:], uint16(len(val)))
	copy(out[4:], val)
	// endofopt
	return out
}

func writeDSB(w io.Writer) {
	// Minimal DSB: type + secrets type + secrets data
	secrets := []byte("TLS_SECRET_MATERIAL_XXXX")
	// content = secrets_type(4) + secrets_length(4) + secrets + options?
	contentLen := 8 + len(secrets)
	paddedContent := (contentLen + 3) &^ 3
	blockLen := 8 + paddedContent + 4
	buf := make([]byte, blockLen)
	binary.LittleEndian.PutUint32(buf[0:], 0x0000000a)
	binary.LittleEndian.PutUint32(buf[4:], uint32(blockLen))
	binary.LittleEndian.PutUint32(buf[8:], 0x544c534b) // tls keylog-ish
	binary.LittleEndian.PutUint32(buf[12:], uint32(len(secrets)))
	copy(buf[16:], secrets)
	binary.LittleEndian.PutUint32(buf[blockLen-4:], uint32(blockLen))
	_, _ = w.Write(buf)
}

func writeNRB(w io.Writer) {
	// One IPv4 record: type(2)+len(2)+value (addr + name\0)
	name := append([]byte("host.example.com"), 0)
	value := append([]byte{10, 0, 0, 1}, name...)
	rec := make([]byte, 4+len(value))
	binary.LittleEndian.PutUint16(rec[0:], 1) // nres_ip4record
	binary.LittleEndian.PutUint16(rec[2:], uint16(len(value)))
	copy(rec[4:], value)
	recPad := (len(rec) + 3) &^ 3
	// end record
	end := []byte{0, 0, 0, 0}
	content := make([]byte, recPad+len(end))
	copy(content, rec)
	copy(content[recPad:], end)
	blockLen := 8 + len(content) + 4
	buf := make([]byte, blockLen)
	binary.LittleEndian.PutUint32(buf[0:], 0x00000004)
	binary.LittleEndian.PutUint32(buf[4:], uint32(blockLen))
	copy(buf[8:], content)
	binary.LittleEndian.PutUint32(buf[blockLen-4:], uint32(blockLen))
	_, _ = w.Write(buf)
}

func writeEPB(w io.Writer, payload []byte) {
	capLen := uint32(len(payload))
	padded := (capLen + 3) &^ 3
	blockLen := 32 + int(padded)
	buf := make([]byte, blockLen)
	binary.LittleEndian.PutUint32(buf[0:], 0x00000006)
	binary.LittleEndian.PutUint32(buf[4:], uint32(blockLen))
	binary.LittleEndian.PutUint32(buf[20:], capLen)
	binary.LittleEndian.PutUint32(buf[24:], capLen)
	copy(buf[28:], payload)
	binary.LittleEndian.PutUint32(buf[blockLen-4:], uint32(blockLen))
	_, _ = w.Write(buf)
}

func gzipFile(src, dst string) error {
	in, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	if _, err := gz.Write(in); err != nil {
		return err
	}
	return gz.Close()
}

func gunzipFile(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	out, err := io.ReadAll(gz)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, out, 0o644)
}

func zstdFile(src, dst string) error {
	in, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	enc, err := zstd.NewWriter(f)
	if err != nil {
		return err
	}
	if _, err := enc.Write(in); err != nil {
		return err
	}
	return enc.Close()
}

func unzstdFile(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	dec, err := zstd.NewReader(f)
	if err != nil {
		return err
	}
	defer dec.Close()
	out, err := io.ReadAll(dec)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, out, 0o644)
}

func buildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "cpni-strip")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/cpni-strip")
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func copyToTestdata(t *testing.T, src, name string) {
	t.Helper()
	dst := filepath.Join(repoRoot(t), "testdata", name)
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Dir(dst), 0o755)
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatal(err)
	}
}
