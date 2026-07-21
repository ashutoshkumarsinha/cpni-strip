package pcapio_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/deeproot/cpni-strip/internal/pcapio"
)

// T9.1 — Fuzz PCAP/PCAPNG readers: mutated containers must not panic.
func FuzzOpenReaderBytes(f *testing.F) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		f.Fatal("no caller")
	}
	root := filepath.Join(filepath.Dir(thisFile), "..", "..")
	for _, name := range []string{
		"testdata/sip_invite_sdp.pcap",
		"testdata/pcapng_with_secrets.pcapng",
		"testdata/rtp_g711.pcap",
	} {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			continue
		}
		f.Add(data)
	}
	f.Add([]byte{0x0a, 0x0d, 0x0d, 0x0a})
	f.Add([]byte{0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00})
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := pcapio.OpenReaderBytes(data, pcapio.ReaderOptions{ScanComments: true})
		if err != nil {
			return
		}
		defer r.Close()
		for i := 0; i < 256; i++ {
			_, err := r.Next()
			if errors.Is(err, io.EOF) || err != nil {
				return
			}
		}
	})
}
