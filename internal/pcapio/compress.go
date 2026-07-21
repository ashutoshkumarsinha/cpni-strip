package pcapio

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// openMaybeCompressed opens path and wraps with gzip/zstd if detected by magic or extension.
func openMaybeCompressed(path string) (r io.Reader, closer io.Closer, owned bool, err error) {
	var f *os.File
	if path == "-" {
		f = os.Stdin
		owned = false
	} else {
		f, err = os.Open(path)
		if err != nil {
			return nil, nil, false, err
		}
		owned = true
	}

	br := bufio.NewReader(f)
	magic, peekErr := br.Peek(4)
	if peekErr != nil && peekErr != io.EOF && peekErr != bufio.ErrBufferFull {
		if owned {
			_ = f.Close()
		}
		return nil, nil, false, peekErr
	}

	lower := strings.ToLower(path)
	forceGzip := strings.HasSuffix(lower, ".gz") || strings.HasSuffix(lower, ".gzip")
	forceZstd := strings.HasSuffix(lower, ".zst") || strings.HasSuffix(lower, ".zstd")

	switch {
	case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		return wrapGzip(br, f, owned)
	case isZstdMagic(magic):
		return wrapZstd(br, f, owned)
	case forceGzip:
		return wrapGzip(br, f, owned)
	case forceZstd:
		return wrapZstd(br, f, owned)
	default:
		return br, fileCloser{f, owned}, owned, nil
	}
}

func wrapGzip(br *bufio.Reader, f *os.File, owned bool) (io.Reader, io.Closer, bool, error) {
	gz, err := gzip.NewReader(br)
	if err != nil {
		if owned {
			_ = f.Close()
		}
		return nil, nil, false, fmt.Errorf("gzip: %w", err)
	}
	return gz, chainCloser{gz, f, owned}, owned, nil
}

func wrapZstd(br *bufio.Reader, f *os.File, owned bool) (io.Reader, io.Closer, bool, error) {
	zr, err := zstd.NewReader(br)
	if err != nil {
		if owned {
			_ = f.Close()
		}
		return nil, nil, false, fmt.Errorf("zstd: %w", err)
	}
	return zr, zstdFileCloser{zr, f, owned}, owned, nil
}

func isZstdMagic(magic []byte) bool {
	return len(magic) >= 4 &&
		magic[0] == 0x28 && magic[1] == 0xB5 && magic[2] == 0x2F && magic[3] == 0xFD
}

type chainCloser struct {
	a     io.Closer
	f     *os.File
	owned bool
}

func (c chainCloser) Close() error {
	err := c.a.Close()
	if c.owned && c.f != nil {
		if e2 := c.f.Close(); err == nil {
			err = e2
		}
	}
	return err
}

type zstdFileCloser struct {
	zr    *zstd.Decoder
	f     *os.File
	owned bool
}

func (c zstdFileCloser) Close() error {
	c.zr.Close()
	if c.owned && c.f != nil {
		return c.f.Close()
	}
	return nil
}

type fileCloser struct {
	f     *os.File
	owned bool
}

func (c fileCloser) Close() error {
	if c.owned && c.f != nil {
		return c.f.Close()
	}
	return nil
}

func wrapCompressedWriter(w io.Writer, compress string) (io.Writer, io.Closer, error) {
	switch strings.ToLower(compress) {
	case "", "none":
		return w, nopCloser{}, nil
	case "gzip":
		gz := gzip.NewWriter(w)
		return gz, gz, nil
	case "zstd":
		enc, err := zstd.NewWriter(w)
		if err != nil {
			return nil, nil, err
		}
		return enc, enc, nil
	default:
		return nil, nil, fmt.Errorf("unsupported compress %q", compress)
	}
}

type nopCloser struct{}

func (nopCloser) Close() error { return nil }
