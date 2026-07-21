package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/deeproot/cpni-strip/internal/transform"
)

// Salt holds the pepper used for deterministic hashing.
type Salt struct {
	Bytes       []byte
	Fingerprint string // first 16 hex chars of SHA-256(salt)
	Ephemeral   bool
}

// LoadSalt reads a raw or hex-encoded salt file (32+ bytes preferred).
func LoadSalt(path string) (*Salt, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("salt file: %w", err)
	}
	raw := trimSpace(data)
	if decoded, err := hex.DecodeString(string(raw)); err == nil && len(decoded) >= 16 {
		raw = decoded
	}
	if len(raw) < 16 {
		return nil, fmt.Errorf("salt too short (%d bytes); need ≥16", len(raw))
	}
	return &Salt{Bytes: raw, Fingerprint: fingerprint(raw)}, nil
}

// EphemeralSalt generates a CSPRNG salt for a single run.
func EphemeralSalt() (*Salt, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return &Salt{Bytes: b, Fingerprint: fingerprint(b), Ephemeral: true}, nil
}

func fingerprint(salt []byte) string {
	sum := sha256.Sum256(salt)
	return hex.EncodeToString(sum[:8])
}

func trimSpace(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\n' || b[j-1] == '\r' || b[j-1] == '\t') {
		j--
	}
	return b[i:j]
}

// HMACHasher implements transform.Hasher with HMAC-SHA-256.
type HMACHasher struct {
	Salt []byte
}

func (h *HMACHasher) Digest(preimage []byte, wantLen int, encoding transform.Encoding) ([]byte, error) {
	mac := hmac.New(sha256.New, h.Salt)
	_, _ = mac.Write(preimage)
	sum := mac.Sum(nil)

	switch encoding {
	case transform.EncodingBCD, transform.EncodingTBCD:
		return digestToTBCD(sum, wantLen), nil
	default:
		hexed := hex.EncodeToString(sum)
		out := make([]byte, wantLen)
		if wantLen <= len(hexed) {
			copy(out, hexed[:wantLen])
		} else {
			copy(out, hexed)
			for i := len(hexed); i < wantLen; i++ {
				out[i] = '0'
			}
		}
		return out, nil
	}
}

func digestToTBCD(sum []byte, wantLen int) []byte {
	out := make([]byte, wantLen)
	// Pack hex digits 0-9 from digest into TBCD nibbles; filler 0xF at end if odd.
	digits := make([]byte, 0, wantLen*2)
	for _, b := range sum {
		digits = append(digits, (b>>4)%10, b%10)
		if len(digits) >= wantLen*2 {
			break
		}
	}
	for len(digits) < wantLen*2 {
		digits = append(digits, 0x0F)
	}
	for i := 0; i < wantLen; i++ {
		out[i] = digits[i*2]<<4 | digits[i*2+1]
	}
	return out
}

// CryptoPAn is a placeholder for prefix-preserving IP anonymization.
// Full implementation will follow the CryptoPAn bit-flip construction.
type CryptoPAn struct {
	Key      []byte
	Preserve []string // CIDRs passed through
}

func NewCryptoPAn(key []byte, preserve []string) *CryptoPAn {
	return &CryptoPAn{Key: key, Preserve: preserve}
}

// AnonymizeIPv4 returns a prefix-preserving transform of addr (scaffold: XOR with key material).
func (c *CryptoPAn) AnonymizeIPv4(addr [4]byte) [4]byte {
	var out [4]byte
	sum := sha256.Sum256(append(append([]byte{}, c.Key...), addr[:]...))
	for i := 0; i < 4; i++ {
		out[i] = addr[i] ^ sum[i]
	}
	// Preserve /8 of private lab ranges is handled by caller via Preserve list.
	return out
}
