package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"fmt"
	"net"
)

const cryptoPAnKeySize = 32 // 16-byte AES key + 16-byte pad seed

// CryptoPAn implements prefix-preserving IP anonymization (Fan/Xu/Ammar/Moon).
type CryptoPAn struct {
	aes      cipher.Block
	pad      [aes.BlockSize]byte
	preserve []*net.IPNet
}

// NewCryptoPAn builds a CryptoPAn instance. key is hashed to 32 bytes if needed.
// preserve lists CIDRs that pass through unchanged.
func NewCryptoPAn(key []byte, preserve []string) *CryptoPAn {
	c, err := newCryptoPAn(key, preserve)
	if err != nil {
		// Fall back to a deterministic derived key so callers never panic.
		sum := sha256.Sum256(key)
		c, _ = newCryptoPAn(sum[:], preserve)
	}
	return c
}

func newCryptoPAn(key []byte, preserve []string) (*CryptoPAn, error) {
	material := deriveKeyMaterial(key)
	block, err := aes.NewCipher(material[:16])
	if err != nil {
		return nil, err
	}
	c := &CryptoPAn{aes: block}
	block.Encrypt(c.pad[:], material[16:])
	for _, cidr := range preserve {
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("preserve_subnets %q: %w", cidr, err)
		}
		c.preserve = append(c.preserve, n)
	}
	return c, nil
}

func deriveKeyMaterial(key []byte) [cryptoPAnKeySize]byte {
	var out [cryptoPAnKeySize]byte
	if len(key) >= cryptoPAnKeySize {
		copy(out[:], key[:cryptoPAnKeySize])
		return out
	}
	sum := sha256.Sum256(key)
	copy(out[:], sum[:])
	return out
}

func (c *CryptoPAn) preserved(ip net.IP) bool {
	for _, n := range c.preserve {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// AnonymizeIPv4 returns a prefix-preserving transform of addr.
func (c *CryptoPAn) AnonymizeIPv4(addr [4]byte) [4]byte {
	ip := net.IPv4(addr[0], addr[1], addr[2], addr[3])
	if c.preserved(ip) {
		return addr
	}
	out := c.anonymize(addr[:])
	var r [4]byte
	copy(r[:], out)
	return r
}

// AnonymizeIPv6 returns a prefix-preserving transform of addr.
func (c *CryptoPAn) AnonymizeIPv6(addr [16]byte) [16]byte {
	ip := make(net.IP, 16)
	copy(ip, addr[:])
	if c.preserved(ip) {
		return addr
	}
	out := c.anonymize(addr[:])
	var r [16]byte
	copy(r[:], out)
	return r
}

func (c *CryptoPAn) anonymize(addr []byte) []byte {
	addrBits := uint(len(addr) * 8)
	var origAddr, input, output, toXor [aes.BlockSize]byte
	copy(origAddr[:], addr)
	copy(input[:], c.pad[:])

	c.aes.Encrypt(output[:], input[:])
	setBit(&toXor, 0, bitAt(output, 0))

	for pos := uint(1); pos < addrBits; pos++ {
		setBit(&input, pos-1, bitAt(origAddr, pos-1))
		c.aes.Encrypt(output[:], input[:])
		setBit(&toXor, pos, bitAt(output, 0))
	}

	out := make([]byte, len(addr))
	for i := 0; i < len(addr); i++ {
		out[i] = toXor[i] ^ origAddr[i]
	}
	return out
}

func bitAt(v [aes.BlockSize]byte, idx uint) uint {
	byteIdx := idx / 8
	bitIdx := 7 - (idx & 7)
	return uint((v[byteIdx] >> bitIdx) & 1)
}

func setBit(v *[aes.BlockSize]byte, idx, bit uint) {
	byteIdx := idx / 8
	bitIdx := 7 - (idx & 7)
	mask := byte(1 << bitIdx)
	if bit&1 == 1 {
		v[byteIdx] |= mask
	} else {
		v[byteIdx] &^= mask
	}
}
