package transform

import (
	"crypto/sha256"
	"encoding/hex"
)

// PostImageFingerprint returns the first 8 hex chars of SHA-256(post-image).
// Safe for verbose logs — never includes pre-image or salt.
func PostImageFingerprint(post []byte) string {
	sum := sha256.Sum256(post)
	return hex.EncodeToString(sum[:4])
}
