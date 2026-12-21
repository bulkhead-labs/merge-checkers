package release

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// NewReleaseRequestID returns a fresh release request id: rrq_ followed by 32
// lowercase hex characters from 16 random bytes.
func NewReleaseRequestID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("release: generate release request id: %w", err)
	}
	return "rrq_" + hex.EncodeToString(raw[:]), nil
}

// NewNonce returns a fresh release action nonce: 32 random bytes as canonical
// unpadded base64url (43 characters).
func NewNonce() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("release: generate release nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}
