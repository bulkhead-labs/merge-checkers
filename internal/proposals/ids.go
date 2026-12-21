package proposals

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// NewProposalID returns a fresh proposal id: prp_ followed by 32 lowercase hex
// characters from 16 random bytes.
func NewProposalID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("proposals: generate proposal id: %w", err)
	}
	return "prp_" + hex.EncodeToString(raw[:]), nil
}

// NewNonce returns a fresh proposal action nonce: 32 random bytes as canonical
// unpadded base64url (43 characters).
func NewNonce() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("proposals: generate proposal nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}
