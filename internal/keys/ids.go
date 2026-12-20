package keys

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

func randomHexID(prefix string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("keys: generate %s id: %w", prefix, err)
	}
	return prefix + "_" + hex.EncodeToString(raw[:]), nil
}

// NewPersonID returns a fresh person id: per_ followed by 32 lowercase hex
// characters from 16 random bytes.
func NewPersonID() (string, error) {
	return randomHexID("per")
}

// NewSessionID returns a fresh session id: ses_ followed by 32 lowercase hex
// characters from 16 random bytes.
func NewSessionID() (string, error) {
	return randomHexID("ses")
}
