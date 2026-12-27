package enroll

import (
	"crypto/rand"
	"fmt"
	"strings"
	"unicode"
)

const (
	// SetupCodeLength is the number of characters in a one-time setup code:
	// 20 symbols from a 32-symbol alphabet (100 random bits).
	SetupCodeLength = 20
	// setupCodeGroup is the printed group size: XXXX-XXXX-XXXX-XXXX-XXXX.
	setupCodeGroup = 4
	// setupCodeAlphabet is Crockford's 32-symbol base32 alphabet: digits and
	// uppercase letters with I, L, O and U removed to avoid look-alikes.
	setupCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

func isSetupCodeSymbol(r rune) bool {
	return strings.ContainsRune(setupCodeAlphabet, r)
}

// NormalizeSetupCode canonicalizes a setup code typed by a person: case,
// ASCII/Unicode spaces and dashes are ignored, and the remaining characters
// must be exactly 20 symbols from the setup-code alphabet. It returns the
// canonical uppercase 20-character code with no separators.
func NormalizeSetupCode(raw string) (string, bool) {
	var b strings.Builder
	b.Grow(SetupCodeLength)
	for _, r := range strings.ToUpper(raw) {
		if r == '-' || unicode.IsSpace(r) {
			continue
		}
		if !isSetupCodeSymbol(r) {
			return "", false
		}
		b.WriteRune(r)
	}
	code := b.String()
	if len(code) != SetupCodeLength {
		return "", false
	}
	return code, true
}

// FormatSetupCode prints a canonical setup code in five groups of four
// characters joined by dashes: XXXX-XXXX-XXXX-XXXX-XXXX.
func FormatSetupCode(code string) string {
	if len(code) != SetupCodeLength {
		return code
	}
	parts := make([]string, 0, 5)
	for i := 0; i < SetupCodeLength; i += setupCodeGroup {
		parts = append(parts, code[i:i+setupCodeGroup])
	}
	return strings.Join(parts, "-")
}

// GenerateSetupCode returns a fresh canonical 20-character setup code drawn
// uniformly from 100 random bits (20 symbols × 5 bits each).
func GenerateSetupCode() (string, error) {
	// 13 bytes = 104 bits; the first 20 five-bit groups use the first 100
	// bits, leaving four random bits unused.
	raw := make([]byte, 13)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("enroll: generate setup code: %w", err)
	}
	out := make([]byte, SetupCodeLength)
	bitPos := 0
	for i := 0; i < SetupCodeLength; i++ {
		v := 0
		for j := 0; j < 5; j++ {
			byteIdx := bitPos / 8
			bitIdx := 7 - (bitPos % 8)
			v = (v << 1) | int((raw[byteIdx]>>uint(bitIdx))&1)
			bitPos++
		}
		out[i] = setupCodeAlphabet[v]
	}
	return string(out), nil
}

// SetupCodeURL returns the browser link that fills in code on the
// create-organization page. The code stays in the fragment.
func SetupCodeURL(origin, code string) string {
	return origin + "/create-organization#code=" + FormatSetupCode(code)
}

// canonicalInviteToken returns the canonical form whose SHA-256 hash is
// stored for a body invite_token: an existing 43-character base64url invite
// token unchanged, or a normalized 20-character setup code.
func canonicalInviteToken(raw string) (string, bool) {
	if validInviteTokenFormat(raw) {
		return raw, true
	}
	if code, ok := NormalizeSetupCode(raw); ok {
		return code, true
	}
	return "", false
}
