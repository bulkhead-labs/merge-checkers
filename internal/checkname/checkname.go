// Package checkname derives the per-base GitHub check name for a protected
// branch. It is the one shared function used by the signer, enforce, doctor
// and test harnesses.
package checkname

import "unicode/utf8"

const (
	// Prefix is the fixed check-name prefix. The full required check name is
	// Prefix + "/" + encoded branch bytes.
	Prefix = "merge-checkers"
	// MaxLen is the longest accepted check context in bytes. It stays within
	// GitHub's 100-character commit status context limit so the same name works
	// for check runs and commit statuses.
	MaxLen = 100
	// MaxBaseRefLen bounds a stored base_ref branch name in bytes.
	MaxBaseRefLen = 1024
)

// ValidBaseRef reports whether baseRef is a non-empty, valid UTF-8 branch name
// with no control characters and within MaxBaseRefLen bytes.
func ValidBaseRef(baseRef string) bool {
	if baseRef == "" || len(baseRef) > MaxBaseRefLen || !utf8.ValidString(baseRef) {
		return false
	}
	for _, r := range baseRef {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// ContextFor returns the required check context for baseRef, or "" when the
// name is refused (empty/invalid base_ref, or over-long after encoding). Every
// byte outside [a-z0-9._/-] is percent-encoded with lowercase hex, so the
// mapping is injective and differs from the plain "merge-checkers" name.
func ContextFor(baseRef string) string {
	if !ValidBaseRef(baseRef) {
		return ""
	}
	out := make([]byte, 0, len(Prefix)+1+len(baseRef))
	out = append(out, Prefix...)
	out = append(out, '/')
	const hex = "0123456789abcdef"
	for i := 0; i < len(baseRef); i++ {
		c := baseRef[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '/' || c == '-' {
			if len(out)+1 > MaxLen {
				return ""
			}
			out = append(out, c)
			continue
		}
		if len(out)+3 > MaxLen {
			return ""
		}
		out = append(out, '%', hex[c>>4], hex[c&0x0f])
	}
	return string(out)
}
