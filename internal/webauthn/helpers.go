package webauthn

import (
	"encoding/base64"
	"encoding/binary"
)

// ChallengeFromClientData parses clientDataJSON with the same strict parser
// VerifyAssertion uses and returns the canonical challenge string and its 32
// bytes. It does not check type or origin; VerifyAssertion still checks every
// rule itself.
func ChallengeFromClientData(raw []byte) (string, [32]byte, error) {
	var out [32]byte
	cd, reason := parseClientData(raw)
	if reason != "" {
		return "", out, fail(reason)
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(cd.challenge)
	if err != nil || len(decoded) != 32 {
		return "", out, fail(ReasonChallengeMismatch)
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != cd.challenge {
		return "", out, fail(ReasonChallengeMismatch)
	}
	copy(out[:], decoded)
	return cd.challenge, out, nil
}

// SignCountFromAuthenticatorData returns the signature counter from a 37-byte
// assertion authenticator data (flags at byte 32, big-endian counter at bytes
// 33..37). It does not validate the rest of the authenticator data; callers
// use it only after VerifyAssertion reports an otherwise valid assertion.
func SignCountFromAuthenticatorData(raw []byte) (uint32, error) {
	if len(raw) != authDataLen {
		return 0, fail(ReasonMalformedAuthenticatorData)
	}
	return binary.BigEndian.Uint32(raw[33:37]), nil
}
