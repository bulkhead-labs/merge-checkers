package webauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
)

const maxES256Signature = 72 // DER-encoded ES256 signatures are at most 72 bytes.

func parsePublicKey(spki []byte) (*ecdsa.PublicKey, Reason) {
	parsed, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, ReasonMalformedPublicKey
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil || !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, ReasonMalformedPublicKey
	}
	return pub, ""
}

func verifyES256(pub *ecdsa.PublicKey, authenticatorData, clientDataJSON, signature []byte) bool {
	clientDataHash := sha256.Sum256(clientDataJSON)
	signed := make([]byte, 0, len(authenticatorData)+len(clientDataHash))
	signed = append(signed, authenticatorData...)
	signed = append(signed, clientDataHash[:]...)
	digest := sha256.Sum256(signed)
	return ecdsa.VerifyASN1(pub, digest[:], signature)
}
