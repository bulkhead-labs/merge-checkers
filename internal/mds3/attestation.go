package mds3

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"time"
)

// Packed attestation COSE algorithm identifiers accepted in v0.1.
const (
	AlgES256 int64 = -7
	AlgRS256 int64 = -257
)

// AAGUIDExtensionOID is id-fido-gen-ce-aaguid (1.3.6.1.4.1.45724.1.1.4).
var AAGUIDExtensionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

// Attestation is a parsed WebAuthn attestation statement plus the raw
// authenticator and client data needed to verify a direct packed x5c
// assertion. Format is the attestation object fmt; Alg is the packed attStmt
// alg; Signature is attStmt sig; X5C is attStmt x5c (DER certificates, leaf
// first). HasX5C records whether x5c was present at all, and Malformed records
// a statement whose fields could not be decoded into the expected types.
type Attestation struct {
	Format    string
	Alg       int64
	Signature []byte
	X5C       [][]byte
	HasX5C    bool
	Malformed bool
}

// VerifyAttestation verifies a direct packed x5c attestation statement against
// this metadata entry at the verification clock. Registration protocol checks
// (challenge, origin, RP ID hash, flags and credential public key) remain with
// go-webauthn; this adds the MDS3 attestation trust anchor, AAGUID binding,
// certificate requirements, signature and chain checks.
func (e *Entry) VerifyAttestation(now time.Time, att Attestation, authData, clientDataJSON []byte) error {
	if e == nil {
		return fmt.Errorf("%w: no metadata entry", ErrAttestationChain)
	}
	if e.roots == nil || len(e.roots.Subjects()) == 0 {
		return fmt.Errorf("%w: metadata entry has no attestation root certificates", ErrAttestationChain)
	}
	if att.Malformed {
		return fmt.Errorf("%w: statement fields have unexpected types", ErrAttestationMalformed)
	}
	if att.Format != "packed" {
		return fmt.Errorf("%w: %q is not packed direct attestation", ErrAttestationFormat, att.Format)
	}
	if !att.HasX5C || len(att.X5C) == 0 {
		return fmt.Errorf("%w: packed self attestation or missing x5c", ErrAttestationMissing)
	}
	if att.Alg != AlgES256 && att.Alg != AlgRS256 {
		return fmt.Errorf("%w: %d", ErrAttestationAlgorithm, att.Alg)
	}
	if len(authData) < 37+16 {
		return fmt.Errorf("%w: authenticator data has no attested credential AAGUID", ErrAttestationMalformed)
	}
	authAAGUID := hex.EncodeToString(authData[37:53])
	if authAAGUID != e.AAGUID {
		return fmt.Errorf("%w: authData AAGUID %s does not match metadata entry %s", ErrAttestationAAGUID, authAAGUID, e.AAGUID)
	}
	if len(att.X5C) > 16 {
		return fmt.Errorf("%w: x5c chain too long", ErrAttestationCertificate)
	}
	certs := make([]*x509.Certificate, len(att.X5C))
	for i, der := range att.X5C {
		if len(der) == 0 {
			return fmt.Errorf("%w: empty x5c certificate", ErrAttestationCertificate)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("%w: x5c certificate: %v", ErrAttestationCertificate, err)
		}
		certs[i] = cert
	}
	leaf := certs[0]
	if leaf.IsCA {
		return fmt.Errorf("%w: attestation leaf certificate is a CA", ErrAttestationCertificate)
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return fmt.Errorf("%w: attestation leaf lacks digitalSignature key usage", ErrAttestationCertificate)
	}
	for _, cert := range certs {
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return fmt.Errorf("%w: certificate %q is not valid at the verification clock", ErrAttestationCertificate, cert.Subject.CommonName)
		}
	}
	if err := checkAAGUIDExtension(leaf, authAAGUID); err != nil {
		return err
	}
	if err := verifyAttestationSignature(leaf, att.Alg, authData, clientDataJSON, att.Signature); err != nil {
		return err
	}
	inter := x509.NewCertPool()
	for _, cert := range certs[1:] {
		inter.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         e.roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrAttestationChain, err)
	}
	return nil
}

func checkAAGUIDExtension(leaf *x509.Certificate, authAAGUID string) error {
	found := false
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(AAGUIDExtensionOID) {
			continue
		}
		if found {
			return fmt.Errorf("%w: duplicate AAGUID extension", ErrAttestationAAGUID)
		}
		found = true
		if ext.Critical {
			return fmt.Errorf("%w: AAGUID extension is critical", ErrAttestationAAGUID)
		}
		var raw []byte
		rest, err := asn1.Unmarshal(ext.Value, &raw)
		if err != nil || len(rest) != 0 || len(raw) != 16 {
			return fmt.Errorf("%w: AAGUID extension is malformed", ErrAttestationAAGUID)
		}
		if hex.EncodeToString(raw) != authAAGUID {
			return fmt.Errorf("%w: certificate AAGUID does not match authenticator data", ErrAttestationAAGUID)
		}
	}
	return nil
}

func verifyAttestationSignature(leaf *x509.Certificate, alg int64, authData, clientDataJSON, sig []byte) error {
	if len(sig) == 0 {
		return fmt.Errorf("%w: empty signature", ErrAttestationSignature)
	}
	clientHash := sha256.Sum256(clientDataJSON)
	message := make([]byte, 0, len(authData)+len(clientHash))
	message = append(message, authData...)
	message = append(message, clientHash[:]...)
	sum := sha256.Sum256(message)
	switch alg {
	case AlgES256:
		pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			return fmt.Errorf("%w: ES256 requires a P-256 leaf key", ErrAttestationAlgorithm)
		}
		if !ecdsa.VerifyASN1(pub, sum[:], sig) {
			return fmt.Errorf("%w: ECDSA signature does not verify", ErrAttestationSignature)
		}
	case AlgRS256:
		pub, ok := leaf.PublicKey.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: RS256 requires an RSA leaf key", ErrAttestationAlgorithm)
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
			return fmt.Errorf("%w: RSA signature does not verify", ErrAttestationSignature)
		}
	default:
		return fmt.Errorf("%w: %d", ErrAttestationAlgorithm, alg)
	}
	return nil
}
