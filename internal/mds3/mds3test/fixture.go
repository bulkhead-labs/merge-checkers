// Package mds3test builds synthetic X.509 chains and signed MDS3 BLOB
// fixtures for tests. It uses only the Go standard library and never contains
// real FIDO metadata or vendor data. It is a test-only helper and is never
// linked by cmd/mc or any non-test package.
package mds3test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"
)

// aaguidExtensionOID mirrors id-fido-gen-ce-aaguid without importing mds3.
var aaguidExtensionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

// Cert is a synthetic certificate, its DER bytes and private key.
type Cert struct {
	Cert *x509.Certificate
	DER  []byte
	Key  crypto.Signer
}

// IssueOptions configures a synthetic certificate. Defaults make a leaf
// certificate acceptable to go-webauthn's packed x5c certificate checks
// (Subject C=US, O, OU="Authenticator Attestation", CN; CA false;
// digitalSignature key usage).
type IssueOptions struct {
	CN             string
	OU             string
	Organization   string
	Country        string
	NotBefore      time.Time
	NotAfter       time.Time
	IsCA           bool
	KeyUsage       x509.KeyUsage
	RSA            bool
	AAGUID         *[16]byte
	AAGUIDCritical bool
}

// NewRoot creates a synthetic self-signed CA certificate.
func NewRoot(t testing.TB, cn string, notBefore, notAfter time.Time) *Cert {
	t.Helper()
	return newCert(t, nil, IssueOptions{
		CN:        cn,
		NotBefore: notBefore,
		NotAfter:  notAfter,
		IsCA:      true,
	})
}

// Issue creates a synthetic certificate signed by p.
func (p *Cert) Issue(t testing.TB, opts IssueOptions) *Cert {
	t.Helper()
	return newCert(t, p, opts)
}

// CrossSignRoot creates a certificate carrying root's subject, public key,
// validity, key usage and CA constraints signed by p (a different root),
// modeling a cross-signed root certificate in an x5c chain.
func (p *Cert) CrossSignRoot(t testing.TB, root *Cert) *Cert {
	t.Helper()
	if p == nil || root == nil {
		t.Fatal("mds3test: CrossSignRoot needs signer and root")
	}
	serialBytes := make([]byte, 16)
	if _, err := rand.Read(serialBytes); err != nil {
		t.Fatalf("mds3test: serial: %v", err)
	}
	serial := new(big.Int).SetBytes(serialBytes)
	if serial.Sign() == 0 {
		serial = big.NewInt(1)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               root.Cert.Subject,
		NotBefore:             root.Cert.NotBefore,
		NotAfter:              root.Cert.NotAfter,
		KeyUsage:              root.Cert.KeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  root.Cert.IsCA,
		SubjectKeyId:          root.Cert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.Cert, root.Cert.PublicKey, p.Key)
	if err != nil {
		t.Fatalf("mds3test: cross-sign root: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("mds3test: parse cross-signed root: %v", err)
	}
	return &Cert{Cert: parsed, DER: der, Key: root.Key}
}

func newCert(t testing.TB, parent *Cert, opts IssueOptions) *Cert {
	t.Helper()
	if opts.NotBefore.IsZero() || opts.NotAfter.IsZero() || !opts.NotAfter.After(opts.NotBefore) {
		t.Fatal("mds3test: certificate validity window is required")
	}
	var key crypto.Signer
	if opts.RSA {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("mds3test: generate RSA key: %v", err)
		}
		key = k
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("mds3test: generate ECDSA key: %v", err)
		}
		key = k
	}
	serialBytes := make([]byte, 16)
	if _, err := rand.Read(serialBytes); err != nil {
		t.Fatalf("mds3test: serial: %v", err)
	}
	serial := new(big.Int).SetBytes(serialBytes)
	if serial.Sign() == 0 {
		serial = big.NewInt(1)
	}
	cn := opts.CN
	if cn == "" {
		cn = "Synthetic Test Certificate"
	}
	org := opts.Organization
	if org == "" {
		org = "Synthetic Test Vendor"
	}
	country := opts.Country
	if country == "" {
		country = "US"
	}
	ou := opts.OU
	if ou == "" {
		if opts.IsCA {
			ou = "Synthetic Test CA"
		} else {
			ou = "Authenticator Attestation"
		}
	}
	usage := opts.KeyUsage
	if usage == 0 {
		if opts.IsCA {
			usage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		} else {
			usage = x509.KeyUsageDigitalSignature
		}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Country:            []string{country},
			Organization:       []string{org},
			OrganizationalUnit: []string{ou},
			CommonName:         cn,
		},
		NotBefore:             opts.NotBefore,
		NotAfter:              opts.NotAfter,
		KeyUsage:              usage,
		BasicConstraintsValid: true,
		IsCA:                  opts.IsCA,
	}
	if opts.AAGUID != nil && !opts.IsCA {
		value, err := asn1.Marshal(opts.AAGUID[:])
		if err != nil {
			t.Fatalf("mds3test: marshal AAGUID extension: %v", err)
		}
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{
			Id:       aaguidExtensionOID,
			Critical: opts.AAGUIDCritical,
			Value:    value,
		})
	}
	parentCert := tmpl
	parentKey := key
	if parent != nil {
		parentCert = parent.Cert
		parentKey = parent.Key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, key.Public(), parentKey)
	if err != nil {
		t.Fatalf("mds3test: create certificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("mds3test: parse certificate: %v", err)
	}
	return &Cert{Cert: parsed, DER: der, Key: key}
}

// Pool returns a fresh x509.CertPool containing the given certificates.
func Pool(certs ...*Cert) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c.Cert)
	}
	return pool
}

// UUID formats a 16-byte AAGUID as a lowercase hyphenated UUID.
func UUID(a [16]byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		a[0:4], a[4:6], a[6:8], a[8:10], a[10:16])
}

// StatusReport is one synthetic MDS3 status report.
type StatusReport struct {
	Status        string
	EffectiveDate string
}

// EntrySpec describes one synthetic metadata entry. Nil StatusReports means a
// default FIDO_CERTIFIED report; nil RootCerts means an empty list.
// OmitPayloadAAGUID builds a non-WebAuthn (U2F/UAF-shaped) entry identified by
// attestationCertificateKeyIdentifiers instead of a payload aaguid, mirroring
// the non-AAGUID entries in a real MDS3 BLOB.
type EntrySpec struct {
	AAGUID            string
	MetadataAAGUID    string
	RootCerts         [][]byte
	StatusReports     []StatusReport
	OmitStatusReports bool
	OmitPayloadAAGUID bool
}

// BlobSpec describes a synthetic MDS3 BLOB payload.
type BlobSpec struct {
	LegalHeader string
	No          int64
	NextUpdate  string
	Entries     []EntrySpec
}

// BuildPayload encodes a synthetic MDS3 BLOB payload as JSON.
func BuildPayload(t testing.TB, spec BlobSpec) []byte {
	t.Helper()
	legal := spec.LegalHeader
	if legal == "" {
		legal = "Synthetic test metadata fixture; not FIDO data."
	}
	no := spec.No
	if no == 0 {
		no = 1
	}
	next := spec.NextUpdate
	if next == "" {
		next = "2030-01-01"
	}
	entries := make([]map[string]any, 0, len(spec.Entries))
	appendReports := func(entry map[string]any, e EntrySpec) {
		if e.OmitStatusReports {
			return
		}
		reports := e.StatusReports
		if reports == nil {
			reports = []StatusReport{{Status: "FIDO_CERTIFIED", EffectiveDate: "2026-01-01"}}
		}
		encoded := make([]map[string]any, 0, len(reports))
		for _, r := range reports {
			m := map[string]any{"status": r.Status}
			if r.EffectiveDate != "" {
				m["effectiveDate"] = r.EffectiveDate
			}
			encoded = append(encoded, m)
		}
		entry["statusReports"] = encoded
	}
	for _, e := range spec.Entries {
		roots := make([]string, 0, len(e.RootCerts))
		for _, der := range e.RootCerts {
			roots = append(roots, base64.StdEncoding.EncodeToString(der))
		}
		if e.OmitPayloadAAGUID {
			keyID := "synthetic-attestation-certificate-key-identifier"
			entry := map[string]any{
				"attestationCertificateKeyIdentifiers": []string{keyID},
				"metadataStatement": map[string]any{
					"attestationCertificateKeyIdentifiers": []string{keyID},
					"attestationRootCertificates":          roots,
				},
			}
			appendReports(entry, e)
			entries = append(entries, entry)
			continue
		}
		metaAAGUID := e.MetadataAAGUID
		if metaAAGUID == "" {
			metaAAGUID = e.AAGUID
		}
		entry := map[string]any{
			"aaguid": e.AAGUID,
			"metadataStatement": map[string]any{
				"aaguid":                      metaAAGUID,
				"attestationRootCertificates": roots,
			},
		}
		appendReports(entry, e)
		entries = append(entries, entry)
	}
	payload := map[string]any{
		"legalHeader": legal,
		"no":          no,
		"nextUpdate":  next,
		"entries":     entries,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("mds3test: marshal payload: %v", err)
	}
	return raw
}

// SignRawJWS signs an arbitrary payload JSON as a compact JWS with the given
// signer certificate (leaf x5c entry first) and optional extra DER chain certs.
func SignRawJWS(t testing.TB, payload []byte, signer *Cert, alg string, extraCerts ...[]byte) []byte {
	t.Helper()
	if signer == nil {
		t.Fatal("mds3test: nil signer")
	}
	if alg == "" {
		if _, ok := signer.Key.(*rsa.PrivateKey); ok {
			alg = "RS256"
		} else {
			alg = "ES256"
		}
	}
	x5c := []string{base64.StdEncoding.EncodeToString(signer.DER)}
	for _, der := range extraCerts {
		x5c = append(x5c, base64.StdEncoding.EncodeToString(der))
	}
	header := map[string]any{"alg": alg, "typ": "JWT", "x5c": x5c}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("mds3test: marshal header: %v", err)
	}
	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := headerB64 + "." + payloadB64
	sum := sha256.Sum256([]byte(signingInput))
	var sig []byte
	switch alg {
	case "ES256":
		key, ok := signer.Key.(*ecdsa.PrivateKey)
		if !ok || key.Curve != elliptic.P256() {
			t.Fatal("mds3test: ES256 needs an ECDSA P-256 signer")
		}
		sig, err = ecdsa.SignASN1(rand.Reader, key, sum[:])
	case "RS256":
		key, ok := signer.Key.(*rsa.PrivateKey)
		if !ok {
			t.Fatal("mds3test: RS256 needs an RSA signer")
		}
		sig, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	default:
		t.Fatalf("mds3test: unsupported alg %q", alg)
	}
	if err != nil {
		t.Fatalf("mds3test: sign JWS: %v", err)
	}
	return []byte(signingInput + "." + base64.RawURLEncoding.EncodeToString(sig))
}

// SignBlob builds and signs a synthetic MDS3 BLOB.
func SignBlob(t testing.TB, spec BlobSpec, signer *Cert, alg string, extraCerts ...[]byte) []byte {
	t.Helper()
	return SignRawJWS(t, BuildPayload(t, spec), signer, alg, extraCerts...)
}

// WriteFile writes raw bytes to path (mode 0600) for metadata-file tests.
func WriteFile(t testing.TB, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("mds3test: write %s: %v", path, err)
	}
}
