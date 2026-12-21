package mds3

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// MaxBlobBytes caps the operator-bundled metadata file size.
const MaxBlobBytes = 32 << 20

// dateLayout is the MDS3 date format used by nextUpdate and effectiveDate.
const dateLayout = "2006-01-02"

// Blob is a verified, parsed MDS3 BLOB.
type Blob struct {
	LegalHeader string
	No          int64
	NextUpdate  time.Time
	entries     map[string]*Entry
}

// Lookup returns the metadata entry for a 32-hex AAGUID (case-insensitive).
func (b *Blob) Lookup(aaguid string) (*Entry, bool) {
	if b == nil {
		return nil, false
	}
	e, ok := b.entries[strings.ToLower(aaguid)]
	return e, ok
}

// Entry is one verified authenticator metadata entry. RootCertificates are the
// parsed attestationRootCertificates from the entry's metadataStatement.
type Entry struct {
	AAGUID           string
	RootCertificates []*x509.Certificate

	roots            *x509.CertPool
	latestStatus     string
	latestStatusDate time.Time
	hasStatus        bool
}

// Status returns the latest status report's status string, if any.
func (e *Entry) Status() (string, bool) {
	if e == nil || !e.hasStatus {
		return "", false
	}
	return e.latestStatus, true
}

// accepted statuses in v0.1: no certification-level policy is enforced here,
// but an entry whose latest status is unknown, revoked or compromised is
// refused.
var knownStatuses = map[string]bool{
	"NOT_FIDO_CERTIFIED":           true,
	"FIDO_CERTIFIED":               true,
	"FIDO_CERTIFIED_L1":            true,
	"FIDO_CERTIFIED_L1plus":        true,
	"FIDO_CERTIFIED_L2":            true,
	"FIDO_CERTIFIED_L2plus":        true,
	"FIDO_CERTIFIED_L3":            true,
	"FIDO_CERTIFIED_L3plus":        true,
	"FIPS140_CERTIFIED_L1":         true,
	"FIPS140_CERTIFIED_L2":         true,
	"FIPS140_CERTIFIED_L3":         true,
	"FIPS140_CERTIFIED_L4":         true,
	"UPDATE_AVAILABLE":             true,
	"SELF_ASSERTION_SUBMITTED":     true,
	"USER_VERIFICATION_BYPASS":     true,
	"ATTESTATION_KEY_COMPROMISE":   true,
	"USER_KEY_REMOTE_COMPROMISE":   true,
	"USER_KEY_PHYSICAL_COMPROMISE": true,
	"REVOKED":                      true,
	"RETIRED":                      true,
}

var refusedStatuses = map[string]bool{
	"REVOKED":                      true,
	"RETIRED":                      true,
	"ATTESTATION_KEY_COMPROMISE":   true,
	"USER_KEY_REMOTE_COMPROMISE":   true,
	"USER_KEY_PHYSICAL_COMPROMISE": true,
	"USER_VERIFICATION_BYPASS":     true,
}

// CheckStatus refuses missing, unknown, revoked or compromised latest status
// reports. Every other known MDS3 status is accepted (no certification-level
// policy in v0.1).
func (e *Entry) CheckStatus() error {
	if e == nil || !e.hasStatus {
		return ErrEntryStatusMissing
	}
	if !knownStatuses[e.latestStatus] {
		return fmt.Errorf("%w: %q", ErrEntryStatusUnknown, e.latestStatus)
	}
	if refusedStatuses[e.latestStatus] {
		return fmt.Errorf("%w: %s", ErrEntryStatusRefused, e.latestStatus)
	}
	return nil
}

// Verifier loads and verifies one operator-bundled metadata file lazily, once.
type Verifier struct {
	path  string
	roots *x509.CertPool

	mu      sync.Mutex
	loaded  bool
	blob    *Blob
	loadErr error
}

// NewVerifier returns a verifier for the metadata file at path. An empty path
// always fails closed with ErrMetadataMissing. roots must be non-empty; nil
// never falls back to system roots.
func NewVerifier(path string, roots *x509.CertPool) *Verifier {
	return &Verifier{path: path, roots: roots}
}

func (v *Verifier) loadOnce(now time.Time) (*Blob, error) {
	if v == nil {
		return nil, ErrMetadataMissing
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.loaded {
		return v.blob, v.loadErr
	}
	v.loaded = true
	if v.path == "" {
		v.loadErr = ErrMetadataMissing
		return nil, v.loadErr
	}
	info, err := os.Stat(v.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			v.loadErr = fmt.Errorf("%w: %s", ErrMetadataMissing, v.path)
		} else {
			v.loadErr = fmt.Errorf("%w: %v", ErrMetadataRead, err)
		}
		return nil, v.loadErr
	}
	if info.IsDir() {
		v.loadErr = fmt.Errorf("%w: %s is a directory", ErrMetadataRead, v.path)
		return nil, v.loadErr
	}
	if info.Size() > MaxBlobBytes {
		v.loadErr = fmt.Errorf("%w: %d bytes", ErrMetadataTooLarge, info.Size())
		return nil, v.loadErr
	}
	raw, err := os.ReadFile(v.path)
	if err != nil {
		v.loadErr = fmt.Errorf("%w: %v", ErrMetadataRead, err)
		return nil, v.loadErr
	}
	if len(raw) > MaxBlobBytes {
		v.loadErr = fmt.Errorf("%w: %d bytes", ErrMetadataTooLarge, len(raw))
		return nil, v.loadErr
	}
	v.blob, v.loadErr = ParseBlob(raw, v.roots, now)
	return v.blob, v.loadErr
}

// Load returns the verified metadata if it is present, structurally valid and
// nextUpdate is strictly after now. The file is read once; its cached result
// or error is reused. Expiry is re-checked against now on every call.
func (v *Verifier) Load(now time.Time) (*Blob, error) {
	blob, err := v.loadOnce(now)
	if err != nil {
		return nil, err
	}
	if !blob.NextUpdate.After(now) {
		return nil, fmt.Errorf("%w: nextUpdate %s", ErrMetadataExpired, blob.NextUpdate.Format(dateLayout))
	}
	return blob, nil
}

// VerifyRegistration is the enrollment-time MDS3 gate for a credential AAGUID.
// A missing, malformed, untrusted or expired metadata bundle always fails
// closed. An AAGUID absent from a valid bundle returns (false, nil): an
// explicit allowlist entry passes without MDS3 attestation (decision 9). A
// known AAGUID requires an acceptable status and a verified direct packed x5c
// attestation against that entry's attestation roots.
func (v *Verifier) VerifyRegistration(now time.Time, aaguid string, att Attestation, authData, clientDataJSON []byte) (bool, error) {
	blob, err := v.Load(now)
	if err != nil {
		return false, err
	}
	entry, ok := blob.Lookup(aaguid)
	if !ok {
		return false, nil
	}
	if err := entry.CheckStatus(); err != nil {
		return true, err
	}
	if err := entry.VerifyAttestation(now, att, authData, clientDataJSON); err != nil {
		return true, err
	}
	return true, nil
}

// ParseBlob strictly parses and cryptographically verifies an MDS3 BLOB
// compact JWS against roots at the given clock.
func ParseBlob(raw []byte, roots *x509.CertPool, now time.Time) (*Blob, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty", ErrMetadataMalformed)
	}
	if len(raw) > MaxBlobBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrMetadataTooLarge, len(raw))
	}
	if roots == nil || len(roots.Subjects()) == 0 {
		return nil, fmt.Errorf("%w: no pinned roots", ErrMetadataTrust)
	}
	parts := bytes.Split(raw, []byte("."))
	if len(parts) != 3 || len(parts[0]) == 0 || len(parts[1]) == 0 || len(parts[2]) == 0 {
		return nil, fmt.Errorf("%w: not a three-part compact JWS", ErrMetadataMalformed)
	}
	headerRaw, err := decodeStrictBase64URL(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header encoding: %v", ErrMetadataMalformed, err)
	}
	payloadRaw, err := decodeStrictBase64URL(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload encoding: %v", ErrMetadataMalformed, err)
	}
	sig, err := decodeStrictBase64URL(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature encoding: %v", ErrMetadataMalformed, err)
	}
	if err := validateJSONNoDuplicates(headerRaw); err != nil {
		return nil, fmt.Errorf("%w: header JSON: %v", ErrMetadataMalformed, err)
	}
	headerObj, err := decodeObject(headerRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrMetadataMalformed, err)
	}
	header, err := parseJWSHeader(headerObj)
	if err != nil {
		return nil, err
	}
	if err := verifyJWSChainAndSignature(header, []byte(parts[0]), []byte(parts[1]), sig, roots, now); err != nil {
		return nil, err
	}
	if err := validateJSONNoDuplicates(payloadRaw); err != nil {
		return nil, fmt.Errorf("%w: payload JSON: %v", ErrMetadataMalformed, err)
	}
	return parsePayload(payloadRaw)
}

type jwsHeader struct {
	alg string
	x5c []string
}

func parseJWSHeader(obj map[string]json.RawMessage) (jwsHeader, error) {
	for k := range obj {
		if k != "alg" && k != "typ" && k != "x5c" {
			return jwsHeader{}, fmt.Errorf("%w: unexpected JWS header %q", ErrMetadataMalformed, k)
		}
	}
	algRaw, ok := obj["alg"]
	if !ok {
		return jwsHeader{}, fmt.Errorf("%w: missing JWS alg", ErrMetadataMalformed)
	}
	alg, err := decodeString(algRaw)
	if err != nil {
		return jwsHeader{}, fmt.Errorf("%w: JWS alg: %v", ErrMetadataMalformed, err)
	}
	if alg != "ES256" && alg != "RS256" {
		return jwsHeader{}, fmt.Errorf("%w: %q", ErrMetadataAlgorithm, alg)
	}
	if typRaw, ok := obj["typ"]; ok {
		typ, err := decodeString(typRaw)
		if err != nil || typ != "JWT" {
			return jwsHeader{}, fmt.Errorf("%w: JWS typ must be JWT", ErrMetadataMalformed)
		}
	}
	x5cRaw, ok := obj["x5c"]
	if !ok {
		return jwsHeader{}, fmt.Errorf("%w: missing JWS x5c", ErrMetadataMalformed)
	}
	x5c, err := decodeStringArray(x5cRaw)
	if err != nil {
		return jwsHeader{}, fmt.Errorf("%w: JWS x5c: %v", ErrMetadataMalformed, err)
	}
	if len(x5c) == 0 {
		return jwsHeader{}, fmt.Errorf("%w: empty JWS x5c", ErrMetadataMalformed)
	}
	return jwsHeader{alg: alg, x5c: x5c}, nil
}

func verifyJWSChainAndSignature(header jwsHeader, signingInputHeader, signingInputPayload, sig []byte, roots *x509.CertPool, now time.Time) error {
	certs := make([]*x509.Certificate, len(header.x5c))
	for i, encoded := range header.x5c {
		der, err := decodeStandardBase64(encoded)
		if err != nil {
			return fmt.Errorf("%w: x5c certificate encoding: %v", ErrMetadataMalformed, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("%w: x5c certificate: %v", ErrMetadataMalformed, err)
		}
		certs[i] = cert
	}
	leaf := certs[0]
	if leaf.IsCA {
		return fmt.Errorf("%w: leaf certificate is a CA", ErrMetadataTrust)
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return fmt.Errorf("%w: leaf certificate lacks digitalSignature key usage", ErrMetadataTrust)
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrMetadataTrust, err)
	}
	signingInput := make([]byte, 0, len(signingInputHeader)+1+len(signingInputPayload))
	signingInput = append(signingInput, signingInputHeader...)
	signingInput = append(signingInput, '.')
	signingInput = append(signingInput, signingInputPayload...)
	sum := sha256.Sum256(signingInput)
	switch header.alg {
	case "ES256":
		pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			return fmt.Errorf("%w: leaf key is not ES256/P-256", ErrMetadataAlgorithm)
		}
		if !ecdsa.VerifyASN1(pub, sum[:], sig) {
			return ErrMetadataSignature
		}
	case "RS256":
		pub, ok := leaf.PublicKey.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: leaf key is not RSA", ErrMetadataAlgorithm)
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
			return ErrMetadataSignature
		}
	default:
		return fmt.Errorf("%w: %q", ErrMetadataAlgorithm, header.alg)
	}
	return nil
}

func parsePayload(payloadRaw []byte) (*Blob, error) {
	payload, err := decodeObject(payloadRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrMetadataMalformed, err)
	}
	legalHeader, err := requiredString(payload, "legalHeader")
	if err != nil || legalHeader == "" {
		return nil, fmt.Errorf("%w: legalHeader missing or empty", ErrMetadataMalformed)
	}
	no, err := requiredInt64(payload, "no")
	if err != nil || no < 1 {
		return nil, fmt.Errorf("%w: invalid no", ErrMetadataMalformed)
	}
	nextUpdateStr, err := requiredString(payload, "nextUpdate")
	if err != nil {
		return nil, fmt.Errorf("%w: nextUpdate: %v", ErrMetadataMalformed, err)
	}
	nextUpdate, err := parseDate(nextUpdateStr)
	if err != nil {
		return nil, fmt.Errorf("%w: nextUpdate: %v", ErrMetadataMalformed, err)
	}
	entriesRaw, ok := payload["entries"]
	if !ok {
		return nil, fmt.Errorf("%w: missing entries", ErrMetadataMalformed)
	}
	entriesArr, err := decodeRawArray(entriesRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: entries: %v", ErrMetadataMalformed, err)
	}
	entries := make(map[string]*Entry, len(entriesArr))
	for _, rawEntry := range entriesArr {
		entry, err := parseEntry(rawEntry)
		if err != nil {
			return nil, err
		}
		if entry == nil {
			// Non-WebAuthn entries (U2F/UAF, identified by
			// attestationCertificateKeyIdentifiers or aaid instead of an
			// AAGUID) can never match a 16-byte WebAuthn AAGUID; ignore them.
			continue
		}
		if _, dup := entries[entry.AAGUID]; dup {
			return nil, fmt.Errorf("%w: duplicate AAGUID %s", ErrMetadataMalformed, entry.AAGUID)
		}
		entries[entry.AAGUID] = entry
	}
	return &Blob{
		LegalHeader: legalHeader,
		No:          no,
		NextUpdate:  nextUpdate,
		entries:     entries,
	}, nil
}

func parseEntry(raw json.RawMessage) (*Entry, error) {
	obj, err := decodeObject(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: entry: %v", ErrMetadataMalformed, err)
	}
	aaguidRaw, ok := obj["aaguid"]
	if !ok {
		// Real MDS3 BLOBs include non-AAGUID entries (U2F/UAF) that use
		// attestationCertificateKeyIdentifiers or aaid. They can never match a
		// 16-byte WebAuthn AAGUID, so they are ignored when indexing AAGUIDs.
		return nil, nil
	}
	aaguidRawStr, err := decodeString(aaguidRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: entry aaguid: %v", ErrMetadataMalformed, err)
	}
	aaguid, err := normalizeAAGUID(aaguidRawStr)
	if err != nil {
		return nil, fmt.Errorf("%w: entry aaguid: %v", ErrMetadataMalformed, err)
	}
	msRaw, ok := obj["metadataStatement"]
	if !ok {
		return nil, fmt.Errorf("%w: entry %s missing metadataStatement", ErrMetadataMalformed, aaguid)
	}
	ms, err := decodeObject(msRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: entry %s metadataStatement: %v", ErrMetadataMalformed, aaguid, err)
	}
	msAAGUIDRaw, err := requiredString(ms, "aaguid")
	if err != nil {
		return nil, fmt.Errorf("%w: entry %s metadataStatement aaguid: %v", ErrMetadataMalformed, aaguid, err)
	}
	msAAGUID, err := normalizeAAGUID(msAAGUIDRaw)
	if err != nil || msAAGUID != aaguid {
		return nil, fmt.Errorf("%w: entry %s metadataStatement aaguid mismatch", ErrMetadataMalformed, aaguid)
	}
	rootsRaw, ok := ms["attestationRootCertificates"]
	if !ok {
		return nil, fmt.Errorf("%w: entry %s missing attestationRootCertificates", ErrMetadataMalformed, aaguid)
	}
	rootStrings, err := decodeStringArray(rootsRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: entry %s attestationRootCertificates: %v", ErrMetadataMalformed, aaguid, err)
	}
	// A real MDS3 BLOB includes AAGUID entries with an empty
	// attestationRootCertificates array. Keep the entry indexed and known,
	// with an empty root pool, so VerifyAttestation fails closed with
	// ErrAttestationChain when it is selected instead of downgrading it to an
	// unknown entry (decision 9).
	rootPool := x509.NewCertPool()
	rootCerts := make([]*x509.Certificate, 0, len(rootStrings))
	for _, s := range rootStrings {
		der, err := decodeStandardBase64(s)
		if err != nil {
			return nil, fmt.Errorf("%w: entry %s root certificate encoding: %v", ErrMetadataMalformed, aaguid, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: entry %s root certificate: %v", ErrMetadataMalformed, aaguid, err)
		}
		rootCerts = append(rootCerts, cert)
		rootPool.AddCert(cert)
	}
	entry := &Entry{
		AAGUID:           aaguid,
		RootCertificates: rootCerts,
		roots:            rootPool,
	}
	if srRaw, ok := obj["statusReports"]; ok {
		reports, err := decodeRawArray(srRaw)
		if err != nil {
			return nil, fmt.Errorf("%w: entry %s statusReports: %v", ErrMetadataMalformed, aaguid, err)
		}
		multi := len(reports) > 1
		for _, rawReport := range reports {
			rm, err := decodeObject(rawReport)
			if err != nil {
				return nil, fmt.Errorf("%w: entry %s status report: %v", ErrMetadataMalformed, aaguid, err)
			}
			status, err := requiredString(rm, "status")
			if err != nil {
				return nil, fmt.Errorf("%w: entry %s status report status: %v", ErrMetadataMalformed, aaguid, err)
			}
			var effective time.Time
			hasEffective := false
			if edRaw, ok := rm["effectiveDate"]; ok {
				s, err := decodeString(edRaw)
				if err != nil {
					return nil, fmt.Errorf("%w: entry %s effectiveDate: %v", ErrMetadataMalformed, aaguid, err)
				}
				effective, err = parseDate(s)
				if err != nil {
					return nil, fmt.Errorf("%w: entry %s effectiveDate: %v", ErrMetadataMalformed, aaguid, err)
				}
				hasEffective = true
			}
			// An undated report cannot be ordered against the other reports.
			// Allow it only as the entry's sole report; a mixed list fails
			// closed as malformed so an undated report can never override a
			// refused status and a refused undated report can never be
			// overridden by a dated accepted one.
			if multi && !hasEffective {
				return nil, fmt.Errorf("%w: entry %s status report missing effectiveDate", ErrMetadataMalformed, aaguid)
			}
			// The latest dated report wins; on a tie the later array item
			// wins. A sole undated report is used as-is.
			if !entry.hasStatus || !effective.Before(entry.latestStatusDate) {
				entry.latestStatus = status
				entry.latestStatusDate = effective
				entry.hasStatus = true
			}
		}
	}
	return entry, nil
}

func parseDate(s string) (time.Time, error) {
	if len(s) != len(dateLayout) {
		return time.Time{}, fmt.Errorf("date %q must be YYYY-MM-DD", s)
	}
	t, err := time.Parse(dateLayout, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func normalizeAAGUID(s string) (string, error) {
	hexStr := s
	if len(s) == 36 {
		if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
			return "", errors.New("malformed UUID")
		}
		hexStr = s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:36]
	}
	if len(hexStr) != 32 {
		return "", errors.New("AAGUID must be 32 hex characters")
	}
	if _, err := hex.DecodeString(hexStr); err != nil {
		return "", errors.New("AAGUID must be hex")
	}
	return strings.ToLower(hexStr), nil
}

func decodeStrictBase64URL(part []byte) ([]byte, error) {
	if bytes.ContainsAny(part, "=+/ \t\r\n") {
		return nil, errors.New("not canonical unpadded base64url")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(string(part))
	if err != nil {
		return nil, err
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != string(part) {
		return nil, errors.New("non-canonical base64url")
	}
	return decoded, nil
}

func decodeStandardBase64(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty base64")
	}
	if strings.Contains(s, "=") {
		return base64.StdEncoding.Strict().DecodeString(s)
	}
	return base64.RawStdEncoding.Strict().DecodeString(s)
}

func validateJSONNoDuplicates(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := checkJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func checkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if seen[key] {
				return fmt.Errorf("duplicate key %q", key)
			}
			seen[key] = true
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("malformed object")
		}
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("malformed array")
		}
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
	return nil
}

func decodeObject(raw []byte) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("not a JSON object")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("not a JSON object")
	}
	return obj, nil
}

func decodeString(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", errors.New("not a JSON string")
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", err
	}
	return s, nil
}

func requiredString(obj map[string]json.RawMessage, key string) (string, error) {
	raw, ok := obj[key]
	if !ok {
		return "", fmt.Errorf("missing %s", key)
	}
	return decodeString(raw)
}

func requiredInt64(obj map[string]json.RawMessage, key string) (int64, error) {
	raw, ok := obj[key]
	if !ok {
		return 0, fmt.Errorf("missing %s", key)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || !(trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9')) {
		return 0, fmt.Errorf("%s is not an integer", key)
	}
	var n int64
	if err := json.Unmarshal(trimmed, &n); err != nil {
		return 0, err
	}
	return n, nil
}

func decodeRawArray(raw json.RawMessage) ([]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New("not a JSON array")
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(trimmed, &arr); err != nil {
		return nil, err
	}
	if arr == nil {
		arr = []json.RawMessage{}
	}
	return arr, nil
}

func decodeStringArray(raw json.RawMessage) ([]string, error) {
	arr, err := decodeRawArray(raw)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		s, err := decodeString(item)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}
