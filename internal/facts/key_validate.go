package facts

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ValidLowerHex reports whether s is exactly n lowercase hex characters.
func ValidLowerHex(s string, n int) bool {
	return validLowerHex(s, n)
}

// DecodeTokenHash validates a 64-character lowercase hex SHA-256 token hash
// and returns its 32 bytes.
func DecodeTokenHash(s string) ([]byte, error) {
	if !validLowerHex(s, 64) {
		return nil, errors.New("token_hash must be 64 lowercase hex characters")
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errors.New("token_hash must be 64 lowercase hex characters")
	}
	return b, nil
}

// DecodeCanonicalBase64URL decodes a canonical unpadded base64url string. It
// rejects padding, the standard alphabet, non-canonical trailing bits and
// decoded lengths outside minBytes..maxBytes. Re-encoding must reproduce s
// byte for byte.
func DecodeCanonicalBase64URL(s string, minBytes, maxBytes int) ([]byte, error) {
	if len(s) == 0 {
		return nil, errors.New("must not be empty")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return nil, errors.New("must be canonical unpadded base64url")
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("must be canonical unpadded base64url")
	}
	if base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, errors.New("must be canonical unpadded base64url")
	}
	if len(b) < minBytes || len(b) > maxBytes {
		return nil, fmt.Errorf("decoded length %d outside %d..%d", len(b), minBytes, maxBytes)
	}
	return b, nil
}

// ValidateSPKIP256 checks that der is an ECDSA P-256 SubjectPublicKeyInfo.
func ValidateSPKIP256(der []byte) error {
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return errors.New("public_key is not a valid SPKI DER")
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve == nil || ec.Curve.Params() == nil ||
		ec.Curve.Params().Name != elliptic.P256().Params().Name {
		return errors.New("public_key is not an ECDSA P-256 key")
	}
	if !ec.Curve.IsOnCurve(ec.X, ec.Y) {
		return errors.New("public_key is not on P-256")
	}
	return nil
}

// ValidateRPID checks a lowercase DNS hostname: 1..253 bytes, labels 1..63,
// no IP literal and no trailing dot.
func ValidateRPID(rpID string) error {
	if len(rpID) < 1 || len(rpID) > 253 {
		return errors.New("rp_id must be 1..253 bytes")
	}
	if strings.ToLower(rpID) != rpID {
		return errors.New("rp_id must be lowercase")
	}
	if net.ParseIP(rpID) != nil {
		return errors.New("rp_id must not be an IP literal")
	}
	labels := strings.Split(rpID, ".")
	allNumeric := true
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 {
			return errors.New("rp_id label must be 1..63 bytes")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("rp_id label must not start or end with a hyphen")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return errors.New("rp_id must be a lowercase DNS hostname")
			}
			if c < '0' || c > '9' {
				allNumeric = false
			}
		}
	}
	if allNumeric {
		return errors.New("rp_id must not be an IP literal")
	}
	return nil
}

// ValidateOrigin checks that origin is the canonical scheme://host[:port] for
// rpID with no userinfo, path, query, fragment or trailing slash. HTTPS is
// required except http is allowed only when rpID is localhost.
func ValidateOrigin(rpID, origin string) error {
	if err := ValidateRPID(rpID); err != nil {
		return err
	}
	if len(origin) < 8 || len(origin) > 512 {
		return errors.New("origin must be 8..512 bytes")
	}
	var scheme, rest string
	switch {
	case strings.HasPrefix(origin, "https://"):
		scheme, rest = "https", origin[len("https://"):]
	case strings.HasPrefix(origin, "http://"):
		scheme, rest = "http", origin[len("http://"):]
	default:
		return errors.New("origin must start with https:// or http://")
	}
	if scheme == "http" && rpID != "localhost" {
		return errors.New("http origin is only allowed when rp_id is localhost")
	}
	if rest == "" {
		return errors.New("origin has no host")
	}
	if strings.ContainsAny(rest, "/?#@\\") {
		return errors.New("origin must have no userinfo, path, query or fragment")
	}
	for _, r := range rest {
		if r <= 0x20 || r == 0x7f || unicode.IsControl(r) {
			return errors.New("origin contains a control character or space")
		}
	}
	host := rest
	port := ""
	if i := strings.IndexByte(rest, ':'); i >= 0 {
		if strings.IndexByte(rest[i+1:], ':') >= 0 {
			return errors.New("origin has more than one colon")
		}
		host, port = rest[:i], rest[i+1:]
		if port == "" {
			return errors.New("origin port is empty")
		}
		for i := 0; i < len(port); i++ {
			if port[i] < '0' || port[i] > '9' {
				return errors.New("origin port is not numeric")
			}
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return errors.New("origin port must be canonical 1..65535")
		}
	}
	if host != rpID {
		return errors.New("origin host must equal rp_id")
	}
	canonical := scheme + "://" + host
	if port != "" {
		canonical += ":" + port
	}
	if canonical != origin {
		return errors.New("origin is not canonical")
	}
	return nil
}

// ValidateAAGUID checks 32 lowercase hex characters.
func ValidateAAGUID(aaguid string) error {
	if !validLowerHex(aaguid, 32) {
		return errors.New("aaguid must be 32 lowercase hex characters")
	}
	return nil
}

// ValidateGitHubLogin checks a GitHub login: 1..39 characters of letters,
// digits and single hyphens, not starting or ending with a hyphen.
func ValidateGitHubLogin(login string) error {
	if len(login) < 1 || len(login) > 39 {
		return errors.New("github_login must be 1..39 characters")
	}
	for i := 0; i < len(login); i++ {
		c := login[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
		if !ok {
			return errors.New("github_login has an invalid character")
		}
	}
	if login[0] == '-' || login[len(login)-1] == '-' || strings.Contains(login, "--") {
		return errors.New("github_login has an invalid hyphen placement")
	}
	return nil
}

// ValidatePersonID checks per_ plus 32 lowercase hex characters.
func ValidatePersonID(s string) error {
	if !strings.HasPrefix(s, "per_") || !validLowerHex(strings.TrimPrefix(s, "per_"), 32) {
		return errors.New("person_id must be per_ followed by 32 lowercase hex characters")
	}
	return nil
}

// ValidateSessionID checks ses_ plus 32 lowercase hex characters.
func ValidateSessionID(s string) error {
	if !strings.HasPrefix(s, "ses_") || !validLowerHex(strings.TrimPrefix(s, "ses_"), 32) {
		return errors.New("session_id must be ses_ followed by 32 lowercase hex characters")
	}
	return nil
}

// ValidateCredentialID checks the canonical unpadded base64url encoding of a
// 1..1023 byte WebAuthn credential id and returns the decoded bytes.
func ValidateCredentialID(s string) ([]byte, error) {
	b, err := DecodeCanonicalBase64URL(s, 1, 1023)
	if err != nil {
		return nil, fmt.Errorf("credential_id %v", err)
	}
	return b, nil
}

// ValidateNonce checks a nonce: 1..256 bytes of valid UTF-8 with no control
// characters, taken byte for byte with no normalization.
func ValidateNonce(nonce string) error {
	if len(nonce) < 1 || len(nonce) > 256 {
		return errors.New("nonce must be 1..256 bytes")
	}
	if !utf8.ValidString(nonce) {
		return errors.New("nonce is not valid UTF-8")
	}
	for _, r := range nonce {
		if unicode.IsControl(r) {
			return errors.New("nonce contains a control character")
		}
	}
	return nil
}

// ValidPurpose reports whether p is in the closed purpose set.
func ValidPurpose(p string) bool {
	switch p {
	case PurposeSignIn, PurposeEnroll, PurposeRelease, PurposeProposal, PurposeRevoke, PurposeDeny, PurposeReject:
		return true
	default:
		return false
	}
}

// ValidatePurposeAction checks the purpose and action pair. sign_in requires an
// empty action; deny requires a deny id (64 lowercase hex); reject requires a
// proposal id; every other purpose requires 1..256 bytes of valid UTF-8 with no
// control characters.
func ValidatePurposeAction(purpose, action string) error {
	if !ValidPurpose(purpose) {
		return errors.New("purpose is not in the closed set")
	}
	if purpose == PurposeSignIn {
		if action != "" {
			return errors.New("action must be empty for sign_in")
		}
		return nil
	}
	if purpose == PurposeDeny && !validLowerHex(action, 64) {
		return errors.New("action must be a deny id for deny")
	}
	if purpose == PurposeReject && ValidateProposalID(action) != nil {
		return errors.New("action must be a proposal id for reject")
	}
	if len(action) < 1 || len(action) > 256 {
		return errors.New("action must be 1..256 bytes for this purpose")
	}
	if !utf8.ValidString(action) {
		return errors.New("action is not valid UTF-8")
	}
	for _, r := range action {
		if unicode.IsControl(r) {
			return errors.New("action contains a control character")
		}
	}
	return nil
}

// ValidSignCount reports whether n is a valid uint32 WebAuthn signature count.
func ValidSignCount(n int64) bool {
	return n >= 0 && n <= MaxSignCount
}

// CounterAccepted reports whether presented satisfies the verifier's counter
// rule against stored: stored 0 accepts 0 as "no counter"; otherwise the new
// value must be strictly greater.
func CounterAccepted(stored, presented uint32) bool {
	if stored == 0 && presented == 0 {
		return true
	}
	return presented > stored
}

// CounterRegression reports whether presented fails the counter rule against
// stored (equal non-zero, lower, or a non-zero stored value followed by 0).
func CounterRegression(stored, presented uint32) bool {
	return !CounterAccepted(stored, presented)
}

// ValidateGateRPConfigured validates a gate.rp_configured payload.
func ValidateGateRPConfigured(p GateRPConfigured) error {
	if err := ValidateRPID(p.RPID); err != nil {
		return err
	}
	return ValidateOrigin(p.RPID, p.Origin)
}

// ValidatePersonAdded validates a person.added payload. The old form has
// sorted legacy roles; the v2 form has access_version 2 and no roles.
func ValidatePersonAdded(p PersonAdded) error {
	if err := ValidatePersonID(p.PersonID); err != nil {
		return err
	}
	switch p.AccessVersion {
	case 0:
		if len(p.Roles) < 1 {
			return errors.New("roles must be a non-empty array")
		}
		for i, r := range p.Roles {
			if r != RoleAdmin && r != RoleMember {
				return fmt.Errorf("unknown role %q", r)
			}
			if i > 0 && !(p.Roles[i-1] < r) {
				return errors.New("roles must be sorted and unique")
			}
		}
	case 2:
		if len(p.Roles) != 0 {
			return errors.New("access_version 2 must not carry roles")
		}
	default:
		return fmt.Errorf("unsupported access_version %d", p.AccessVersion)
	}
	return nil
}

// ValidatePersonGitHubLinked validates a person.github_linked payload.
func ValidatePersonGitHubLinked(p PersonGitHubLinked) error {
	if err := ValidatePersonID(p.PersonID); err != nil {
		return err
	}
	if err := ValidateGitHubLogin(p.GitHubLogin); err != nil {
		return err
	}
	if p.GitHubID < 1 || p.GitHubID > MaxSafeInteger {
		return errors.New("github_id must be a positive integer within +/-2^53")
	}
	return nil
}

// ValidateCredentialEnrolled validates a credential.enrolled payload.
func ValidateCredentialEnrolled(p CredentialEnrolled) error {
	if _, err := ValidateCredentialID(p.CredentialID); err != nil {
		return err
	}
	if err := ValidatePersonID(p.PersonID); err != nil {
		return err
	}
	if p.Alg != AlgES256 {
		return errors.New("alg must be -7 (ES256)")
	}
	spki, err := DecodeCanonicalBase64URL(p.PublicKey, 1, 1024)
	if err != nil {
		return fmt.Errorf("public_key %v", err)
	}
	if err := ValidateSPKIP256(spki); err != nil {
		return err
	}
	if err := ValidateAAGUID(p.AAGUID); err != nil {
		return err
	}
	if p.UsableAfter < 0 || p.UsableAfter > MaxSafeInteger {
		return errors.New("usable_after must be Unix seconds within 0..2^53")
	}
	return nil
}

// ValidateCredentialRevoked validates a credential.revoked payload.
func ValidateCredentialRevoked(p CredentialRevoked) error {
	_, err := ValidateCredentialID(p.CredentialID)
	return err
}

// ValidateCredentialAsserted validates a credential.asserted payload.
func ValidateCredentialAsserted(p CredentialAsserted) error {
	if _, err := ValidateCredentialID(p.CredentialID); err != nil {
		return err
	}
	if err := ValidatePersonID(p.PersonID); err != nil {
		return err
	}
	if err := ValidateNonce(p.Nonce); err != nil {
		return err
	}
	if !ValidSignCount(p.SignCount) {
		return errors.New("sign_count must be within 0..4294967295")
	}
	if err := ValidatePurposeAction(p.Purpose, p.Action); err != nil {
		return err
	}
	return nil
}

// ValidateCredentialCounterRegression validates a
// credential.counter_regression payload, including that the presented counter
// is actually a regression from the stored counter.
func ValidateCredentialCounterRegression(p CredentialCounterRegression) error {
	if _, err := ValidateCredentialID(p.CredentialID); err != nil {
		return err
	}
	if err := ValidatePersonID(p.PersonID); err != nil {
		return err
	}
	if err := ValidateNonce(p.Nonce); err != nil {
		return err
	}
	if !ValidSignCount(p.PresentedSignCount) || !ValidSignCount(p.StoredSignCount) {
		return errors.New("sign count must be within 0..4294967295")
	}
	if err := ValidatePurposeAction(p.Purpose, p.Action); err != nil {
		return err
	}
	if !CounterRegression(uint32(p.StoredSignCount), uint32(p.PresentedSignCount)) {
		return errors.New("presented_sign_count is not a regression from stored_sign_count")
	}
	return nil
}

// ValidateSessionStarted validates a session.started payload. The relation of
// ExpiresAt to the event time is checked by the projector and loader.
func ValidateSessionStarted(p SessionStarted) error {
	if err := ValidateSessionID(p.SessionID); err != nil {
		return err
	}
	if err := ValidatePersonID(p.PersonID); err != nil {
		return err
	}
	if _, err := ValidateCredentialID(p.CredentialID); err != nil {
		return err
	}
	if _, err := DecodeTokenHash(p.TokenHash); err != nil {
		return err
	}
	if p.ExpiresAt < 1 || p.ExpiresAt > MaxSafeInteger {
		return errors.New("expires_at must be positive Unix seconds within 2^53")
	}
	return nil
}

// ValidateSessionEnded validates a session.ended payload.
func ValidateSessionEnded(p SessionEnded) error {
	return ValidateSessionID(p.SessionID)
}
