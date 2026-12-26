package enroll

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// sealedProof is the authenticated payload of the __Host-mc_enroll cookie. It
// binds the browser that completed GitHub sign-in for one invite to the invite
// token hash, org, person and linked GitHub id, with an absolute expiry.
type sealedProof struct {
	InviteHash  string `json:"invite_hash"`
	Org         string `json:"org"`
	PersonID    string `json:"person_id"`
	GitHubID    int64  `json:"github_id"`
	ExpiresUnix int64  `json:"expires"`
}

func (s *Service) sealProof(p sealedProof) (string, error) {
	if len(s.proofKey) != 32 {
		return "", ErrInternal
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("enroll: seal proof: %w", err)
	}
	defer clear(plain)
	block, err := aes.NewCipher(s.proofKey)
	if err != nil {
		return "", fmt.Errorf("enroll: proof cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("enroll: proof gcm: %w", err)
	}
	nonce, err := randomBytes(gcm.NonceSize())
	if err != nil {
		return "", err
	}
	out := gcm.Seal(nonce, nonce, plain, []byte(ProofCookieName))
	return base64.RawURLEncoding.EncodeToString(out), nil
}

func (s *Service) openProof(value string) (sealedProof, error) {
	if len(s.proofKey) != 32 || value == "" {
		return sealedProof{}, fmt.Errorf("%w: proof cookie is missing", ErrEnrollmentProof)
	}
	raw, err := facts.DecodeCanonicalBase64URL(value, 1, 4096)
	if err != nil {
		return sealedProof{}, fmt.Errorf("%w: proof cookie is malformed", ErrEnrollmentProof)
	}
	block, err := aes.NewCipher(s.proofKey)
	if err != nil {
		return sealedProof{}, ErrInternal
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return sealedProof{}, ErrInternal
	}
	if len(raw) < gcm.NonceSize() {
		return sealedProof{}, fmt.Errorf("%w: proof cookie is malformed", ErrEnrollmentProof)
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(ProofCookieName))
	if err != nil {
		return sealedProof{}, fmt.Errorf("%w: proof cookie is invalid", ErrEnrollmentProof)
	}
	defer clear(plain)
	var p sealedProof
	if err := json.Unmarshal(plain, &p); err != nil {
		return sealedProof{}, fmt.Errorf("%w: proof cookie is invalid", ErrEnrollmentProof)
	}
	if p.ExpiresUnix <= 0 || p.GitHubID <= 0 || !validOrg(p.Org) || p.InviteHash == "" {
		return sealedProof{}, fmt.Errorf("%w: proof cookie is invalid", ErrEnrollmentProof)
	}
	if err := facts.ValidatePersonID(p.PersonID); err != nil {
		return sealedProof{}, fmt.Errorf("%w: proof cookie is invalid", ErrEnrollmentProof)
	}
	hash, err := hex.DecodeString(p.InviteHash)
	if err != nil || len(hash) != 32 {
		return sealedProof{}, fmt.Errorf("%w: proof cookie is invalid", ErrEnrollmentProof)
	}
	return p, nil
}

// issueProof seals the browser sign-in proof for inv and the linked GitHub id.
// Its lifetime is min(proofCookieTTL, invite expiry), anchored to the service
// clock, and it returns the cookie Max-Age in seconds.
func (s *Service) issueProof(inv queries.EnrollInvite, tokenHash [32]byte, githubID int64, at time.Time) (string, int, error) {
	if githubID <= 0 {
		return "", 0, ErrInternal
	}
	expires := at.Add(s.proofCookieTTL)
	if inviteExpires := inv.ExpiresAt.UTC(); inviteExpires.Before(expires) {
		expires = inviteExpires
	}
	if !expires.After(at) {
		return "", 0, fmt.Errorf("%w: invite not active", ErrInviteUnavailable)
	}
	maxAge := int(expires.Sub(at).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	value, err := s.sealProof(sealedProof{
		InviteHash:  hex.EncodeToString(tokenHash[:]),
		Org:         inv.OrgID,
		PersonID:    inv.PersonID,
		GitHubID:    githubID,
		ExpiresUnix: expires.Unix(),
	})
	if err != nil {
		return "", 0, err
	}
	return value, maxAge, nil
}

// verifyProof requires the sealed cookie to match the invite token hash, org,
// person and the person's current linked GitHub id, and to be unexpired.
func (s *Service) verifyProof(cookie, inviteToken string, inv queries.EnrollInvite, link *facts.PersonGitHubLinked, at time.Time) error {
	p, err := s.openProof(cookie)
	if err != nil {
		return err
	}
	if !time.Unix(p.ExpiresUnix, 0).After(at) {
		return fmt.Errorf("%w: proof cookie expired", ErrEnrollmentProof)
	}
	tokenHash := hashInviteToken(inviteToken)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(tokenHash[:])), []byte(p.InviteHash)) != 1 {
		return fmt.Errorf("%w: proof invite mismatch", ErrEnrollmentProof)
	}
	if subtle.ConstantTimeCompare([]byte(p.Org), []byte(inv.OrgID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(p.PersonID), []byte(inv.PersonID)) != 1 {
		return fmt.Errorf("%w: proof person mismatch", ErrEnrollmentProof)
	}
	if link == nil || p.GitHubID != link.GitHubID {
		return fmt.Errorf("%w: proof linked identity mismatch", ErrEnrollmentProof)
	}
	return nil
}
