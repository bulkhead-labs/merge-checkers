// Package enroll implements first-key bootstrap and key enrollment: one-time
// invites hashed at rest, GitHub App OAuth linking with sealed state/PKCE
// cookies, WebAuthn registration through go-webauthn, enrollment delay policy
// and existing-key or admin-quorum authorization for later keys.
package enroll

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
)

const (
	// InviteTokenBytes is the entropy of a one-time invite token.
	InviteTokenBytes = 32
	// DefaultInviteTTL is how long an enrollment invite stays valid.
	DefaultInviteTTL = 15 * time.Minute
	// DefaultChallengeTTL is how long a registration challenge stays valid.
	DefaultChallengeTTL = 10 * time.Minute
	// DefaultOAuthCookieTTL is how long the sealed OAuth state cookie lives.
	DefaultOAuthCookieTTL = 10 * time.Minute
	// OAuthCookieName is the sealed OAuth state/PKCE cookie name.
	OAuthCookieName = "__Host-mc_oauth"
	// DefaultProofCookieTTL is how long the sealed enrollment sign-in proof
	// cookie lives (also capped by the invite expiry).
	DefaultProofCookieTTL = 10 * time.Minute
	// ProofCookieName is the sealed browser sign-in proof cookie name. It ties
	// Redeem and FinishEnroll to the browser that completed FinishGitHubLink.
	ProofCookieName = "__Host-mc_enroll"

	actorApp = "app"
)

// Service-layer errors. HTTP handlers map these to problem+json codes.
var (
	ErrUnauthenticated    = errors.New("enroll: unauthenticated")
	ErrInvalidParameter   = errors.New("enroll: invalid parameter")
	ErrForbidden          = errors.New("enroll: forbidden")
	ErrConflict           = errors.New("enroll: conflict")
	ErrInvalidState       = errors.New("enroll: invalid state")
	ErrNotFound           = errors.New("enroll: not found")
	ErrInternal           = errors.New("enroll: internal error")
	ErrChainInvalid       = errors.New("enroll: event chain invalid")
	ErrBootstrapConflict  = errors.New("enroll: bootstrap refused: the org is already configured or initialized")
	ErrBootstrapPartial   = errors.New("enroll: bootstrap refused: partial initialization state")
	ErrAlreadyInitialized = errors.New("enroll: already initialized")
	// ErrWrongGitHubAccount wraps ErrForbidden for a GitHub login or linked id
	// that does not match the invite's expected account.
	ErrWrongGitHubAccount = fmt.Errorf("%w: GitHub account does not match the invite", ErrForbidden)
	// ErrSyncedPasskeyNotAllowed wraps ErrForbidden when a synced passkey
	// registration is refused early because the current policy does not allow
	// synced passkeys.
	ErrSyncedPasskeyNotAllowed = fmt.Errorf("%w: synced passkey is not allowed by the current policy", ErrForbidden)
	// ErrKeyModelNotAllowed wraps ErrForbidden when the current policy's AAGUID
	// allowlist, or the attestation it asks for, refuses the new key.
	ErrKeyModelNotAllowed = fmt.Errorf("%w: key model is not allowed by the current policy", ErrForbidden)
	// ErrInviteUnavailable wraps ErrUnauthenticated for an expired, used or
	// unknown enrollment invite; callers present one identical message.
	ErrInviteUnavailable = fmt.Errorf("%w: enrollment invite is expired, used or unknown", ErrUnauthenticated)
	// ErrGitHubSignInFailed wraps ErrUnauthenticated when the GitHub OAuth
	// sign-in was cancelled, timed out or failed.
	ErrGitHubSignInFailed = fmt.Errorf("%w: GitHub sign-in did not finish", ErrUnauthenticated)
	// ErrEnrollmentProof wraps ErrGitHubSignInFailed when the sealed browser
	// sign-in proof cookie is missing, malformed, tampered, expired or bound to
	// another invite, person, org or GitHub identity.
	ErrEnrollmentProof = fmt.Errorf("%w: browser sign-in proof is missing or invalid", ErrGitHubSignInFailed)
)

// Options configures a Service. Tests inject a clock and shorter TTLs; roles
// use the defaults.
type Options struct {
	Pool           *pgxpool.Pool
	Now            func() time.Time
	OAuth          *github.OAuth
	InviteTTL      time.Duration
	ChallengeTTL   time.Duration
	OAuthCookieTTL time.Duration
	ProofCookieTTL time.Duration
	// MDS3 verifies the offline FIDO metadata bundle and packed x5c direct
	// attestation when the verified policy has a non-empty AAGUID allowlist.
	// Nil fails closed for such policies; an empty allowlist needs no metadata.
	MDS3 *mds3.Verifier
}

// Service holds the public enrollment operations. It is separate from
// api.Service so every exported api.Service method still takes a Principal.
type Service struct {
	pool           *pgxpool.Pool
	now            func() time.Time
	oauth          *github.OAuth
	inviteTTL      time.Duration
	challengeTTL   time.Duration
	oauthCookieTTL time.Duration
	proofCookieTTL time.Duration
	cookieKey      []byte
	proofKey       []byte
	mds3           *mds3.Verifier
}

// NewService returns an enrollment Service backed by pool.
func NewService(pool *pgxpool.Pool, opts Options) *Service {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	inviteTTL := opts.InviteTTL
	if inviteTTL <= 0 {
		inviteTTL = DefaultInviteTTL
	}
	challengeTTL := opts.ChallengeTTL
	if challengeTTL <= 0 {
		challengeTTL = DefaultChallengeTTL
	}
	cookieTTL := opts.OAuthCookieTTL
	if cookieTTL <= 0 {
		cookieTTL = DefaultOAuthCookieTTL
	}
	proofTTL := opts.ProofCookieTTL
	if proofTTL <= 0 {
		proofTTL = DefaultProofCookieTTL
	}
	s := &Service{
		pool:           pool,
		now:            now,
		oauth:          opts.OAuth,
		inviteTTL:      inviteTTL,
		challengeTTL:   challengeTTL,
		oauthCookieTTL: cookieTTL,
		proofCookieTTL: proofTTL,
		mds3:           opts.MDS3,
	}
	if opts.OAuth != nil {
		s.cookieKey = opts.OAuth.DeriveKey("mc-enroll-oauth-cookie-v1")
		s.proofKey = opts.OAuth.DeriveKey("mc-enroll-proof-cookie-v1")
	}
	return s
}

func (s *Service) clock() time.Time {
	return s.now().UTC().Truncate(time.Microsecond)
}

func newFullLog(now time.Time) *events.Log {
	projectors := append(keys.Projectors(), flow.Projectors()...)
	log := events.NewLog(projectors...)
	t := now.UTC().Truncate(time.Microsecond)
	log.Clock = func() time.Time { return t }
	return log
}

func validOrg(org string) bool {
	if org == "" || len(org) > 255 || !utf8.ValidString(org) {
		return false
	}
	for _, r := range org {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func randomBytes(n int) ([]byte, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func newInviteToken() (string, error) {
	raw, err := randomBytes(InviteTokenBytes)
	if err != nil {
		return "", fmt.Errorf("enroll: generate invite token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func hashInviteToken(token string) [32]byte {
	// Setup codes are hashed in their canonical uppercase, separator-free
	// form; ordinary 43-character base64url invite tokens are hashed as-is.
	if canonical, ok := canonicalInviteToken(token); ok {
		token = canonical
	}
	return sha256.Sum256([]byte(token))
}

func validInviteTokenFormat(token string) bool {
	_, err := facts.DecodeCanonicalBase64URL(token, InviteTokenBytes, InviteTokenBytes)
	return err == nil
}

func validInviteToken(token string) bool {
	_, ok := canonicalInviteToken(token)
	return ok
}

func newInviteID() (string, error) {
	raw, err := randomBytes(16)
	if err != nil {
		return "", fmt.Errorf("enroll: generate invite id: %w", err)
	}
	return "inv_" + hex.EncodeToString(raw), nil
}

func newChallengeID() (string, error) {
	raw, err := randomBytes(16)
	if err != nil {
		return "", fmt.Errorf("enroll: generate challenge id: %w", err)
	}
	return "chl_" + hex.EncodeToString(raw), nil
}

func newChallenge() ([]byte, error) {
	raw, err := randomBytes(32)
	if err != nil {
		return nil, fmt.Errorf("enroll: generate challenge: %w", err)
	}
	return raw, nil
}

func loadPersonFacts(ctx context.Context, tx pgx.Tx, org, personID string) (facts.PersonAdded, *facts.PersonGitHubLinked, error) {
	added, err := facts.LatestPersonAdded(ctx, tx, org, personID)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return facts.PersonAdded{}, nil, ErrUnauthenticated
		}
		if errors.Is(err, facts.ErrInvalid) {
			return facts.PersonAdded{}, nil, ErrChainInvalid
		}
		return facts.PersonAdded{}, nil, fmt.Errorf("enroll: load person.added: %w", err)
	}
	linked, err := facts.LatestPersonLink(ctx, tx, org, personID)
	switch {
	case err == nil:
		return added, &linked, nil
	case errors.Is(err, facts.ErrNotFound):
		return added, nil, nil
	case errors.Is(err, facts.ErrInvalid):
		return facts.PersonAdded{}, nil, ErrChainInvalid
	default:
		return facts.PersonAdded{}, nil, fmt.Errorf("enroll: load person.github_linked: %w", err)
	}
}

func personView(personID string, added facts.PersonAdded, link *facts.PersonGitHubLinked) apigen.Person {
	roles := make([]apigen.PersonRole, 0, len(added.Roles))
	for _, r := range added.Roles {
		roles = append(roles, apigen.PersonRole(r))
	}
	p := apigen.Person{PersonId: personID, Roles: roles}
	if link != nil {
		p.GithubLogin = link.GitHubLogin
		id := link.GitHubID
		p.GithubId = &id
	}
	return p
}

func personSummary(personID string, added facts.PersonAdded, link *facts.PersonGitHubLinked) apigen.PersonSummary {
	login := ""
	if link != nil {
		login = link.GitHubLogin
	}
	return apigen.PersonSummary{PersonId: personID, GithubLogin: login}
}

func loadRP(ctx context.Context, tx pgx.Tx, org string) (facts.GateRPConfigured, error) {
	rp, err := facts.LatestRP(ctx, tx, org)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return facts.GateRPConfigured{}, ErrInternal
		}
		if errors.Is(err, facts.ErrInvalid) {
			return facts.GateRPConfigured{}, ErrChainInvalid
		}
		return facts.GateRPConfigured{}, fmt.Errorf("enroll: load gate.rp_configured: %w", err)
	}
	return rp, nil
}

func lookupActiveInvite(ctx context.Context, tx pgx.Tx, token string, now time.Time) (queries.EnrollInvite, error) {
	hash := hashInviteToken(token)
	row, err := queries.New(tx).GetEnrollInviteByTokenHash(ctx, hash[:])
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return queries.EnrollInvite{}, fmt.Errorf("%w: invite not found", ErrInviteUnavailable)
		}
		return queries.EnrollInvite{}, fmt.Errorf("enroll: load invite: %w", err)
	}
	if row.ConsumedAt.Valid || !row.ExpiresAt.After(now) {
		return queries.EnrollInvite{}, fmt.Errorf("%w: invite not active", ErrInviteUnavailable)
	}
	return row, nil
}

// invitation URL helper keeps the token only in the fragment.
func inviteURL(origin, token string) string {
	return origin + "/enroll#token=" + token
}

// EnrollAction is the exact action signed by a person approving a key
// enrollment for a person (existing key or admin quorum). Its digest is
// sha256(JCS(action)).
type EnrollAction struct {
	Action   string `json:"action"`
	Org      string `json:"org"`
	PersonID string `json:"person_id"`
	Nonce    string `json:"nonce"`
	Expires  int64  `json:"expires"`
}

// Digest returns sha256(JCS(a)) or an error when a field cannot be
// canonicalized.
func (a EnrollAction) Digest() ([32]byte, error) {
	if a.Action != "key.enroll" || a.Org == "" || a.PersonID == "" || a.Nonce == "" || a.Expires <= 0 {
		return [32]byte{}, errors.New("enroll: invalid key.enroll action")
	}
	return digestJCS(a)
}

// ChallengeForAction returns the canonical unpadded base64url digest string
// used as the WebAuthn challenge for a key.enroll action.
func (a EnrollAction) ChallengeForAction() (string, error) {
	d, err := a.Digest()
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(d[:]), nil
}

func digestJCS(v any) ([32]byte, error) {
	b, err := jcs.Marshal(v)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// AssertionInput is one WebAuthn assertion for a key.enroll approval.
type AssertionInput struct {
	CredentialID      []byte
	AuthenticatorData []byte
	ClientDataJSON    []byte
	Signature         []byte
	UserHandle        []byte
}

func (a AssertionInput) toWebAuthn() webauthn.Assertion {
	return webauthn.Assertion{
		CredentialID:      append([]byte(nil), a.CredentialID...),
		AuthenticatorData: append([]byte(nil), a.AuthenticatorData...),
		ClientDataJSON:    append([]byte(nil), a.ClientDataJSON...),
		Signature:         append([]byte(nil), a.Signature...),
		UserHandle:        append([]byte(nil), a.UserHandle...),
	}
}

// strings import is used by oauth/link files in this package; keep a small
// helper here for login comparison.
func equalLoginFold(a, b string) bool {
	return strings.EqualFold(a, b)
}
