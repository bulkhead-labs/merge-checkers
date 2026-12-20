package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
)

const (
	// SessionTokenPrefix marks a browser session token.
	SessionTokenPrefix = "mcs_"
	// SessionCookieName is the browser session cookie name.
	SessionCookieName = "__Host-mc_session"
	sessionTokenBytes = 32
	sessionTokenLen   = len(SessionTokenPrefix) + 43 // base64url without padding of 32 bytes

	// DefaultSessionTTL is the absolute browser session lifetime.
	DefaultSessionTTL = 12 * time.Hour
	// DefaultChallengeTTL is how long a sign-in challenge stays valid.
	DefaultChallengeTTL  = 5 * time.Minute
	defaultMaxChallenges = 1024

	actorApp = "app"
)

// GenerateSessionToken returns a fresh random browser session token and its
// SHA-256 hash. The plaintext appears only in Set-Cookie and is never stored or
// logged.
func GenerateSessionToken() (string, [32]byte, error) {
	var raw [sessionTokenBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [32]byte{}, fmt.Errorf("api: generate session token: %w", err)
	}
	plaintext := SessionTokenPrefix + base64.RawURLEncoding.EncodeToString(raw[:])
	return plaintext, HashToken(plaintext), nil
}

// ParseSessionToken validates the strict session token format: mcs_ followed
// by the canonical unpadded base64url encoding of 32 bytes. A malformed token
// is refused with ErrInvalidParameter without any database lookup.
func ParseSessionToken(raw string) ([32]byte, error) {
	if len(raw) != sessionTokenLen || !strings.HasPrefix(raw, SessionTokenPrefix) {
		return [32]byte{}, ErrInvalidParameter
	}
	suffix := raw[len(SessionTokenPrefix):]
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(suffix)
	if err != nil || len(decoded) != sessionTokenBytes || base64.RawURLEncoding.EncodeToString(decoded) != suffix {
		return [32]byte{}, ErrInvalidParameter
	}
	return HashToken(raw), nil
}

// PersonFromFacts builds the API Person view from verified facts. An unlinked
// person has an empty github_login and a null github_id.
func PersonFromFacts(personID string, added facts.PersonAdded, link *facts.PersonGitHubLinked) apigen.Person {
	roles := make([]apigen.PersonRole, 0, len(added.Roles))
	for _, role := range added.Roles {
		roles = append(roles, apigen.PersonRole(role))
	}
	person := apigen.Person{
		PersonId:    personID,
		GithubLogin: "",
		Roles:       roles,
	}
	if link != nil {
		person.GithubLogin = link.GitHubLogin
		id := link.GitHubID
		person.GithubId = &id
	}
	return person
}

func loadPersonView(ctx context.Context, tx pgx.Tx, org, personID string) (facts.PersonAdded, *facts.PersonGitHubLinked, error) {
	added, err := facts.LatestPersonAdded(ctx, tx, org, personID)
	if err != nil {
		switch {
		case errors.Is(err, facts.ErrNotFound):
			return facts.PersonAdded{}, nil, ErrUnauthenticated
		case errors.Is(err, facts.ErrInvalid):
			return facts.PersonAdded{}, nil, ErrChainInvalid
		default:
			return facts.PersonAdded{}, nil, fmt.Errorf("api: load person.added: %w", err)
		}
	}
	var link *facts.PersonGitHubLinked
	linked, err := facts.LatestPersonLink(ctx, tx, org, personID)
	switch {
	case err == nil:
		link = &linked
	case errors.Is(err, facts.ErrNotFound):
	case errors.Is(err, facts.ErrInvalid):
		return facts.PersonAdded{}, nil, ErrChainInvalid
	default:
		return facts.PersonAdded{}, nil, fmt.Errorf("api: load person.github_linked: %w", err)
	}
	return added, link, nil
}

type sessionView struct {
	Started facts.SessionStarted
	Person  facts.PersonAdded
	Link    *facts.PersonGitHubLinked
}

// loadSessionState rebuilds and verifies a session from the event log. Any
// missing/unverified fact fails closed. expectedHash is nil when revalidating
// a Principal already authenticated from its cookie token.
func loadSessionState(ctx context.Context, tx pgx.Tx, org, sessionID string, expectedHash *[32]byte, now time.Time) (Principal, sessionView, error) {
	started, err := facts.LatestSessionStarted(ctx, tx, org, sessionID)
	if err != nil {
		switch {
		case errors.Is(err, facts.ErrNotFound):
			return Principal{}, sessionView{}, ErrUnauthenticated
		case errors.Is(err, facts.ErrInvalid):
			return Principal{}, sessionView{}, ErrChainInvalid
		default:
			return Principal{}, sessionView{}, fmt.Errorf("api: load session.started: %w", err)
		}
	}
	if expectedHash != nil {
		tokenHash, err := facts.DecodeTokenHash(started.TokenHash)
		if err != nil || len(tokenHash) != 32 || subtle.ConstantTimeCompare(tokenHash, expectedHash[:]) != 1 {
			return Principal{}, sessionView{}, ErrUnauthenticated
		}
	}
	expiresAt := time.Unix(started.ExpiresAt, 0).UTC()
	if !expiresAt.After(now) {
		return Principal{}, sessionView{}, ErrUnauthenticated
	}
	if _, err := facts.LatestSessionEnded(ctx, tx, org, sessionID); err != nil {
		switch {
		case errors.Is(err, facts.ErrNotFound):
		case errors.Is(err, facts.ErrInvalid):
			return Principal{}, sessionView{}, ErrChainInvalid
		default:
			return Principal{}, sessionView{}, fmt.Errorf("api: load session.ended: %w", err)
		}
	} else {
		return Principal{}, sessionView{}, ErrUnauthenticated
	}
	person, link, err := loadPersonView(ctx, tx, org, started.PersonID)
	if err != nil {
		return Principal{}, sessionView{}, err
	}
	credState, err := facts.LoadCredentialState(ctx, tx, org, started.CredentialID)
	if err != nil {
		switch {
		case errors.Is(err, facts.ErrNotFound):
			return Principal{}, sessionView{}, ErrUnauthenticated
		case errors.Is(err, facts.ErrInvalid):
			return Principal{}, sessionView{}, ErrChainInvalid
		default:
			return Principal{}, sessionView{}, fmt.Errorf("api: load credential state: %w", err)
		}
	}
	if credState.Revoked || credState.Enrolled.PersonID != started.PersonID {
		return Principal{}, sessionView{}, ErrUnauthenticated
	}
	principal := Principal{
		Kind:         KindSession,
		Org:          org,
		SessionID:    sessionID,
		PersonID:     started.PersonID,
		CredentialID: started.CredentialID,
		ExpiresAt:    expiresAt,
	}
	return principal, sessionView{Started: started, Person: person, Link: link}, nil
}

// AuthenticateSession validates raw session cookie token and revalidates the
// session from verified facts. A malformed token is ErrInvalidParameter; an
// unknown, expired, ended or revoked-credential session is ErrUnauthenticated.
func (a *Authenticator) AuthenticateSession(ctx context.Context, raw string) (Principal, error) {
	hash, err := ParseSessionToken(raw)
	if err != nil {
		return Principal{}, err
	}
	row, err := queries.New(a.pool).GetSessionByTokenHashAnyOrg(ctx, hash[:])
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Principal{}, ErrUnauthenticated
		}
		return Principal{}, fmt.Errorf("api: authenticate session: %w", err)
	}
	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Principal{}, fmt.Errorf("api: begin session read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	p, _, err := loadSessionState(ctx, tx, row.OrgID, row.SessionID, &hash, a.now())
	if err != nil {
		return Principal{}, err
	}
	return p, nil
}

// VerifiedRPOrigin returns the org's verified gate.rp_configured origin. It is
// used to enforce the exact Origin requirement on session-authenticated
// browser writes.
func (a *Authenticator) VerifiedRPOrigin(ctx context.Context, org string) (string, error) {
	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return "", fmt.Errorf("api: begin rp read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	rp, err := facts.LatestRP(ctx, tx, org)
	if err != nil {
		switch {
		case errors.Is(err, facts.ErrNotFound):
			return "", ErrInternal
		case errors.Is(err, facts.ErrInvalid):
			return "", ErrChainInvalid
		default:
			return "", fmt.Errorf("api: load gate.rp_configured: %w", err)
		}
	}
	return rp.Origin, nil
}

// SignInAssertion is a decoded WebAuthn assertion for sign-in.
type SignInAssertion struct {
	CredentialID      []byte
	AuthenticatorData []byte
	ClientDataJSON    []byte
	Signature         []byte
	UserHandle        []byte
}

// SignInResult is a new session and the cookie material for its plaintext
// token. Token is never stored or logged.
type SignInResult struct {
	Session apigen.Session
	Token   string
	MaxAge  int
}

type challengeRecord struct {
	org       string
	rpID      string
	origin    string
	expiresAt time.Time
}

type challengeStore struct {
	mu      sync.Mutex
	ttl     time.Duration
	max     int
	now     func() time.Time
	entries map[string]challengeRecord
}

func (c *challengeStore) pruneLocked(now time.Time) {
	for key, rec := range c.entries {
		if !rec.expiresAt.After(now) {
			delete(c.entries, key)
		}
	}
}

func (c *challengeStore) issue(org, rpID, origin string) (string, string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", fmt.Errorf("api: generate sign-in challenge: %w", err)
	}
	var idRaw [16]byte
	if _, err := rand.Read(idRaw[:]); err != nil {
		return "", "", fmt.Errorf("api: generate sign-in challenge id: %w", err)
	}
	challenge := base64.RawURLEncoding.EncodeToString(raw[:])
	challengeID := "chl_" + hex.EncodeToString(idRaw[:])
	now := c.now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)
	if len(c.entries) >= c.max {
		return "", "", fmt.Errorf("api: sign-in challenge store is full: %w", ErrInternal)
	}
	c.entries[challenge] = challengeRecord{
		org:       org,
		rpID:      rpID,
		origin:    origin,
		expiresAt: now.Add(c.ttl),
	}
	return challengeID, challenge, nil
}

// consume removes the challenge on the first attempt, whether or not it is
// still valid, so a challenge can never be replayed.
func (c *challengeStore) consume(challenge string) (challengeRecord, bool) {
	now := c.now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.entries[challenge]
	if !ok {
		return challengeRecord{}, false
	}
	delete(c.entries, challenge)
	if !rec.expiresAt.After(now) {
		return challengeRecord{}, false
	}
	return rec, true
}

// SignInOptions configures SignInService. Tests inject a clock and shorter
// TTLs; roles use the defaults.
type SignInOptions struct {
	Now           func() time.Time
	SessionTTL    time.Duration
	ChallengeTTL  time.Duration
	MaxChallenges int
}

// SignInService holds the public sign-in operations. It is separate from
// Service so every exported Service method still takes a Principal.
type SignInService struct {
	pool       *pgxpool.Pool
	now        func() time.Time
	sessionTTL time.Duration
	challenges *challengeStore
}

// NewSignInService returns a SignInService backed by pool.
func NewSignInService(pool *pgxpool.Pool, opts SignInOptions) *SignInService {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	ttl := opts.SessionTTL
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	challengeTTL := opts.ChallengeTTL
	if challengeTTL <= 0 {
		challengeTTL = DefaultChallengeTTL
	}
	maxChallenges := opts.MaxChallenges
	if maxChallenges <= 0 {
		maxChallenges = defaultMaxChallenges
	}
	return &SignInService{
		pool:       pool,
		now:        now,
		sessionTTL: ttl,
		challenges: &challengeStore{
			ttl:     challengeTTL,
			max:     maxChallenges,
			now:     now,
			entries: make(map[string]challengeRecord),
		},
	}
}

func keyWriterAt(now time.Time) *keys.Writer {
	log := keys.NewLog()
	log.Clock = func() time.Time { return now }
	return keys.NewWriter(log)
}

// BeginSignIn issues a discoverable sign-in challenge bound to the install's
// single verified relying party.
func (s *SignInService) BeginSignIn(ctx context.Context) (apigen.SignInBeginResponse, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.SignInBeginResponse{}, fmt.Errorf("api: begin sign-in read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	orgs, err := queries.New(tx).ListGateRPOrgs(ctx)
	if err != nil {
		return apigen.SignInBeginResponse{}, fmt.Errorf("api: list relying-party orgs: %w", err)
	}
	if len(orgs) != 1 {
		return apigen.SignInBeginResponse{}, fmt.Errorf("api: expected one configured relying party, found %d: %w", len(orgs), ErrInternal)
	}
	rp, err := facts.LatestRP(ctx, tx, orgs[0])
	if err != nil {
		switch {
		case errors.Is(err, facts.ErrNotFound):
			return apigen.SignInBeginResponse{}, fmt.Errorf("api: gate.rp_configured projection has no verified event: %w", ErrInternal)
		case errors.Is(err, facts.ErrInvalid):
			return apigen.SignInBeginResponse{}, ErrChainInvalid
		default:
			return apigen.SignInBeginResponse{}, fmt.Errorf("api: load gate.rp_configured: %w", err)
		}
	}
	challengeID, challenge, err := s.challenges.issue(orgs[0], rp.RPID, rp.Origin)
	if err != nil {
		return apigen.SignInBeginResponse{}, err
	}
	return apigen.SignInBeginResponse{
		ChallengeId: challengeID,
		Options: apigen.WebAuthnRequestOptions{
			Challenge:        challenge,
			RpId:             rp.RPID,
			TimeoutMs:        60000,
			UserVerification: apigen.WebAuthnRequestOptionsUserVerificationRequired,
		},
	}, nil
}

type signInCredential struct {
	org    string
	state  facts.CredentialState
	person facts.PersonAdded
	link   *facts.PersonGitHubLinked
}

func (s *SignInService) loadCredentialForSignIn(ctx context.Context, rec challengeRecord, credentialID string) (signInCredential, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return signInCredential{}, fmt.Errorf("api: begin sign-in credential read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	q := queries.New(tx)
	orgs, err := q.ListCredentialOrgs(ctx, credentialID)
	if err != nil {
		return signInCredential{}, fmt.Errorf("api: list credential orgs: %w", err)
	}
	if len(orgs) != 1 || orgs[0] != rec.org {
		return signInCredential{}, ErrUnauthenticated
	}
	state, err := facts.LoadCredentialState(ctx, tx, rec.org, credentialID)
	if err != nil {
		switch {
		case errors.Is(err, facts.ErrNotFound):
			return signInCredential{}, ErrUnauthenticated
		case errors.Is(err, facts.ErrInvalid):
			return signInCredential{}, ErrChainInvalid
		default:
			return signInCredential{}, fmt.Errorf("api: load credential state: %w", err)
		}
	}
	if state.Revoked {
		return signInCredential{}, ErrUnauthenticated
	}
	person, link, err := loadPersonView(ctx, tx, rec.org, state.Enrolled.PersonID)
	if err != nil {
		return signInCredential{}, err
	}
	return signInCredential{org: rec.org, state: state, person: person, link: link}, nil
}

// FinishSignIn verifies a discoverable WebAuthn assertion against a single-use
// challenge, appends credential.asserted and session.started atomically and
// returns the new session and cookie token.
func (s *SignInService) FinishSignIn(ctx context.Context, in SignInAssertion) (SignInResult, error) {
	if len(in.CredentialID) == 0 {
		return SignInResult{}, ErrInvalidParameter
	}
	credentialID := base64.RawURLEncoding.EncodeToString(in.CredentialID)
	if _, err := facts.ValidateCredentialID(credentialID); err != nil {
		return SignInResult{}, ErrInvalidParameter
	}
	challengeString, challengeBytes, err := webauthn.ChallengeFromClientData(in.ClientDataJSON)
	if err != nil {
		return SignInResult{}, ErrUnauthenticated
	}
	rec, ok := s.challenges.consume(challengeString)
	if !ok {
		return SignInResult{}, ErrUnauthenticated
	}
	now := s.now().UTC()
	cred, err := s.loadCredentialForSignIn(ctx, rec, credentialID)
	if err != nil {
		return SignInResult{}, err
	}
	spki, err := facts.DecodeCanonicalBase64URL(cred.state.Enrolled.PublicKey, 1, 1024)
	if err != nil {
		return SignInResult{}, ErrChainInvalid
	}
	result, verifyErr := webauthn.VerifyAssertion(
		webauthn.Credential{
			ID:             in.CredentialID,
			Alg:            webauthn.Alg(cred.state.Enrolled.Alg),
			PublicKey:      spki,
			BackupEligible: cred.state.Enrolled.BackupEligible,
			SignCount:      cred.state.SignCount,
		},
		webauthn.Expect{RPID: rec.rpID, Origin: rec.origin, Challenge: challengeBytes},
		webauthn.Assertion{
			CredentialID:      in.CredentialID,
			AuthenticatorData: in.AuthenticatorData,
			ClientDataJSON:    in.ClientDataJSON,
			Signature:         in.Signature,
			UserHandle:        in.UserHandle,
		},
	)
	if verifyErr != nil {
		if errors.Is(verifyErr, webauthn.ErrCounterRegression) {
			presented, err := webauthn.SignCountFromAuthenticatorData(in.AuthenticatorData)
			if err != nil {
				return SignInResult{}, ErrUnauthenticated
			}
			if err := s.recordCounterRegression(ctx, cred.org, facts.CredentialCounterRegression{
				CredentialID:       credentialID,
				PersonID:           cred.state.Enrolled.PersonID,
				Nonce:              challengeString,
				PresentedSignCount: int64(presented),
				StoredSignCount:    int64(cred.state.SignCount),
				Purpose:            facts.PurposeSignIn,
				Action:             "",
			}); err != nil {
				return SignInResult{}, err
			}
		}
		return SignInResult{}, ErrUnauthenticated
	}

	token, tokenHash, err := GenerateSessionToken()
	if err != nil {
		return SignInResult{}, err
	}
	sessionID, err := keys.NewSessionID()
	if err != nil {
		return SignInResult{}, err
	}
	ttlSeconds := int64(math.Ceil(s.sessionTTL.Seconds()))
	if ttlSeconds < 1 {
		ttlSeconds = 1
	}
	expiresAt := time.Unix(now.Unix()+ttlSeconds, 0).UTC()
	sessionStarted := facts.SessionStarted{
		SessionID:    sessionID,
		PersonID:     cred.state.Enrolled.PersonID,
		CredentialID: credentialID,
		TokenHash:    hex.EncodeToString(tokenHash[:]),
		ExpiresAt:    expiresAt.Unix(),
	}
	asserted := facts.CredentialAsserted{
		CredentialID: credentialID,
		PersonID:     cred.state.Enrolled.PersonID,
		Nonce:        challengeString,
		SignCount:    int64(result.SignCount),
		Purpose:      facts.PurposeSignIn,
		Action:       "",
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return SignInResult{}, fmt.Errorf("api: begin sign-in write: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	writer := keyWriterAt(now)
	if _, err := writer.RecordAssertion(ctx, tx, cred.org, actorApp, asserted); err != nil {
		return SignInResult{}, ErrUnauthenticated
	}
	if _, err := writer.StartSession(ctx, tx, cred.org, actorApp, sessionStarted); err != nil {
		return SignInResult{}, ErrUnauthenticated
	}
	if err := tx.Commit(ctx); err != nil {
		return SignInResult{}, fmt.Errorf("api: commit sign-in: %w", err)
	}
	maxAge := int(math.Ceil(expiresAt.Sub(now).Seconds()))
	if maxAge < 0 {
		maxAge = 0
	}
	return SignInResult{
		Session: apigen.Session{
			Person:    PersonFromFacts(cred.state.Enrolled.PersonID, cred.person, cred.link),
			ExpiresAt: expiresAt,
		},
		Token:  token,
		MaxAge: maxAge,
	}, nil
}

func (s *SignInService) recordCounterRegression(ctx context.Context, org string, p facts.CredentialCounterRegression) error {
	now := s.now().UTC()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("api: begin counter regression write: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	writer := keyWriterAt(now)
	if _, err := writer.RecordCounterRegression(ctx, tx, org, actorApp, p); err != nil {
		return fmt.Errorf("api: record credential.counter_regression: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("api: commit credential.counter_regression: %w", err)
	}
	return nil
}
