package enroll

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// OAuthBeginResult is the authorize URL and sealed cookie material for the
// GitHub link step. CookieValue contains the sealed state, verifier and invite
// hash, never the plaintext invite token.
type OAuthBeginResult struct {
	AuthorizeURL string
	CookieValue  string
	CookieMaxAge int
}

// OAuthFinishResult is the linked person and the sealed browser sign-in proof
// cookie material that Redeem and FinishEnroll require for this invite.
type OAuthFinishResult struct {
	Person            apigen.Person
	ProofCookieValue  string
	ProofCookieMaxAge int
}

type sealedOAuthState struct {
	State       string `json:"state"`
	Verifier    string `json:"verifier"`
	InviteHash  string `json:"invite_hash"`
	ExpiresUnix int64  `json:"expires"`
}

func (s *Service) sealOAuthState(st sealedOAuthState) (string, error) {
	if len(s.cookieKey) != 32 {
		return "", ErrInternal
	}
	plain, err := json.Marshal(st)
	if err != nil {
		return "", fmt.Errorf("enroll: seal oauth state: %w", err)
	}
	defer clear(plain)
	block, err := aes.NewCipher(s.cookieKey)
	if err != nil {
		return "", fmt.Errorf("enroll: oauth cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("enroll: oauth gcm: %w", err)
	}
	nonce, err := randomBytes(gcm.NonceSize())
	if err != nil {
		return "", err
	}
	out := gcm.Seal(nonce, nonce, plain, []byte(OAuthCookieName))
	return base64.RawURLEncoding.EncodeToString(out), nil
}

func (s *Service) openOAuthState(value string) (sealedOAuthState, error) {
	if len(s.cookieKey) != 32 || value == "" {
		return sealedOAuthState{}, fmt.Errorf("%w: OAuth state cookie is missing", ErrGitHubSignInFailed)
	}
	raw, err := facts.DecodeCanonicalBase64URL(value, 1, 4096)
	if err != nil {
		return sealedOAuthState{}, fmt.Errorf("%w: OAuth state cookie is malformed", ErrGitHubSignInFailed)
	}
	block, err := aes.NewCipher(s.cookieKey)
	if err != nil {
		return sealedOAuthState{}, ErrInternal
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return sealedOAuthState{}, ErrInternal
	}
	if len(raw) < gcm.NonceSize() {
		return sealedOAuthState{}, fmt.Errorf("%w: OAuth state cookie is malformed", ErrGitHubSignInFailed)
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(OAuthCookieName))
	if err != nil {
		return sealedOAuthState{}, fmt.Errorf("%w: OAuth state cookie is invalid", ErrGitHubSignInFailed)
	}
	defer clear(plain)
	var st sealedOAuthState
	if err := json.Unmarshal(plain, &st); err != nil {
		return sealedOAuthState{}, fmt.Errorf("%w: OAuth state cookie is invalid", ErrGitHubSignInFailed)
	}
	if st.State == "" || st.Verifier == "" || st.InviteHash == "" || st.ExpiresUnix <= 0 {
		return sealedOAuthState{}, fmt.Errorf("%w: OAuth state cookie is invalid", ErrGitHubSignInFailed)
	}
	return st, nil
}

// BeginGitHubLink validates a one-time invite and starts GitHub App OAuth
// with random state and PKCE S256 and no scopes. The sealed cookie carries
// the state, verifier, invite hash and expiry.
func (s *Service) BeginGitHubLink(ctx context.Context, inviteToken string) (OAuthBeginResult, error) {
	if s == nil || s.pool == nil {
		return OAuthBeginResult{}, ErrInternal
	}
	if !validInviteToken(inviteToken) {
		return OAuthBeginResult{}, ErrInvalidParameter
	}
	if s.oauth == nil {
		return OAuthBeginResult{}, fmt.Errorf("%w: GitHub OAuth is not configured", ErrInternal)
	}
	at := s.clock()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return OAuthBeginResult{}, fmt.Errorf("enroll: begin oauth read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	inv, err := lookupActiveInvite(ctx, tx, inviteToken, at)
	if err != nil {
		return OAuthBeginResult{}, err
	}
	if _, _, err := verifyInviteProposal(ctx, tx, inv); err != nil {
		return OAuthBeginResult{}, err
	}
	if _, _, err := loadPersonFacts(ctx, tx, inv.OrgID, inv.PersonID); err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			return OAuthBeginResult{}, ErrUnauthenticated
		}
		return OAuthBeginResult{}, err
	}
	rp, err := loadRP(ctx, tx, inv.OrgID)
	if err != nil {
		return OAuthBeginResult{}, err
	}
	stateRaw, err := randomBytes(32)
	if err != nil {
		return OAuthBeginResult{}, err
	}
	verifierRaw, err := randomBytes(32)
	if err != nil {
		return OAuthBeginResult{}, err
	}
	state := base64.RawURLEncoding.EncodeToString(stateRaw)
	verifier := base64.RawURLEncoding.EncodeToString(verifierRaw)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	redirectURI := rp.Origin + "/enroll/github/callback"
	authorize := s.oauth.AuthorizeURL(redirectURI, state, challenge)
	expires := at.Add(s.oauthCookieTTL)
	tokenHash := hashInviteToken(inviteToken)
	cookieValue, err := s.sealOAuthState(sealedOAuthState{
		State:       state,
		Verifier:    verifier,
		InviteHash:  hex.EncodeToString(tokenHash[:]),
		ExpiresUnix: expires.Unix(),
	})
	if err != nil {
		return OAuthBeginResult{}, err
	}
	// Anchor Max-Age to the injected clock rather than wall time.
	maxAge := int(expires.Sub(at).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	return OAuthBeginResult{AuthorizeURL: authorize, CookieValue: cookieValue, CookieMaxAge: maxAge}, nil
}

// FinishGitHubLink exchanges the OAuth code through the App, reads GET /user,
// discards the token and links the GitHub identity to the approved person.
// An unlinked person must match the invite's approved login; an already-linked
// person must match its stored GitHub id exactly.
func (s *Service) FinishGitHubLink(ctx context.Context, inviteToken, code, state, cookieValue string) (OAuthFinishResult, error) {
	if s == nil || s.pool == nil {
		return OAuthFinishResult{}, ErrInternal
	}
	if !validInviteToken(inviteToken) {
		return OAuthFinishResult{}, ErrInvalidParameter
	}
	if code == "" || state == "" {
		return OAuthFinishResult{}, ErrInvalidParameter
	}
	if s.oauth == nil {
		return OAuthFinishResult{}, fmt.Errorf("%w: GitHub OAuth is not configured", ErrInternal)
	}
	st, err := s.openOAuthState(cookieValue)
	if err != nil {
		return OAuthFinishResult{}, err
	}
	at := s.clock()
	if st.ExpiresUnix < at.Unix() {
		return OAuthFinishResult{}, fmt.Errorf("%w: OAuth state expired", ErrGitHubSignInFailed)
	}
	if subtle.ConstantTimeCompare([]byte(st.State), []byte(state)) != 1 {
		return OAuthFinishResult{}, fmt.Errorf("%w: OAuth state mismatch", ErrGitHubSignInFailed)
	}
	tokenHash := hashInviteToken(inviteToken)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(tokenHash[:])), []byte(st.InviteHash)) != 1 {
		return OAuthFinishResult{}, fmt.Errorf("%w: invite does not match the OAuth state", ErrInviteUnavailable)
	}

	readTx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return OAuthFinishResult{}, fmt.Errorf("enroll: begin oauth finish read: %w", err)
	}
	inv, err := lookupActiveInvite(ctx, readTx, inviteToken, at)
	if err != nil {
		_ = readTx.Rollback(context.Background())
		return OAuthFinishResult{}, err
	}
	if _, _, err := verifyInviteProposal(ctx, readTx, inv); err != nil {
		_ = readTx.Rollback(context.Background())
		return OAuthFinishResult{}, err
	}
	rp, err := loadRP(ctx, readTx, inv.OrgID)
	if err != nil {
		_ = readTx.Rollback(context.Background())
		return OAuthFinishResult{}, err
	}
	if _, _, err := loadPersonFacts(ctx, readTx, inv.OrgID, inv.PersonID); err != nil {
		_ = readTx.Rollback(context.Background())
		return OAuthFinishResult{}, err
	}
	_ = readTx.Rollback(context.Background())

	redirectURI := rp.Origin + "/enroll/github/callback"
	identity, err := s.oauth.ExchangeUser(ctx, code, st.Verifier, redirectURI)
	if err != nil {
		return OAuthFinishResult{}, fmt.Errorf("%w: GitHub OAuth exchange failed", ErrGitHubSignInFailed)
	}
	if err := facts.ValidateGitHubLogin(identity.Login); err != nil {
		return OAuthFinishResult{}, fmt.Errorf("%w: GitHub identity login is invalid", ErrGitHubSignInFailed)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return OAuthFinishResult{}, fmt.Errorf("enroll: begin oauth finish: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var headSeq int64
	var headHash []byte
	var headWriter string
	if err := tx.QueryRow(ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, inv.OrgID).
		Scan(&headSeq, &headHash, &headWriter); err != nil {
		return OAuthFinishResult{}, fmt.Errorf("enroll: lock head: %w", err)
	}
	// Revalidate inside the serialized write transaction.
	invRow, err := queries.New(tx).GetEnrollInviteByTokenHash(ctx, tokenHash[:])
	if err != nil || invRow.ConsumedAt.Valid || !invRow.ExpiresAt.After(at) ||
		invRow.OrgID != inv.OrgID || invRow.InviteID != inv.InviteID {
		return OAuthFinishResult{}, fmt.Errorf("%w: invite not active", ErrInviteUnavailable)
	}
	v, hasProposal, err := verifyInviteProposal(ctx, tx, invRow)
	if err != nil {
		return OAuthFinishResult{}, err
	}
	added, link, err := loadPersonFacts(ctx, tx, invRow.OrgID, invRow.PersonID)
	if err != nil {
		return OAuthFinishResult{}, err
	}
	kw := keys.NewWriter(newFullLog(at))
	if link != nil {
		if link.GitHubID != identity.ID {
			return OAuthFinishResult{}, fmt.Errorf("%w: GitHub identity does not match the linked person", ErrWrongGitHubAccount)
		}
		proofValue, proofMaxAge, perr := s.issueProof(invRow, tokenHash, identity.ID, at)
		if perr != nil {
			return OAuthFinishResult{}, perr
		}
		return OAuthFinishResult{
			Person:            personView(invRow.PersonID, added, link),
			ProofCookieValue:  proofValue,
			ProofCookieMaxAge: proofMaxAge,
		}, nil
	}
	if hasProposal {
		expected, err := expectedUnlinkedInviteLogin(ctx, tx, invRow, v)
		if err != nil {
			return OAuthFinishResult{}, err
		}
		if !equalLoginFold(expected, invRow.ApprovedGithubLogin) {
			return OAuthFinishResult{}, fmt.Errorf("%w: invite login does not match the signed proposal", ErrChainInvalid)
		}
	}
	if !equalLoginFold(identity.Login, invRow.ApprovedGithubLogin) {
		return OAuthFinishResult{}, fmt.Errorf("%w: GitHub login does not match the approved person", ErrWrongGitHubAccount)
	}
	if _, err := kw.LinkGitHub(ctx, tx, invRow.OrgID, actorApp, invRow.PersonID, identity.Login, identity.ID); err != nil {
		return OAuthFinishResult{}, fmt.Errorf("%w: GitHub identity could not be linked", ErrForbidden)
	}
	if err := tx.Commit(ctx); err != nil {
		return OAuthFinishResult{}, fmt.Errorf("enroll: commit GitHub link: %w", err)
	}
	freshLink := &facts.PersonGitHubLinked{
		PersonID:    invRow.PersonID,
		GitHubLogin: identity.Login,
		GitHubID:    identity.ID,
	}
	proofValue, proofMaxAge, err := s.issueProof(invRow, tokenHash, identity.ID, at)
	if err != nil {
		return OAuthFinishResult{}, err
	}
	return OAuthFinishResult{
		Person:            personView(invRow.PersonID, added, freshLink),
		ProofCookieValue:  proofValue,
		ProofCookieMaxAge: proofMaxAge,
	}, nil
}
