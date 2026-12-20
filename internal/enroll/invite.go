package enroll

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
)

// IssueInviteRequest asks for an enrollment invite for an existing person.
// For every invite after bootstrap the request must carry valid assertions
// from the person's existing usable credential or from the admin quorum.
type IssueInviteRequest struct {
	Org                 string
	Actor               string
	PersonID            string
	ApprovedGitHubLogin string
	Nonce               string
	Expires             int64
	Assertions          []AssertionInput
}

// IssuedInvite is one-time enrollment invite material. The plaintext token
// appears only in URL's fragment.
type IssuedInvite struct {
	InviteID  string
	PersonID  string
	URL       string
	ExpiresAt time.Time
}

func hasRole(roles []string, want string) bool {
	for _, role := range roles {
		if role == want {
			return true
		}
	}
	return false
}

// IssueEnrollInvite authorizes and issues one enrollment invite for an
// existing person. It is shared with the session-only createEnrollInvite
// handler once #55/#58 deliver an approved key.enroll proposal.
func (s *Service) IssueEnrollInvite(ctx context.Context, req IssueInviteRequest) (IssuedInvite, error) {
	if s == nil || s.pool == nil {
		return IssuedInvite{}, ErrInternal
	}
	if !validOrg(req.Org) {
		return IssuedInvite{}, fmt.Errorf("%w: org is required", ErrInvalidParameter)
	}
	if err := facts.ValidatePersonID(req.PersonID); err != nil {
		return IssuedInvite{}, fmt.Errorf("%w: person_id", ErrInvalidParameter)
	}
	if err := facts.ValidateNonce(req.Nonce); err != nil {
		return IssuedInvite{}, fmt.Errorf("%w: nonce", ErrInvalidParameter)
	}
	if req.Expires <= 0 || req.Expires > facts.MaxSafeInteger {
		return IssuedInvite{}, fmt.Errorf("%w: expires", ErrInvalidParameter)
	}
	if req.Actor == "" {
		req.Actor = actorApp
	}
	at := s.clock()
	if req.Expires < at.Unix() {
		return IssuedInvite{}, fmt.Errorf("%w: key.enroll action expired", ErrInvalidState)
	}
	if req.ApprovedGitHubLogin != "" {
		if err := facts.ValidateGitHubLogin(req.ApprovedGitHubLogin); err != nil {
			return IssuedInvite{}, fmt.Errorf("%w: approved_github_login", ErrInvalidParameter)
		}
	}
	if len(req.Assertions) == 0 {
		return IssuedInvite{}, fmt.Errorf("%w: enrollment approval assertions are required", ErrForbidden)
	}
	action := EnrollAction{
		Action:   "key.enroll",
		Org:      req.Org,
		PersonID: req.PersonID,
		Nonce:    req.Nonce,
		Expires:  req.Expires,
	}
	digest, err := action.Digest()
	if err != nil {
		return IssuedInvite{}, fmt.Errorf("%w: key.enroll action", ErrInvalidParameter)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return IssuedInvite{}, fmt.Errorf("enroll: begin issue invite: %w", err)
	}
	rolledBack := false
	rollback := func() {
		if !rolledBack {
			_ = tx.Rollback(context.Background())
			rolledBack = true
		}
	}
	defer rollback()

	var headSeq int64
	var headHash []byte
	var headWriter string
	if err := tx.QueryRow(ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, req.Org).
		Scan(&headSeq, &headHash, &headWriter); err != nil {
		return IssuedInvite{}, fmt.Errorf("enroll: lock head: %w", err)
	}
	q := queries.New(tx)
	rp, err := loadRP(ctx, tx, req.Org)
	if err != nil {
		return IssuedInvite{}, err
	}
	added, link, err := loadPersonFacts(ctx, tx, req.Org, req.PersonID)
	if err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			return IssuedInvite{}, ErrNotFound
		}
		return IssuedInvite{}, err
	}
	_ = added
	approvedLogin := req.ApprovedGitHubLogin
	if approvedLogin == "" {
		if link == nil {
			return IssuedInvite{}, fmt.Errorf("%w: approved_github_login is required for an unlinked person", ErrInvalidParameter)
		}
		approvedLogin = link.GitHubLogin
	}
	policy, _, err := facts.LatestPolicy(ctx, tx, req.Org)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return IssuedInvite{}, fmt.Errorf("%w: policy is required for enrollment", ErrInternal)
		}
		if errors.Is(err, facts.ErrInvalid) {
			return IssuedInvite{}, ErrChainInvalid
		}
		return IssuedInvite{}, fmt.Errorf("enroll: load policy: %w", err)
	}
	persons, err := q.ListPersonsForOrg(ctx, req.Org)
	if err != nil {
		return IssuedInvite{}, fmt.Errorf("enroll: list persons: %w", err)
	}
	personRoles := make(map[string][]string, len(persons))
	for _, p := range persons {
		personRoles[p.PersonID] = append([]string(nil), p.Roles...)
	}
	admins := map[string]bool{}
	if policy.Governance != nil && len(policy.Governance.Admins) > 0 {
		for _, id := range policy.Governance.Admins {
			if !hasRole(personRoles[id], facts.RoleAdmin) {
				return IssuedInvite{}, fmt.Errorf("%w: governance admin is not an admin person", ErrInternal)
			}
			admins[id] = true
		}
	} else {
		for _, p := range persons {
			if hasRole(p.Roles, facts.RoleAdmin) {
				admins[p.PersonID] = true
			}
		}
	}
	quorum := len(admins)
	if policy.Governance != nil && policy.Governance.AdminQuorum != nil && *policy.Governance.AdminQuorum > 0 {
		quorum = *policy.Governance.AdminQuorum
	}
	if quorum < 1 || quorum > len(admins) {
		return IssuedInvite{}, fmt.Errorf("%w: admin quorum cannot be met", ErrForbidden)
	}

	exp := webauthn.Expect{RPID: rp.RPID, Origin: rp.Origin, Challenge: digest}
	kw := keys.NewWriter(newFullLog(at))
	targetApproved := false
	adminApproved := map[string]bool{}
	for _, in := range req.Assertions {
		credentialID := base64.RawURLEncoding.EncodeToString(in.CredentialID)
		if _, err := facts.ValidateCredentialID(credentialID); err != nil {
			return IssuedInvite{}, fmt.Errorf("%w: assertion credential_id", ErrInvalidParameter)
		}
		rec, err := keys.VerifyAndRecordAssertion(ctx, tx, kw, keys.AssertionRequest{
			Org:           req.Org,
			Actor:         req.Actor,
			CredentialID:  credentialID,
			Nonce:         req.Nonce,
			Purpose:       facts.PurposeEnroll,
			Action:        req.PersonID,
			Expect:        exp,
			Assertion:     in.toWebAuthn(),
			RequireUsable: true,
			SignedAt:      at.Unix(),
		})
		if err != nil {
			var regErr *keys.CounterRegressionError
			if errors.As(err, &regErr) {
				// Discard any earlier assertions in this refused transaction,
				// then record only the counter regression in a fresh
				// transaction so it is kept and refused without an invite.
				rollback()
				rtx, regBeginErr := s.pool.Begin(ctx)
				if regBeginErr != nil {
					return IssuedInvite{}, fmt.Errorf("enroll: begin counter regression write: %w", regBeginErr)
				}
				rw := keys.NewWriter(newFullLog(at))
				if _, recErr := rw.RecordCounterRegression(ctx, rtx, req.Org, req.Actor, facts.CredentialCounterRegression{
					CredentialID:       regErr.CredentialID,
					PersonID:           regErr.PersonID,
					Nonce:              regErr.Nonce,
					PresentedSignCount: regErr.PresentedSignCount,
					StoredSignCount:    regErr.StoredSignCount,
					Purpose:            regErr.Purpose,
					Action:             regErr.Action,
				}); recErr != nil {
					_ = rtx.Rollback(context.Background())
					return IssuedInvite{}, fmt.Errorf("enroll: record credential.counter_regression: %w", recErr)
				}
				if commitErr := rtx.Commit(ctx); commitErr != nil {
					return IssuedInvite{}, fmt.Errorf("enroll: commit credential.counter_regression: %w", commitErr)
				}
				return IssuedInvite{}, fmt.Errorf("%w: counter regression recorded", ErrForbidden)
			}
			if errors.Is(err, keys.ErrAssertionRejected) ||
				errors.Is(err, keys.ErrCredentialNotFound) ||
				errors.Is(err, keys.ErrCredentialRevoked) ||
				errors.Is(err, keys.ErrCredentialNotReady) {
				return IssuedInvite{}, fmt.Errorf("%w: enrollment assertion refused", ErrForbidden)
			}
			return IssuedInvite{}, err
		}
		signer := rec.State.Enrolled.PersonID
		switch {
		case signer == req.PersonID:
			targetApproved = true
		case admins[signer]:
			adminApproved[signer] = true
		default:
			return IssuedInvite{}, fmt.Errorf("%w: assertion signer is neither the person nor an admin", ErrForbidden)
		}
	}
	if !targetApproved && len(adminApproved) < quorum {
		return IssuedInvite{}, fmt.Errorf("%w: admin quorum not met", ErrForbidden)
	}

	token, err := newInviteToken()
	if err != nil {
		return IssuedInvite{}, err
	}
	inviteID, err := newInviteID()
	if err != nil {
		return IssuedInvite{}, err
	}
	expiresAt := at.Add(s.inviteTTL)
	hash := hashInviteToken(token)
	if err := q.InsertEnrollInvite(ctx, queries.InsertEnrollInviteParams{
		OrgID:               req.Org,
		InviteID:            inviteID,
		TokenHash:           hash[:],
		Kind:                "enroll",
		PersonID:            req.PersonID,
		ApprovedGithubLogin: approvedLogin,
		ExpiresAt:           expiresAt,
		CreatedAt:           at,
		CreatedBy:           req.Actor,
	}); err != nil {
		return IssuedInvite{}, fmt.Errorf("enroll: insert invite: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return IssuedInvite{}, fmt.Errorf("enroll: commit invite: %w", err)
	}
	rolledBack = true
	return IssuedInvite{
		InviteID:  inviteID,
		PersonID:  req.PersonID,
		URL:       inviteURL(rp.Origin, token),
		ExpiresAt: expiresAt.UTC(),
	}, nil
}
