package enroll

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// MintInviteRequest is the shared transaction-level input for minting one
// enrollment invite. ProposalID is empty for bootstrap and assertion-
// authorized invites and set only for the applied key.enroll proposal path.
type MintInviteRequest struct {
	Org                 string
	PersonID            string
	ApprovedGitHubLogin string
	ProposalID          string
	Actor               string
	Now                 time.Time
	InviteTTL           time.Duration
}

// MintInviteTx mints and inserts one enrollment invite inside the caller's
// transaction, which must already hold the org head lock. It uses the same
// 32-random-byte token, SHA-256 hash at rest, URL fragment and 15-minute
// default TTL as bootstrap and assertion-authorized invites, and returns the
// plaintext URL once. A non-empty ProposalID binds the invite to that
// proposal: a repeat or concurrent insert is refused with ErrInvalidState and
// creates no second row. The plaintext token never appears in an error.
func MintInviteTx(ctx context.Context, tx pgx.Tx, req MintInviteRequest) (IssuedInvite, error) {
	if tx == nil {
		return IssuedInvite{}, ErrInternal
	}
	if !validOrg(req.Org) {
		return IssuedInvite{}, fmt.Errorf("%w: org is required", ErrInvalidParameter)
	}
	if err := facts.ValidatePersonID(req.PersonID); err != nil {
		return IssuedInvite{}, fmt.Errorf("%w: person_id", ErrInvalidParameter)
	}
	if err := facts.ValidateGitHubLogin(req.ApprovedGitHubLogin); err != nil {
		return IssuedInvite{}, fmt.Errorf("%w: approved_github_login", ErrInvalidParameter)
	}
	if req.ProposalID != "" {
		if err := facts.ValidateProposalID(req.ProposalID); err != nil {
			return IssuedInvite{}, fmt.Errorf("%w: proposal_id", ErrInvalidParameter)
		}
	}
	if err := facts.ValidateIdempotencyKey(req.Actor); err != nil {
		return IssuedInvite{}, fmt.Errorf("%w: actor", ErrInvalidParameter)
	}
	at := req.Now.UTC().Truncate(time.Microsecond)
	ttl := req.InviteTTL
	if ttl <= 0 {
		ttl = DefaultInviteTTL
	}
	rp, err := loadRP(ctx, tx, req.Org)
	if err != nil {
		return IssuedInvite{}, err
	}
	q := queries.New(tx)
	proposalID := pgtype.Text{}
	if req.ProposalID != "" {
		proposalID = pgtype.Text{String: req.ProposalID, Valid: true}
		count, cerr := q.CountEnrollInvitesForProposal(ctx, queries.CountEnrollInvitesForProposalParams{
			OrgID: req.Org, ProposalID: proposalID,
		})
		if cerr != nil {
			return IssuedInvite{}, fmt.Errorf("enroll: count invites for proposal: %w", cerr)
		}
		if count > 0 {
			return IssuedInvite{}, fmt.Errorf("%w: proposal already authorized an invite", ErrInvalidState)
		}
	}
	token, err := newInviteToken()
	if err != nil {
		return IssuedInvite{}, err
	}
	inviteID, err := newInviteID()
	if err != nil {
		return IssuedInvite{}, err
	}
	expiresAt := at.Add(ttl)
	sum := hashInviteToken(token)
	if err := q.InsertEnrollInvite(ctx, queries.InsertEnrollInviteParams{
		OrgID:               req.Org,
		InviteID:            inviteID,
		TokenHash:           sum[:],
		Kind:                "enroll",
		PersonID:            req.PersonID,
		ApprovedGithubLogin: req.ApprovedGitHubLogin,
		ExpiresAt:           expiresAt,
		CreatedAt:           at,
		CreatedBy:           req.Actor,
		ProposalID:          proposalID,
	}); err != nil {
		var pgErr *pgconn.PgError
		if req.ProposalID != "" && errors.As(err, &pgErr) && pgErr.Code == "23505" &&
			pgErr.ConstraintName == "enroll_invites_org_proposal_idx" {
			return IssuedInvite{}, fmt.Errorf("%w: proposal already authorized an invite", ErrInvalidState)
		}
		return IssuedInvite{}, fmt.Errorf("enroll: insert invite: %w", err)
	}
	return IssuedInvite{
		InviteID:  inviteID,
		PersonID:  req.PersonID,
		URL:       inviteURL(rp.Origin, token),
		ExpiresAt: expiresAt.UTC(),
	}, nil
}
