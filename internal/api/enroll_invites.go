package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

func mapMintInviteError(err error) error {
	switch {
	case errors.Is(err, enroll.ErrInvalidParameter):
		return ErrInvalidParameter
	case errors.Is(err, enroll.ErrForbidden):
		return ErrForbidden
	case errors.Is(err, enroll.ErrConflict):
		return ErrConflict
	case errors.Is(err, enroll.ErrInvalidState):
		return ErrInvalidState
	case errors.Is(err, enroll.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, enroll.ErrChainInvalid):
		return ErrChainInvalid
	case errors.Is(err, enroll.ErrInternal):
		return ErrInternal
	default:
		return fmt.Errorf("api: create enrollment invite: %w", err)
	}
}

// CreateEnrollInvite mints one one-time enrollment invite for a verified,
// applied key.enroll proposal. It is session-only; the caller must be the
// target person or an effective admin of the proposal's base policy. The
// target person must be GitHub-linked. One proposal authorizes exactly one
// invite (enforced by the unique proposal binding and org head lock). The
// optional Idempotency-Key is validated but not replayed: the invite URL is
// shown once and only its token hash is stored, so a repeat is invalid_state.
// No events are appended.
func (s *Service) CreateEnrollInvite(ctx context.Context, p Principal, proposalID, idempotencyKey string) (apigen.EnrollmentInvite, bool, error) {
	if err := authorizeSession(p); err != nil {
		return apigen.EnrollmentInvite{}, false, err
	}
	if err := facts.ValidateProposalID(proposalID); err != nil {
		return apigen.EnrollmentInvite{}, false, ErrInvalidParameter
	}
	if idempotencyKey != "" {
		if err := facts.ValidateIdempotencyKey(idempotencyKey); err != nil {
			return apigen.EnrollmentInvite{}, false, ErrInvalidParameter
		}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return apigen.EnrollmentInvite{}, false, fmt.Errorf("api: begin enroll invite: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, authz.PermissionPeopleInvite); err != nil {
		return apigen.EnrollmentInvite{}, false, err
	}
	if err := lockOrgHead(ctx, tx, p.Org); err != nil {
		return apigen.EnrollmentInvite{}, false, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	v, err := proposals.LoadVerified(ctx, tx, p.Org, proposalID)
	if err != nil {
		return apigen.EnrollmentInvite{}, false, mapProposalLoadError(err)
	}
	if v.Action.Action != "key.enroll" || v.Applied == nil {
		return apigen.EnrollmentInvite{}, false, ErrInvalidState
	}
	if p.PersonID != v.Action.PersonID && !slices.Contains(v.Admins, p.PersonID) {
		return apigen.EnrollmentInvite{}, false, ErrForbidden
	}

	q := queries.New(tx)
	personRow, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: p.Org, PersonID: v.Action.PersonID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return apigen.EnrollmentInvite{}, false, ErrChainInvalid
		}
		return apigen.EnrollmentInvite{}, false, fmt.Errorf("api: load enroll invite person: %w", err)
	}
	record, err := facts.LoadPersonRecord(ctx, tx, p.Org, v.Action.PersonID)
	if err != nil {
		switch {
		case errors.Is(err, facts.ErrNotFound):
			return apigen.EnrollmentInvite{}, false, ErrInvalidState
		case errors.Is(err, facts.ErrInvalid):
			return apigen.EnrollmentInvite{}, false, ErrChainInvalid
		default:
			return apigen.EnrollmentInvite{}, false, fmt.Errorf("api: load enroll invite person facts: %w", err)
		}
	}
	if err := checkPersonProjection(p.Org, personRow, record); err != nil {
		return apigen.EnrollmentInvite{}, false, ErrChainInvalid
	}
	if record.Link == nil {
		return apigen.EnrollmentInvite{}, false, ErrInvalidState
	}
	issued, err := enroll.MintInviteTx(ctx, tx, enroll.MintInviteRequest{
		Org:                 p.Org,
		PersonID:            v.Action.PersonID,
		ApprovedGitHubLogin: record.Link.GitHubLogin,
		ProposalID:          proposalID,
		Actor:               p.PersonID,
		Now:                 now,
		InviteTTL:           enroll.DefaultInviteTTL,
	})
	if err != nil {
		return apigen.EnrollmentInvite{}, false, mapMintInviteError(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return apigen.EnrollmentInvite{}, false, fmt.Errorf("api: commit enroll invite: %w", err)
	}
	return apigen.EnrollmentInvite{
		InviteId:  issued.InviteID,
		Url:       issued.URL,
		ExpiresAt: issued.ExpiresAt.UTC(),
		Person: apigen.PersonSummary{
			PersonId:    v.Action.PersonID,
			GithubLogin: record.Link.GitHubLogin,
		},
	}, true, nil
}
