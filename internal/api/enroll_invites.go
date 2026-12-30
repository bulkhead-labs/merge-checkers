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

func mapEnrollError(err error) error {
	switch {
	case errors.Is(err, enroll.ErrInvalidParameter):
		return ErrInvalidParameter
	case errors.Is(err, enroll.ErrUnauthenticated):
		return ErrUnauthenticated
	case errors.Is(err, enroll.ErrSyncedPasskeyNotAllowed):
		return ErrSyncedKeyNotAllowed
	case errors.Is(err, enroll.ErrKeyModelNotAllowed):
		return ErrKeyModelNotAllowed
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
		return fmt.Errorf("api: enrollment: %w", err)
	}
}

// CreateEnrollInvite mints one one-time enrollment invite for a verified,
// applied proposal. It is session-only. For an applied key.enroll proposal the
// caller must be the target person or an effective admin of the proposal's
// base policy; the login is the linked login, or for an unlinked person the
// login approved by their applied person.add. For an applied person.add
// proposal with first_key (one approval round) the caller must be an
// effective admin, the current policy must still use one round, the person must
// never have enrolled a key (including revoked ones), and the login is the
// signed login (or the linked login when already linked). One proposal
// authorizes exactly one invite (enforced by the unique proposal binding and
// org head lock). The optional Idempotency-Key is validated but not replayed:
// the invite URL is shown once and only its token hash is stored, so a repeat
// is invalid_state. No events are appended.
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
	if v.Applied == nil {
		return apigen.EnrollmentInvite{}, false, ErrInvalidState
	}
	admin := slices.Contains(v.Admins, p.PersonID)
	var targetPersonID string
	switch v.Action.Action {
	case "key.enroll":
		if p.PersonID != v.Action.PersonID {
			if !admin {
				return apigen.EnrollmentInvite{}, false, ErrForbidden
			}
			current, aerr := currentEffectiveAdmins(ctx, tx, p.Org)
			if aerr != nil {
				return apigen.EnrollmentInvite{}, false, aerr
			}
			if !slices.Contains(current, p.PersonID) {
				return apigen.EnrollmentInvite{}, false, ErrForbidden
			}
		}
		targetPersonID = v.Action.PersonID
	case "person.add":
		if !v.Action.FirstKey || v.Applied.Applied.PersonID == "" {
			return apigen.EnrollmentInvite{}, false, ErrInvalidState
		}
		if !admin {
			return apigen.EnrollmentInvite{}, false, ErrForbidden
		}
		current, aerr := currentEffectiveAdmins(ctx, tx, p.Org)
		if aerr != nil {
			return apigen.EnrollmentInvite{}, false, aerr
		}
		if !slices.Contains(current, p.PersonID) {
			return apigen.EnrollmentInvite{}, false, ErrForbidden
		}
		targetPersonID = v.Applied.Applied.PersonID
	default:
		return apigen.EnrollmentInvite{}, false, ErrInvalidState
	}

	q := queries.New(tx)
	personRow, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: p.Org, PersonID: targetPersonID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return apigen.EnrollmentInvite{}, false, ErrChainInvalid
		}
		return apigen.EnrollmentInvite{}, false, fmt.Errorf("api: load enroll invite person: %w", err)
	}
	record, err := facts.LoadPersonRecord(ctx, tx, p.Org, targetPersonID)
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

	var login string
	switch {
	case record.Link != nil:
		login = record.Link.GitHubLogin
	case v.Action.Action == "person.add":
		login = v.Action.GitHubLogin
	case v.Action.Action == "key.enroll":
		login, err = proposals.ApprovedLogin(ctx, tx, p.Org, targetPersonID)
		if err != nil {
			switch {
			case errors.Is(err, facts.ErrNotFound):
				return apigen.EnrollmentInvite{}, false, ErrInvalidState
			case errors.Is(err, facts.ErrInvalid):
				return apigen.EnrollmentInvite{}, false, ErrChainInvalid
			default:
				return apigen.EnrollmentInvite{}, false, fmt.Errorf("api: load approved login: %w", err)
			}
		}
	}
	if err := facts.ValidateGitHubLogin(login); err != nil {
		return apigen.EnrollmentInvite{}, false, ErrChainInvalid
	}
	if v.Action.Action == "person.add" {
		policy, _, perr := facts.LatestPolicy(ctx, tx, p.Org)
		if perr != nil {
			switch {
			case errors.Is(perr, facts.ErrNotFound):
				return apigen.EnrollmentInvite{}, false, ErrInvalidState
			case errors.Is(perr, facts.ErrInvalid):
				return apigen.EnrollmentInvite{}, false, ErrChainInvalid
			default:
				return apigen.EnrollmentInvite{}, false, fmt.Errorf("api: load current policy for invite: %w", perr)
			}
		}
		if policy.AddRounds() != 1 {
			return apigen.EnrollmentInvite{}, false, ErrInvalidState
		}
		hasCredential, cerr := q.PersonHasCredential(ctx, queries.PersonHasCredentialParams{
			OrgID: p.Org, PersonID: targetPersonID,
		})
		if cerr != nil {
			return apigen.EnrollmentInvite{}, false, fmt.Errorf("api: check person credentials: %w", cerr)
		}
		if hasCredential {
			return apigen.EnrollmentInvite{}, false, ErrInvalidState
		}
	}

	issued, err := enroll.MintInviteTx(ctx, tx, enroll.MintInviteRequest{
		Org:                 p.Org,
		PersonID:            targetPersonID,
		ApprovedGitHubLogin: login,
		ProposalID:          proposalID,
		Actor:               p.PersonID,
		Now:                 now,
		InviteTTL:           enroll.DefaultInviteTTL,
	})
	if err != nil {
		return apigen.EnrollmentInvite{}, false, mapEnrollError(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return apigen.EnrollmentInvite{}, false, fmt.Errorf("api: commit enroll invite: %w", err)
	}
	return apigen.EnrollmentInvite{
		InviteId:  issued.InviteID,
		Url:       issued.URL,
		ExpiresAt: issued.ExpiresAt.UTC(),
		Person: apigen.PersonSummary{
			PersonId:    targetPersonID,
			GithubLogin: login,
		},
	}, true, nil
}

// currentEffectiveAdmins resolves the current policy's effective admins so a
// former admin cannot mint an invite from a stale base-policy right.
func currentEffectiveAdmins(ctx context.Context, tx pgx.Tx, org string) ([]string, error) {
	policy, _, err := facts.LatestPolicy(ctx, tx, org)
	if err != nil {
		switch {
		case errors.Is(err, facts.ErrNotFound):
			return nil, ErrInvalidState
		case errors.Is(err, facts.ErrInvalid):
			return nil, ErrChainInvalid
		default:
			return nil, fmt.Errorf("api: load current policy for invite: %w", err)
		}
	}
	admins, _, err := proposals.EffectiveAdmins(ctx, tx, org, policy, 0)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, proposals.ErrInvalidAdmins) {
			return nil, ErrChainInvalid
		}
		return nil, fmt.Errorf("api: resolve current effective admins: %w", err)
	}
	return admins, nil
}
