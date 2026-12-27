package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// ListPeople returns the org's people with roles, verified GitHub link state
// and open enrollment invite expiry. Every person projection row and roster
// fact is cross-checked inside one REPEATABLE READ, READ ONLY transaction; a
// waiting person's approved login and adding proposal are re-verified through
// proposals.ApprovedLoginProposal. Any missing, mismatched or tampered fact or
// projection fails closed with ErrChainInvalid and no partial list. Invite
// tokens, URLs and hashes are never read or returned, and key counts stay out
// of this operation.
func (s *Service) ListPeople(ctx context.Context, p Principal) (apigen.PersonList, error) {
	if err := authorize(p, authz.PermissionGateRead); err != nil {
		return apigen.PersonList{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.PersonList{}, fmt.Errorf("api: begin people read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, authz.PermissionGateRead); err != nil {
		return apigen.PersonList{}, err
	}

	roster, err := facts.LoadRoster(ctx, tx, p.Org, 0)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) {
			return apigen.PersonList{}, ErrChainInvalid
		}
		return apigen.PersonList{}, fmt.Errorf("api: load roster: %w", err)
	}
	q := queries.New(tx)
	rows, err := q.ListPersonsByOrg(ctx, p.Org)
	if err != nil {
		return apigen.PersonList{}, fmt.Errorf("api: list people: %w", err)
	}
	invites, err := q.ListOpenEnrollInviteExpiriesByOrg(ctx, queries.ListOpenEnrollInviteExpiriesByOrgParams{
		OrgID:     p.Org,
		ExpiresAt: s.now().UTC(),
	})
	if err != nil {
		return apigen.PersonList{}, fmt.Errorf("api: list open enrollment invites: %w", err)
	}
	openInvites := make(map[string]time.Time, len(invites))
	for _, inv := range invites {
		openInvites[inv.PersonID] = inv.ExpiresAt.UTC()
	}

	items := make([]apigen.PersonEntry, 0, len(rows))
	for _, row := range rows {
		if row.OrgID != p.Org {
			return apigen.PersonList{}, ErrChainInvalid
		}
		rp, ok := roster.People[row.PersonID]
		if !ok {
			return apigen.PersonList{}, ErrChainInvalid
		}
		record, err := facts.LoadPersonRecord(ctx, tx, p.Org, row.PersonID)
		if err != nil {
			if errors.Is(err, facts.ErrNotFound) || errors.Is(err, facts.ErrInvalid) {
				return apigen.PersonList{}, ErrChainInvalid
			}
			return apigen.PersonList{}, fmt.Errorf("api: load person facts: %w", err)
		}
		if err := checkPersonProjection(p.Org, row, record); err != nil {
			return apigen.PersonList{}, ErrChainInvalid
		}
		if rp.Removed {
			continue
		}

		roles := rp.EffectiveRoles()
		if roles == nil {
			roles = []string{}
		}
		entry := apigen.PersonEntry{
			PersonId:   row.PersonID,
			Roles:      roles,
			AddedAt:    rp.AddedAt.UTC(),
			LinkStatus: apigen.AwaitingLink,
		}
		if record.Link != nil {
			entry.GithubLogin = record.Link.GitHubLogin
			id := record.Link.GitHubID
			entry.GithubId = &id
			at := record.LinkAt.UTC()
			entry.LinkedAt = &at
			entry.LinkStatus = apigen.Linked
		} else {
			login, proposalID, err := proposals.ApprovedLoginProposal(ctx, tx, p.Org, row.PersonID)
			switch {
			case err == nil:
				entry.GithubLogin = login
				pid := proposalID
				entry.AddedByProposalId = &pid
			case errors.Is(err, facts.ErrNotFound):
				entry.GithubLogin = ""
			case errors.Is(err, facts.ErrInvalid):
				return apigen.PersonList{}, ErrChainInvalid
			default:
				return apigen.PersonList{}, fmt.Errorf("api: load approved login: %w", err)
			}
		}
		if expiresAt, ok := openInvites[row.PersonID]; ok {
			at := expiresAt.UTC()
			entry.OpenInviteExpiresAt = &at
		}
		items = append(items, entry)
	}
	return apigen.PersonList{Items: items}, nil
}
