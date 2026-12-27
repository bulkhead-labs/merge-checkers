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
// and open enrollment invite expiry. Every person projection row, roster
// fact and applied person.add proposal is cross-checked inside one
// REPEATABLE READ, READ ONLY transaction; applied person.add proposals are
// loaded and verified once per request through
// proposals.ApprovedPersonAddLogins with a shared roster history. Any
// missing, mismatched or tampered fact or projection fails closed with
// ErrChainInvalid and no partial list. Invite tokens, URLs and hashes are
// never read or returned, and key counts stay out of this operation.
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

	history, err := facts.LoadRosterHistory(ctx, tx, p.Org)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) {
			return apigen.PersonList{}, ErrChainInvalid
		}
		return apigen.PersonList{}, fmt.Errorf("api: load roster: %w", err)
	}
	roster, err := history.At(0)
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

	type personState struct {
		row    queries.Person
		rp     facts.RosterPerson
		record facts.PersonRecord
	}
	states := make([]personState, 0, len(rows))
	waiting := make(map[string]bool)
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
		states = append(states, personState{row: row, rp: rp, record: record})
		if record.Link == nil {
			waiting[row.PersonID] = true
		}
	}

	approvedLogins := map[string]proposals.AppliedPersonAddLogin{}
	if len(waiting) > 0 {
		approvedLogins, err = proposals.ApprovedPersonAddLogins(ctx, tx, p.Org, history, waiting)
		if err != nil {
			if errors.Is(err, facts.ErrInvalid) {
				return apigen.PersonList{}, ErrChainInvalid
			}
			return apigen.PersonList{}, fmt.Errorf("api: load approved logins: %w", err)
		}
	}

	items := make([]apigen.PersonEntry, 0, len(states))
	for _, st := range states {
		roles := st.rp.EffectiveRoles()
		if roles == nil {
			roles = []string{}
		}
		entry := apigen.PersonEntry{
			PersonId:   st.row.PersonID,
			Roles:      roles,
			AddedAt:    st.rp.AddedAt.UTC(),
			LinkStatus: apigen.AwaitingLink,
		}
		if st.record.Link != nil {
			entry.GithubLogin = st.record.Link.GitHubLogin
			id := st.record.Link.GitHubID
			entry.GithubId = &id
			at := st.record.LinkAt.UTC()
			entry.LinkedAt = &at
			entry.LinkStatus = apigen.Linked
		} else if approved, ok := approvedLogins[st.row.PersonID]; ok {
			entry.GithubLogin = approved.Login
			pid := approved.ProposalID
			entry.AddedByProposalId = &pid
		} else {
			entry.GithubLogin = ""
		}
		if expiresAt, ok := openInvites[st.row.PersonID]; ok {
			at := expiresAt.UTC()
			entry.OpenInviteExpiresAt = &at
		}
		items = append(items, entry)
	}
	return apigen.PersonList{Items: items}, nil
}
