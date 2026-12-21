package proposals

import (
	"context"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// loadPersonRoles loads every person.added fact for org from the event log,
// independent of the persons projection so projectors and replay work on
// facts alone.
func loadPersonRoles(ctx context.Context, tx pgx.Tx, org string) (map[string][]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT body FROM public.events
		WHERE org_id = $1 AND type = $2
		ORDER BY seq ASC`, org, facts.TypePersonAdded)
	if err != nil {
		return nil, fmt.Errorf("proposals: load person.added facts: %w", err)
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			return nil, fmt.Errorf("proposals: scan person.added fact: %w", err)
		}
		p, err := facts.DecodePersonAdded(body)
		if err != nil {
			return nil, fmt.Errorf("%w: person.added payload: %v", facts.ErrInvalid, err)
		}
		if _, dup := out[p.PersonID]; dup {
			return nil, fmt.Errorf("%w: duplicate person.added for %s", facts.ErrInvalid, p.PersonID)
		}
		out[p.PersonID] = append([]string(nil), p.Roles...)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("proposals: read person.added facts: %w", err)
	}
	return out, nil
}

func hasRole(roles []string, role string) bool {
	return slices.Contains(roles, role)
}

// EffectiveAdmins returns the sorted effective admin person ids and the
// required admin quorum from policy: governance.admins when set (each must
// hold the admin role), otherwise every person with the admin role. A
// governance.admin_quorum of nil/0 means all effective admins.
func EffectiveAdmins(ctx context.Context, tx pgx.Tx, org string, policy engine.Policy) ([]string, int, error) {
	persons, err := loadPersonRoles(ctx, tx, org)
	if err != nil {
		return nil, 0, err
	}
	var admins []string
	if policy.Governance != nil && len(policy.Governance.Admins) > 0 {
		for _, id := range policy.Governance.Admins {
			roles, ok := persons[id]
			if !ok || !hasRole(roles, facts.RoleAdmin) {
				return nil, 0, fmt.Errorf("%w: governance admin %s is not an admin person", facts.ErrInvalid, id)
			}
			admins = append(admins, id)
		}
		slices.Sort(admins)
	} else {
		for id, roles := range persons {
			if hasRole(roles, facts.RoleAdmin) {
				admins = append(admins, id)
			}
		}
		slices.Sort(admins)
	}
	quorum := len(admins)
	if policy.Governance != nil && policy.Governance.AdminQuorum != nil && *policy.Governance.AdminQuorum > 0 {
		quorum = *policy.Governance.AdminQuorum
	}
	if len(admins) == 0 || quorum < 1 || quorum > len(admins) {
		return nil, 0, fmt.Errorf("%w: admin quorum cannot be met", facts.ErrInvalid)
	}
	return admins, quorum, nil
}
