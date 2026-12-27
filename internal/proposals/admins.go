package proposals

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// ErrInvalidAdmins means a policy's governance admin configuration does not
// resolve to existing verified admin people or cannot meet its quorum. It is
// wrapped together with facts.ErrInvalid so callers can distinguish an
// invalid policy (API invalid_state, apply precondition) from tampered facts
// (API chain_invalid).
var ErrInvalidAdmins = errors.New("proposals: governance admins do not resolve to admin people")

func invalidAdminsf(format string, args ...any) error {
	return fmt.Errorf("%w: %w: proposals: %s", facts.ErrInvalid, ErrInvalidAdmins, fmt.Sprintf(format, args...))
}

// EffectiveAdmins returns the sorted effective admin person ids and the
// required admin quorum from policy: governance.admins when set (each must
// hold the admin role), otherwise every person with the admin role. A
// governance.admin_quorum of nil/0 means all effective admins.
// facts.LoadRoster replays person.added, person.roles_set and person.removed
// facts at or before maxSeq (0 means all facts) and cross-checks the persons
// and person_access projection rows; any tampering fails closed with
// facts.ErrInvalid.
func EffectiveAdmins(ctx context.Context, tx pgx.Tx, org string, policy engine.Policy, maxSeq int64) ([]string, int, error) {
	return effectiveAdminsWith(ctx, tx, org, policy, maxSeq, facts.LoadRoster)
}

type rosterAtFunc func(ctx context.Context, tx pgx.Tx, org string, maxSeq int64) (facts.Roster, error)

func effectiveAdminsWith(ctx context.Context, tx pgx.Tx, org string, policy engine.Policy, maxSeq int64, rosterAt rosterAtFunc) ([]string, int, error) {
	roster, err := rosterAt(ctx, tx, org, maxSeq)
	if err != nil {
		return nil, 0, err
	}
	var admins []string
	if policy.Governance != nil && len(policy.Governance.Admins) > 0 {
		for _, id := range policy.Governance.Admins {
			person, ok := roster.People[id]
			if !ok || !person.HasRole(facts.RoleAdmin) {
				return nil, 0, invalidAdminsf("governance admin %s is not an admin person", id)
			}
			admins = append(admins, id)
		}
		slices.Sort(admins)
	} else {
		for id, person := range roster.People {
			if person.HasRole(facts.RoleAdmin) {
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
		return nil, 0, invalidAdminsf("admin quorum cannot be met")
	}
	return admins, quorum, nil
}
