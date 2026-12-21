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

func hasRole(roles []string, role string) bool {
	return slices.Contains(roles, role)
}

func invalidAdminsf(format string, args ...any) error {
	return fmt.Errorf("%w: %w: proposals: %s", facts.ErrInvalid, ErrInvalidAdmins, fmt.Sprintf(format, args...))
}

// EffectiveAdmins returns the sorted effective admin person ids and the
// required admin quorum from policy: governance.admins when set (each must
// hold the admin role), otherwise every person with the admin role. A
// governance.admin_quorum of nil/0 means all effective admins. Every
// person.added fact at or before maxSeq (0 means all facts) and the matching
// persons projection rows are verified; any tampering fails closed with
// facts.ErrInvalid.
func EffectiveAdmins(ctx context.Context, tx pgx.Tx, org string, policy engine.Policy, maxSeq int64) ([]string, int, error) {
	factsList, err := facts.LoadPersonAddedFacts(ctx, tx, org, maxSeq)
	if err != nil {
		return nil, 0, err
	}
	persons := make(map[string][]string, len(factsList))
	for _, f := range factsList {
		persons[f.PersonID] = f.Roles
	}
	var admins []string
	if policy.Governance != nil && len(policy.Governance.Admins) > 0 {
		for _, id := range policy.Governance.Admins {
			roles, ok := persons[id]
			if !ok || !hasRole(roles, facts.RoleAdmin) {
				return nil, 0, invalidAdminsf("governance admin %s is not an admin person", id)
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
		return nil, 0, invalidAdminsf("admin quorum cannot be met")
	}
	return admins, quorum, nil
}
