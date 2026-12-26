package policydiff

import (
	"errors"
	"fmt"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// Classify labels one signed proposal action against its base policy.
//
// The signed action's base_policy_hash must match base, so a caller cannot
// classify against the wrong base. A policy.change also requires next to hash
// to the signed policy_hash and is classified with Compare. A person.add is
// loosening only when it grants the admin role while governance.admins is
// omitted/empty, because only then does the role itself add an effective admin;
// a member-only add and an admin grant with an explicit admin list are neutral
// (the explicit admin quorum does not change). key.revoke and key.enroll are
// tightening (a stolen key revokes at once and a new key waits out the
// enrollment delay, per #198).
//
// Waits follows the #195 plan: only a loosening while the base policy gates at
// least one repository waits for the change delay. First setup (no gated repo)
// never waits because no PR can pass the gate yet.
func Classify(base engine.Policy, a engine.ProposalAction, next *engine.Policy) (Result, error) {
	baseHash := engine.HashPolicy(base)
	if baseHash == "" {
		return Result{}, errors.New("policydiff: base policy cannot be hashed")
	}
	if a.BasePolicyHash == "" || a.BasePolicyHash != baseHash {
		return Result{}, errors.New("policydiff: base_policy_hash does not match the base policy")
	}
	switch a.Action {
	case "policy.change":
		if next == nil {
			return Result{}, errors.New("policydiff: policy.change requires the proposed policy")
		}
		hash := engine.HashPolicy(*next)
		if hash == "" {
			return Result{}, errors.New("policydiff: proposed policy cannot be hashed")
		}
		if a.PolicyHash == "" || a.PolicyHash != hash {
			return Result{}, errors.New("policydiff: policy.hash does not match the proposed policy")
		}
		diff := Compare(base, *next)
		return Result{
			Effect: diff.Effect,
			Egress: diff.Egress,
			Waits:  diff.Effect == EffectLoosening && len(base.Repos) > 0,
		}, nil
	case "person.add":
		if len(a.Roles) == 0 {
			return Result{}, errors.New("policydiff: person.add has no roles")
		}
		seen := map[string]bool{}
		hasAdmin := false
		for _, role := range a.Roles {
			if role != "admin" && role != "member" {
				return Result{}, fmt.Errorf("policydiff: person.add has unknown role %q", role)
			}
			if seen[role] {
				return Result{}, fmt.Errorf("policydiff: person.add has duplicate role %q", role)
			}
			seen[role] = true
			if role == "admin" {
				hasAdmin = true
			}
		}
		explicitAdmins := base.Governance != nil && len(base.Governance.Admins) > 0
		eff := EffectNeutral
		if hasAdmin && !explicitAdmins {
			eff = EffectLoosening
		}
		return Result{
			Effect: eff,
			Egress: false,
			Waits:  eff == EffectLoosening && len(base.Repos) > 0,
		}, nil
	case "key.revoke", "key.enroll":
		return Result{Effect: EffectTightening, Egress: false, Waits: false}, nil
	default:
		return Result{}, fmt.Errorf("policydiff: unknown proposal action %q", a.Action)
	}
}
