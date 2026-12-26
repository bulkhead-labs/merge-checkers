// Package authz defines the fixed permission list, the built-in role table and
// the operation-to-permission registry for Merge Checkers (#231).
//
// The package is pure: it imports only the standard library and performs no
// I/O, clock reads, randomness or goroutines. The API, MCP and future backtest
// and settings surfaces all classify an operation with this registry and
// enforce it through one shared check (api.Service.RequirePermission).
package authz

import (
	"fmt"
	"slices"
)

// Permission is one capability a role may grant. The list is fixed in code and
// changes only through a reviewed PR (and, once custom roles exist, never
// through org configuration). Each new product feature adds its own permission.
type Permission string

const (
	// PermissionGateRead allows gate reads: PRs, decisions, holds, policy,
	// proposals, people, keys and doctor.
	PermissionGateRead Permission = "gate.read"
	// PermissionCodeRead allows reading PR diffs and file content.
	PermissionCodeRead Permission = "code.read"
	// PermissionAuditRead allows reading the event log and live stream.
	PermissionAuditRead Permission = "audit.read"
	// PermissionReleaseRequest allows opening a release request (not signing it).
	PermissionReleaseRequest Permission = "release.request"
	// PermissionPolicyPropose allows proposing policy changes.
	PermissionPolicyPropose Permission = "policy.propose"
	// PermissionSettingsPropose allows proposing org settings changes: model
	// hosts, backtest limits and retention (#200).
	PermissionSettingsPropose Permission = "settings.propose"
	// PermissionPeoplePropose allows proposing adding, removing or re-roling
	// people and key changes for others.
	PermissionPeoplePropose Permission = "people.propose"
	// PermissionPeopleInvite allows creating the one-time enrollment link after
	// a key.enroll proposal is approved.
	PermissionPeopleInvite Permission = "people.invite"
	// PermissionBacktestRead allows seeing backtest runs and results.
	PermissionBacktestRead Permission = "backtest.read"
	// PermissionBacktestRun allows starting, confirming spending and cancelling
	// backtests.
	PermissionBacktestRun Permission = "backtest.run"

	// PermissionNone marks an operation that is not role-gated: public
	// sign-in and enrollment (protected by passkeys or one-time invite tokens),
	// self-service session/key operations, or key-signed approvals whose
	// authority comes from the policy key lists rather than a role. It is
	// deliberately not one of the ten fixed permissions and is never granted to
	// a role.
	PermissionNone Permission = ""
)

// allPermissions is the fixed, ordered permission list. AllPermissions returns
// a copy.
var allPermissions = []Permission{
	PermissionGateRead,
	PermissionCodeRead,
	PermissionAuditRead,
	PermissionReleaseRequest,
	PermissionPolicyPropose,
	PermissionSettingsPropose,
	PermissionPeoplePropose,
	PermissionPeopleInvite,
	PermissionBacktestRead,
	PermissionBacktestRun,
}

// AllPermissions returns the ten fixed permissions in documentation order.
func AllPermissions() []Permission {
	return append([]Permission(nil), allPermissions...)
}

// Valid reports whether p is one of the ten fixed permissions. The zero value
// (PermissionNone) is not valid.
func (p Permission) Valid() bool {
	return slices.Contains(allPermissions, p)
}

// String returns the permission name.
func (p Permission) String() string { return string(p) }

// ParsePermission parses a stored or role-table permission name. Unknown values
// fail closed with an error.
func ParsePermission(raw string) (Permission, error) {
	p := Permission(raw)
	if !p.Valid() {
		return "", fmt.Errorf("authz: unknown permission %q", raw)
	}
	return p, nil
}
