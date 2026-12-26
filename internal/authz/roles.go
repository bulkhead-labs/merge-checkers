package authz

import (
	"fmt"
	"slices"
)

// Role is a built-in role ID. The seven built-in roles are defined and
// validated here; #231 PR 1 does not yet enforce them for existing operations
// (roles present in the log today are admin and member, and both keep today's
// rights). Enforcement lands in #231 PR 3.
type Role string

const (
	RoleAdmin          Role = "admin"
	RoleMaintainer     Role = "maintainer"
	RoleMember         Role = "member"
	RoleHostManager    Role = "host_manager"
	RolePeopleManager  Role = "people_manager"
	RoleBacktestRunner Role = "backtest_runner"
	RoleViewer         Role = "viewer"
)

// BuiltInRole is one built-in role definition. Permissions is unique and in
// the fixed AllPermissions order. GovernanceAdmin reports whether a person
// with only this role may be listed as a governance admin (only Admin today).
type BuiltInRole struct {
	ID              Role
	Name            string
	Description     string
	Permissions     []Permission
	GovernanceAdmin bool
}

// builtInRoles is the golden built-in role table from the #231 plan. A unit
// test pins every cell so an upgrade cannot quietly widen access.
var builtInRoles = []BuiltInRole{
	{
		ID:          RoleAdmin,
		Name:        "Admin",
		Description: "Full access to the gate, its people, policy and settings; the only role that can be a governance admin.",
		Permissions: []Permission{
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
		},
		GovernanceAdmin: true,
	},
	{
		ID:          RoleMaintainer,
		Name:        "Maintainer",
		Description: "Reads, releases, policy and settings proposals, and backtest runs.",
		Permissions: []Permission{
			PermissionGateRead,
			PermissionCodeRead,
			PermissionAuditRead,
			PermissionReleaseRequest,
			PermissionPolicyPropose,
			PermissionSettingsPropose,
			PermissionBacktestRead,
			PermissionBacktestRun,
		},
	},
	{
		ID:          RoleMember,
		Name:        "Member",
		Description: "Reads the gate, code and audit log, and proposes releases, policy and people changes.",
		Permissions: []Permission{
			PermissionGateRead,
			PermissionCodeRead,
			PermissionAuditRead,
			PermissionReleaseRequest,
			PermissionPolicyPropose,
			PermissionPeoplePropose,
			PermissionBacktestRead,
		},
	},
	{
		ID:          RoleHostManager,
		Name:        "Host manager",
		Description: "Proposes model host, limit and retention settings, and reads gate status and backtests.",
		Permissions: []Permission{
			PermissionGateRead,
			PermissionSettingsPropose,
			PermissionBacktestRead,
		},
	},
	{
		ID:          RolePeopleManager,
		Name:        "People manager",
		Description: "Proposes people and role changes and creates enrollment invites after approval.",
		Permissions: []Permission{
			PermissionGateRead,
			PermissionPeoplePropose,
			PermissionPeopleInvite,
		},
	},
	{
		ID:          RoleBacktestRunner,
		Name:        "Backtest runner",
		Description: "Reads code and gate status and runs backtests.",
		Permissions: []Permission{
			PermissionGateRead,
			PermissionCodeRead,
			PermissionBacktestRead,
			PermissionBacktestRun,
		},
	},
	{
		ID:          RoleViewer,
		Name:        "Viewer",
		Description: "Read-only access to gate status, code, audit log and backtests.",
		Permissions: []Permission{
			PermissionGateRead,
			PermissionCodeRead,
			PermissionAuditRead,
			PermissionBacktestRead,
		},
	},
}

// BuiltInRoles returns deep copies of the seven built-in role definitions in
// documentation order.
func BuiltInRoles() []BuiltInRole {
	out := make([]BuiltInRole, len(builtInRoles))
	for i, r := range builtInRoles {
		out[i] = r
		out[i].Permissions = append([]Permission(nil), r.Permissions...)
	}
	return out
}

// LookupRole returns the built-in role with the given ID. Unknown roles fail
// closed.
func LookupRole(id string) (BuiltInRole, bool) {
	for _, r := range builtInRoles {
		if string(r.ID) == id {
			out := r
			out.Permissions = append([]Permission(nil), r.Permissions...)
			return out, true
		}
	}
	return BuiltInRole{}, false
}

// IsBuiltInRole reports whether id is one of the seven built-in role IDs.
func IsBuiltInRole(id string) bool {
	_, ok := LookupRole(id)
	return ok
}

// ValidateRole returns an error for an unknown role ID.
func ValidateRole(id string) error {
	if !IsBuiltInRole(id) {
		return fmt.Errorf("authz: unknown role %q", id)
	}
	return nil
}

// RolePermissions returns the sorted permissions granted by one built-in role.
// Unknown roles fail closed.
func RolePermissions(id string) ([]Permission, error) {
	role, ok := LookupRole(id)
	if !ok {
		return nil, fmt.Errorf("authz: unknown role %q", id)
	}
	return role.Permissions, nil
}

// PermissionsForRoles returns the union of the permissions granted by roles.
// Roles add up and there are no deny rules. An unknown or empty role fails
// closed with an error; a non-empty result is sorted.
func PermissionsForRoles(roles []string) ([]Permission, error) {
	if len(roles) == 0 {
		return nil, fmt.Errorf("authz: no roles")
	}
	seen := make(map[Permission]bool, len(allPermissions))
	for _, id := range roles {
		perms, err := RolePermissions(id)
		if err != nil {
			return nil, err
		}
		for _, perm := range perms {
			seen[perm] = true
		}
	}
	out := make([]Permission, 0, len(seen))
	for _, perm := range allPermissions {
		if seen[perm] {
			out = append(out, perm)
		}
	}
	return out, nil
}

// RolesAllow reports whether the union of roles includes perm. Unknown or
// empty roles fail closed (false); no role, permission or request can add a
// permission beyond the built-in table.
func RolesAllow(roles []string, perm Permission) bool {
	if !perm.Valid() {
		return false
	}
	perms, err := PermissionsForRoles(roles)
	if err != nil {
		return false
	}
	return slices.Contains(perms, perm)
}

// CanBeGovernanceAdmin reports whether one of roles may be a governance admin.
// Unknown or empty roles fail closed.
func CanBeGovernanceAdmin(roles []string) bool {
	if len(roles) == 0 {
		return false
	}
	ok := false
	for _, id := range roles {
		role, found := LookupRole(id)
		if !found {
			return false
		}
		if role.GovernanceAdmin {
			ok = true
		}
	}
	return ok
}
