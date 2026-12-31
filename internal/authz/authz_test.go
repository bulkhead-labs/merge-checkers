package authz

import (
	"reflect"
	"slices"
	"testing"
)

// TestS_231_1_FixedPermissionListAndRegistry pins the ten fixed permissions,
// the operation/action/tool registry invariants, and that every fixed
// permission guards something.
func TestS_231_1_FixedPermissionListAndRegistry(t *testing.T) {
	wantPerms := []Permission{
		"gate.read",
		"code.read",
		"audit.read",
		"release.request",
		"policy.propose",
		"settings.propose",
		"people.propose",
		"people.invite",
		"backtest.read",
		"backtest.run",
	}
	if got := AllPermissions(); !reflect.DeepEqual(got, wantPerms) {
		t.Fatalf("AllPermissions() = %v, want %v", got, wantPerms)
	}
	// AllPermissions returns a copy.
	got := AllPermissions()
	got[0] = "tampered"
	if Active := AllPermissions(); Active[0] != PermissionGateRead {
		t.Fatal("AllPermissions returned the package slice")
	}
	for _, perm := range wantPerms {
		if !perm.Valid() {
			t.Errorf("permission %q is not valid", perm)
		}
		parsed, err := ParsePermission(string(perm))
		if err != nil || parsed != perm {
			t.Errorf("ParsePermission(%q) = %q, %v", perm, parsed, err)
		}
	}
	for _, bad := range []string{"", "admin", "gate.write", "GATE.READ", "alerts.manage"} {
		if Permission(bad).Valid() {
			t.Errorf("Permission(%q).Valid() = true, want false", bad)
		}
		if _, err := ParsePermission(bad); err == nil {
			t.Errorf("ParsePermission(%q) accepted unknown permission", bad)
		}
	}
	if PermissionNone.Valid() {
		t.Error("PermissionNone must not be a valid fixed permission")
	}
	if err := ValidateRegistry(); err != nil {
		t.Fatalf("ValidateRegistry: %v", err)
	}

	// Every permission guards at least one operation, proposal action or MCP
	// tool; this loop repeats ValidateRegistry's guarantee explicitly so a
	// future edit that adds a permission without a guard fails here.
	guarded := map[Permission]bool{}
	for _, perm := range operationPermissions {
		if perm != PermissionNone {
			guarded[perm] = true
		}
	}
	for _, perm := range mcpToolPermissions {
		guarded[perm] = true
	}
	for _, perm := range proposalActionPermissions {
		guarded[perm] = true
	}
	for _, perm := range wantPerms {
		if !guarded[perm] {
			t.Errorf("permission %q guards nothing", perm)
		}
	}

	// Every registered permission is valid or explicitly PermissionNone.
	for id, perm := range operationPermissions {
		if perm != PermissionNone && !perm.Valid() {
			t.Errorf("operation %q has invalid permission %q", id, perm)
		}
	}
	for name, perm := range mcpToolPermissions {
		if !perm.Valid() {
			t.Errorf("MCP tool %q has invalid permission %q", name, perm)
		}
	}
	for action, perm := range proposalActionPermissions {
		if !perm.Valid() {
			t.Errorf("proposal action %q has invalid permission %q", action, perm)
		}
	}

	// The unpermissioned API operations are exactly the public sign-in and
	// enrollment operations, self-service session operations and key-signed
	// approvals. Anything else must have a real permission.
	wantNone := []string{
		"beginSignIn", "finishSignIn", "getSetupStatus",
		"beginEnrollGitHubLink", "finishEnrollGitHubLink", "inspectEnrollInvite", "redeemEnrollInvite", "finishEnroll",
		"getSession", "endSession",
		"approveReleaseRequest", "approveProposal",
		"confirmAddKey", "finishAddKey", "finishDeny", "finishRejectProposal",
	}
	var gotNone []string
	for id, perm := range operationPermissions {
		if perm == PermissionNone {
			gotNone = append(gotNone, id)
		}
	}
	slices.Sort(gotNone)
	slices.Sort(wantNone)
	if !reflect.DeepEqual(gotNone, wantNone) {
		t.Errorf("unpermissioned operations = %v, want %v", gotNone, wantNone)
	}

	// Spot-check the operation registry mapping.
	wantOps := map[string]Permission{
		"streamEvents":         PermissionAuditRead,
		"listPRs":              PermissionGateRead,
		"getPR":                PermissionGateRead,
		"getPRContent":         PermissionCodeRead,
		"getDecision":          PermissionGateRead,
		"getPolicy":            PermissionGateRead,
		"explainHold":          PermissionGateRead,
		"runDoctor":            PermissionGateRead,
		"listKeys":             PermissionGateRead,
		"listPeople":           PermissionGateRead,
		"getReleaseRequest":    PermissionGateRead,
		"listProposals":        PermissionGateRead,
		"getProposal":          PermissionGateRead,
		"getProposalPolicy":    PermissionGateRead,
		"beginDeny":            PermissionGateRead,
		"beginRejectProposal":  PermissionGateRead,
		"createReleaseRequest": PermissionReleaseRequest,
		"createProposal":       PermissionPolicyPropose,
		"revokeKey":            PermissionPeoplePropose,
		"beginAddKey":          PermissionPeoplePropose,
		"createEnrollInvite":   PermissionPeopleInvite,
		"createBacktest":       PermissionBacktestRun,
		"listBacktests":        PermissionBacktestRead,
		"getBacktest":          PermissionBacktestRead,
		"listBacktestCases":    PermissionBacktestRead,
		"getBacktestCase":      PermissionBacktestRead,
		"confirmBacktest":      PermissionBacktestRun,
		"cancelBacktest":       PermissionBacktestRun,
	}
	for id, want := range wantOps {
		got, ok := OperationPermission(id)
		if !ok || got != want {
			t.Errorf("OperationPermission(%q) = %q, %v; want %q", id, got, ok, want)
		}
	}
	for _, id := range []string{"", "unknownOperation", "list_prs"} {
		if _, ok := OperationPermission(id); ok {
			t.Errorf("OperationPermission(%q) found, want missing", id)
		}
	}

	// MCP tools map to the same permission as their API operation.
	wantTools := map[string]Permission{
		"list_prs":       PermissionGateRead,
		"get_decision":   PermissionGateRead,
		"explain_hold":   PermissionGateRead,
		"run_doctor":     PermissionGateRead,
		"list_events":    PermissionAuditRead,
		"get_policy":     PermissionGateRead,
		"propose_change": PermissionPolicyPropose,
	}
	if len(mcpToolPermissions) != len(wantTools) {
		t.Errorf("MCP tool permissions = %d, want %d", len(mcpToolPermissions), len(wantTools))
	}
	for name, want := range wantTools {
		got, ok := MCPToolPermission(name)
		if !ok || got != want {
			t.Errorf("MCPToolPermission(%q) = %q, %v; want %q", name, got, ok, want)
		}
	}

	// Proposal actions choose their permission from the action type.
	wantActions := map[string]Permission{
		"policy.change":   PermissionPolicyPropose,
		"settings.change": PermissionSettingsPropose,
		"person.add":      PermissionPeoplePropose,
		"key.enroll":      PermissionPeoplePropose,
		"key.revoke":      PermissionPeoplePropose,
	}
	for action, want := range wantActions {
		if got := ProposalActionPermission(action); got != want {
			t.Errorf("ProposalActionPermission(%q) = %q, want %q", action, got, want)
		}
		if got, ok := LookupProposalActionPermission(action); !ok || got != want {
			t.Errorf("LookupProposalActionPermission(%q) = %q, %v; want %q", action, got, ok, want)
		}
	}
	if got := ProposalActionPermission("unknown.action"); got != PermissionPolicyPropose {
		t.Errorf("ProposalActionPermission(unknown) = %q, want policy.propose default", got)
	}
	if _, ok := LookupProposalActionPermission("unknown.action"); ok {
		t.Error("LookupProposalActionPermission accepted an unknown action")
	}
}

// TestS_231_1_BuiltInRoleTableGolden pins the seven built-in roles and the
// exact permission for every role x permission cell from the #231 plan.
func TestS_231_1_BuiltInRoleTableGolden(t *testing.T) {
	wantIDs := []Role{
		RoleAdmin, RoleMaintainer, RoleMember, RoleHostManager,
		RolePeopleManager, RoleBacktestRunner, RoleViewer,
	}
	roles := BuiltInRoles()
	if len(roles) != len(wantIDs) {
		t.Fatalf("BuiltInRoles() = %d roles, want %d", len(roles), len(wantIDs))
	}
	for i, role := range roles {
		if role.ID != wantIDs[i] {
			t.Errorf("BuiltInRoles()[%d].ID = %q, want %q", i, role.ID, wantIDs[i])
		}
		if role.Name == "" || role.Description == "" {
			t.Errorf("role %q missing name/description", role.ID)
		}
	}
	// Each row is [gate, code, audit, release, policy, settings, people,
	// invite, backtest.read, backtest.run].
	grid := map[Role][10]bool{
		RoleAdmin:          {true, true, true, true, true, true, true, true, true, true},
		RoleMaintainer:     {true, true, true, true, true, true, false, false, true, true},
		RoleMember:         {true, true, true, true, true, false, true, false, true, false},
		RoleHostManager:    {true, false, false, false, false, true, false, false, true, false},
		RolePeopleManager:  {true, false, false, false, false, false, true, true, false, false},
		RoleBacktestRunner: {true, true, false, false, false, false, false, false, true, true},
		RoleViewer:         {true, true, true, false, false, false, false, false, true, false},
	}
	perms := AllPermissions()
	for _, role := range roles {
		row := grid[role.ID]
		var want []Permission
		for i, perm := range perms {
			if row[i] {
				want = append(want, perm)
			}
			if got := RolesAllow([]string{string(role.ID)}, perm); got != row[i] {
				t.Errorf("RolesAllow([%s], %s) = %v, want %v", role.ID, perm, got, row[i])
			}
		}
		if !slices.Equal(role.Permissions, want) {
			t.Errorf("role %s permissions = %v, want %v", role.ID, role.Permissions, want)
		}
		got, err := RolePermissions(string(role.ID))
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("RolePermissions(%s) = %v, %v; want %v", role.ID, got, err, want)
		}
		wantGov := role.ID == RoleAdmin
		if role.GovernanceAdmin != wantGov {
			t.Errorf("role %s GovernanceAdmin = %v, want %v", role.ID, role.GovernanceAdmin, wantGov)
		}
		if got := CanBeGovernanceAdmin([]string{string(role.ID)}); got != wantGov {
			t.Errorf("CanBeGovernanceAdmin([%s]) = %v, want %v", role.ID, got, wantGov)
		}
	}
	// Roles add up; unknown/empty fail closed.
	if !RolesAllow([]string{string(RoleViewer), string(RoleBacktestRunner)}, PermissionBacktestRun) {
		t.Error("Viewer + Backtest runner should grant backtest.run")
	}
	if RolesAllow([]string{string(RoleViewer)}, PermissionBacktestRun) {
		t.Error("Viewer alone must not grant backtest.run")
	}
	union, err := PermissionsForRoles([]string{string(RoleHostManager), string(RolePeopleManager)})
	if err != nil {
		t.Fatalf("PermissionsForRoles union: %v", err)
	}
	wantUnion := []Permission{
		PermissionGateRead, PermissionSettingsPropose, PermissionPeoplePropose,
		PermissionPeopleInvite, PermissionBacktestRead,
	}
	if !slices.Equal(union, wantUnion) {
		t.Errorf("union = %v, want %v", union, wantUnion)
	}
	for _, bad := range [][]string{nil, {}, {"owner"}, {"admin", "owner"}, {"Admin"}} {
		if RolesAllow(bad, PermissionGateRead) {
			t.Errorf("RolesAllow(%v) = true, want fail closed", bad)
		}
		if _, err := PermissionsForRoles(bad); err == nil {
			t.Errorf("PermissionsForRoles(%v) succeeded, want error", bad)
		}
		if CanBeGovernanceAdmin(bad) {
			t.Errorf("CanBeGovernanceAdmin(%v) = true, want false", bad)
		}
	}
	if _, ok := LookupRole("owner"); ok {
		t.Error("LookupRole(owner) found an unknown role")
	}
	if IsBuiltInRole("owner") || IsBuiltInRole("") {
		t.Error("IsBuiltInRole accepted an unknown role")
	}
	if err := ValidateRole("viewer"); err != nil {
		t.Errorf("ValidateRole(viewer) = %v", err)
	}
	if err := ValidateRole("owner"); err == nil {
		t.Error("ValidateRole(owner) accepted an unknown role")
	}
	// BuiltInRoles returns copies.
	mutated := BuiltInRoles()
	mutated[0].Permissions[0] = "tampered"
	if BuiltInRoles()[0].Permissions[0] != PermissionGateRead {
		t.Error("BuiltInRoles returned the package role slice")
	}
}
