package api_test

import (
	"errors"
	"reflect"
	"sort"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// TestS_231_1_OperationTableHasRegisteredPermission ties every generated
// operation to the authz registry, checks every permission is valid (or
// pinned PermissionNone), and confirms the registry itself is internally
// consistent. The full HTTP credential matrix lives in
// internal/api/httpapi/s231_test.go.
func TestS_231_1_OperationTableHasRegisteredPermission(t *testing.T) {
	iface := reflect.TypeOf((*apigen.ServerInterface)(nil)).Elem()
	table := api.OperationScopes()
	if len(table) != iface.NumMethod() {
		t.Fatalf("operation table has %d entries, ServerInterface has %d methods", len(table), iface.NumMethod())
	}
	if err := authz.ValidateRegistry(); err != nil {
		t.Fatalf("authz.ValidateRegistry: %v", err)
	}
	unpermissioned := map[string]bool{}
	for i := 0; i < iface.NumMethod(); i++ {
		name := iface.Method(i).Name
		op, ok := table[name]
		if !ok {
			t.Errorf("ServerInterface.%s missing from operation table", name)
			continue
		}
		registered, ok := authz.OperationPermission(op.ID)
		if !ok {
			t.Errorf("operation %s (%s) is not registered in internal/authz", name, op.ID)
			continue
		}
		if op.Permission != registered {
			t.Errorf("operation %s Permission = %q, authz registry = %q", name, op.Permission, registered)
		}
		if op.Permission == authz.PermissionNone {
			unpermissioned[name] = true
			if op.AllowsBearer() {
				t.Errorf("bearer operation %s has no permission", name)
			}
		} else if !op.Permission.Valid() {
			t.Errorf("operation %s has invalid permission %q", name, op.Permission)
		}
		// The bearer scope table must agree with the permission's token scope.
		if op.AllowsBearer() {
			scope, ok := api.PermissionScope(op.Permission)
			if !ok || scope != op.BearerScope {
				t.Errorf("operation %s bearer scope = %q, permission %q scope = %q, %v", name, op.BearerScope, op.Permission, scope, ok)
			}
		}
	}
	// Every fixed permission appears on at least one operation, proposal
	// action or MCP tool (ValidateRegistry covers all three sources).
	guarded := map[authz.Permission]bool{}
	for _, id := range authz.OperationIDs() {
		if perm, ok := authz.OperationPermission(id); ok && perm != authz.PermissionNone {
			guarded[perm] = true
		}
	}
	for _, action := range authz.ProposalActionTypes() {
		guarded[authz.ProposalActionPermission(action)] = true
	}
	for _, tool := range authz.MCPToolNames() {
		if perm, ok := authz.MCPToolPermission(tool); ok {
			guarded[perm] = true
		}
	}
	for _, perm := range authz.AllPermissions() {
		if !guarded[perm] {
			t.Errorf("permission %q guards no operation, proposal action or MCP tool", perm)
		}
	}
	// Pin the unpermissioned operation set so a new operation cannot silently
	// skip permission registration.
	wantNone := []string{
		"ApproveProposal", "ApproveReleaseRequest", "BeginEnrollGitHubLink",
		"BeginSignIn", "ConfirmAddKey", "EndSession", "FinishAddKey", "FinishDeny", "FinishEnroll", "FinishEnrollGitHubLink", "FinishRejectProposal",
		"FinishSignIn", "GetSession", "GetSetupStatus", "InspectEnrollInvite",
		"RedeemEnrollInvite",
	}
	gotNone := make([]string, 0, len(unpermissioned))
	for name := range unpermissioned {
		gotNone = append(gotNone, name)
	}
	sort.Strings(gotNone)
	if !reflect.DeepEqual(gotNone, wantNone) {
		t.Errorf("unpermissioned operations = %v, want %v", gotNone, wantNone)
	}
}

// TestS_231_1_LegacySessionPermissionsFor200 pins the "How this fits #200"
// behavior until #231 PR 3: any signed-in person keeps today's read/propose/
// release.request rights, backtest.read is allowed for any signed-in person,
// and backtest.run/settings.propose require an effective admin of the current
// policy (governance.admins when set).
func TestS_231_1_LegacySessionPermissionsFor200(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{
			{Roles: []string{facts.RoleMember}, Login: "bob", GitHubID: 43},
			{Roles: []string{facts.RoleAdmin}, Login: "carol", GitHubID: 44},
		},
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				// carol is an admin person but not a governance admin.
				p.Governance = &engine.Governance{Admins: []string{e.admin.personID}, AdminQuorum: intPtrAPI(1)}
			})
		},
	})
	memberSession := env.sessionFor(env.extras[0])
	carolSession := env.sessionFor(env.extras[1])
	check := func(label string, p api.Principal, perm authz.Permission, wantErr error) {
		t.Helper()
		err := env.svc.RequirePermission(env.ctx, p, perm)
		if wantErr == nil && err != nil {
			t.Errorf("%s %s = %v, want nil", label, perm, err)
		}
		if wantErr != nil && !errors.Is(err, wantErr) {
			t.Errorf("%s %s = %v, want %v", label, perm, err, wantErr)
		}
	}
	// Existing operations keep today's rights for both roles.
	for _, perm := range []authz.Permission{
		authz.PermissionGateRead, authz.PermissionCodeRead, authz.PermissionAuditRead,
		authz.PermissionReleaseRequest, authz.PermissionPolicyPropose,
		authz.PermissionPeoplePropose, authz.PermissionPeopleInvite,
		authz.PermissionBacktestRead,
	} {
		check("admin", env.sessionP, perm, nil)
		check("member", memberSession, perm, nil)
	}
	// Effective admins can run backtests and propose settings until PR 3.
	for _, perm := range []authz.Permission{authz.PermissionBacktestRun, authz.PermissionSettingsPropose} {
		check("effective admin", env.sessionP, perm, nil)
		check("member", memberSession, perm, api.ErrForbidden)
		// An admin person outside governance.admins is not an effective admin.
		check("non-governance admin", carolSession, perm, api.ErrForbidden)
	}
	// Tokens never carry session-only settings/backtest permissions.
	_, readP := issueLongAndAuth(t, env.ctx, env.appPool, "acme", api.ScopeRead)
	_, proposeP := issueLongAndAuth(t, env.ctx, env.appPool, "acme", api.ScopePropose)
	for _, perm := range []authz.Permission{
		authz.PermissionPeopleInvite, authz.PermissionSettingsPropose,
		authz.PermissionBacktestRead, authz.PermissionBacktestRun,
	} {
		check("read bearer", readP, perm, api.ErrInsufficientScope)
		check("propose bearer", proposeP, perm, api.ErrInsufficientScope)
	}
}
