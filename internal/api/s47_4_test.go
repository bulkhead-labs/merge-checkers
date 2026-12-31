package api_test

import (
	"reflect"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

// TestS_47_4_CredentialTableRefusesScopedTokensOnPrivilegedOperations ties
// the generated ServerInterface to the declared credential table and asserts
// no scoped bearer token reaches release, approval, revocation, enrollment or
// session operations.
func TestS_47_4_CredentialTableRefusesScopedTokensOnPrivilegedOperations(t *testing.T) {
	iface := reflect.TypeOf((*apigen.ServerInterface)(nil)).Elem()
	table := api.OperationScopes()
	if len(table) != iface.NumMethod() {
		t.Fatalf("credential table has %d entries, ServerInterface has %d methods", len(table), iface.NumMethod())
	}
	wantBearer := map[string]api.Scope{
		"StreamEvents":         api.ScopeRead,
		"ListPRs":              api.ScopeRead,
		"GetPR":                api.ScopeRead,
		"GetPRContent":         api.ScopeRead,
		"GetDecision":          api.ScopeRead,
		"GetPolicy":            api.ScopeRead,
		"ExplainHold":          api.ScopeRead,
		"RunDoctor":            api.ScopeRead,
		"ListKeys":             api.ScopeRead,
		"ListPeople":           api.ScopeRead,
		"GetReleaseRequest":    api.ScopeRead,
		"ListProposals":        api.ScopeRead,
		"GetProposal":          api.ScopeRead,
		"GetProposalPolicy":    api.ScopeRead,
		"CreateReleaseRequest": api.ScopePropose,
		"CreateProposal":       api.ScopePropose,
	}
	wantFresh := map[string]bool{
		"ApproveReleaseRequest": true,
		"ApproveProposal":       true,
		"ConfirmAddKey":         true,
		"FinishDeny":            true,
		"FinishRejectProposal":  true,
	}
	for i := 0; i < iface.NumMethod(); i++ {
		name := iface.Method(i).Name
		op, ok := table[name]
		if !ok {
			t.Errorf("ServerInterface.%s has no credential entry", name)
			continue
		}
		if scope, want := wantBearer[name]; want {
			if !op.AllowsBearer() || op.BearerScope != scope {
				t.Errorf("%s bearer = %q, want %q", name, op.BearerScope, scope)
			}
		} else if op.AllowsBearer() {
			t.Errorf("privileged/other operation %s accepts bearer scope %q", name, op.BearerScope)
		}
		if op.FreshAssertion != wantFresh[name] {
			t.Errorf("%s FreshAssertion = %v, want %v", name, op.FreshAssertion, wantFresh[name])
		}
		if op.FreshAssertion && (!op.Session || op.AllowsBearer()) {
			t.Errorf("%s fresh-assertion operation must be session-only: %+v", name, op)
		}
		if !op.Public() && !op.AllowsSession() {
			t.Errorf("%s must be either public or accept session: %+v", name, op)
		}
	}
	if len(wantBearer) != 16 {
		t.Fatalf("expected 16 bearer operations, test table has %d", len(wantBearer))
	}
}
