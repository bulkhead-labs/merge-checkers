package authz

import "fmt"

// operationPermissions maps API operation IDs to the permission they require.
// It covers every current /v1 operation (PermissionNone for public sign-in and
// enrollment, self-service session operations and key-signed approvals) and
// the #200 backtest operations reserved ahead of their handlers so every fixed
// permission guards something from day one. A test checks this registry
// against api.OperationScopes() and api/openapi.yaml.
var operationPermissions = map[string]Permission{
	// Current /v1 read operations.
	"streamEvents":        PermissionAuditRead,
	"listPRs":             PermissionGateRead,
	"getPR":               PermissionGateRead,
	"getPRContent":        PermissionCodeRead,
	"getDecision":         PermissionGateRead,
	"getPolicy":           PermissionGateRead,
	"explainHold":         PermissionGateRead,
	"runDoctor":           PermissionGateRead,
	"listKeys":            PermissionGateRead,
	"listPeople":          PermissionGateRead,
	"getReleaseRequest":   PermissionGateRead,
	"listProposals":       PermissionGateRead,
	"getProposal":         PermissionGateRead,
	"getProposalPolicy":   PermissionGateRead,
	"beginDeny":           PermissionGateRead, // writes nothing; the release list decides who may deny
	"beginRejectProposal": PermissionGateRead, // writes nothing; the base policy's admins decide who may reject

	// Current /v1 propose-start operations.
	"createReleaseRequest": PermissionReleaseRequest,
	"createProposal":       PermissionPolicyPropose, // action-specific permission chosen in createProposal
	"revokeKey":            PermissionPeoplePropose,
	"createEnrollInvite":   PermissionPeopleInvite,
	"beginAddKey":          PermissionPeoplePropose, // may open the caller's own key.enroll proposal

	// Public sign-in and enrollment operations: protected by WebAuthn or a
	// one-time invite token, not by a role.
	"beginSignIn":            PermissionNone,
	"finishSignIn":           PermissionNone,
	"getSetupStatus":         PermissionNone,
	"beginEnrollGitHubLink":  PermissionNone,
	"finishEnrollGitHubLink": PermissionNone,
	"inspectEnrollInvite":    PermissionNone,
	"redeemEnrollInvite":     PermissionNone,
	"finishEnroll":           PermissionNone,

	// Self-service session operations and key-signed approvals: always allowed
	// to a verified session, never gated by a role (approval authority comes
	// from the policy's key lists and admin quorum).
	"getSession":            PermissionNone,
	"endSession":            PermissionNone,
	"approveReleaseRequest": PermissionNone,
	"approveProposal":       PermissionNone,
	"finishDeny":            PermissionNone,
	"finishRejectProposal":  PermissionNone,
	"confirmAddKey":         PermissionNone,
	"finishAddKey":          PermissionNone,

	// Reserved for #200 backtests (PRs 2 and 5); handlers land there and must
	// keep these names and permissions.
	"createBacktest":    PermissionBacktestRun,
	"listBacktests":     PermissionBacktestRead,
	"getBacktest":       PermissionBacktestRead,
	"listBacktestCases": PermissionBacktestRead,
	"getBacktestCase":   PermissionBacktestRead,
	"confirmBacktest":   PermissionBacktestRun,
	"cancelBacktest":    PermissionBacktestRun,
}

// mcpToolPermissions maps every MCP tool to the permission checked before its
// handler runs and the same permission its matching API operation declares.
// propose_change's action-specific permission is chosen by createProposal; the
// tool's static permission is the baseline policy.propose (propose scope).
var mcpToolPermissions = map[string]Permission{
	"list_prs":       PermissionGateRead,
	"get_decision":   PermissionGateRead,
	"explain_hold":   PermissionGateRead,
	"run_doctor":     PermissionGateRead,
	"list_events":    PermissionAuditRead,
	"get_policy":     PermissionGateRead,
	"propose_change": PermissionPolicyPropose,
}

// proposalActionPermissions maps every proposal action type to the permission
// it requires. createProposal picks the permission from the action type; a
// policy.change that only touches models may use settings.propose once #200
// PR 5 and #231 PR 3 land.
var proposalActionPermissions = map[string]Permission{
	"policy.change":   PermissionPolicyPropose,
	"settings.change": PermissionSettingsPropose,
	"person.add":      PermissionPeoplePropose,
	"key.enroll":      PermissionPeoplePropose,
	"key.revoke":      PermissionPeoplePropose,
}

// OperationPermission returns the permission registered for an API operation
// ID. found is false for an unknown operation; PermissionNone is a registered
// operation with no role permission.
func OperationPermission(operationID string) (Permission, bool) {
	perm, ok := operationPermissions[operationID]
	return perm, ok
}

// MCPToolPermission returns the permission registered for an MCP tool name.
func MCPToolPermission(tool string) (Permission, bool) {
	perm, ok := mcpToolPermissions[tool]
	return perm, ok
}

// LookupProposalActionPermission returns the permission for a known proposal
// action type.
func LookupProposalActionPermission(actionType string) (Permission, bool) {
	perm, ok := proposalActionPermissions[actionType]
	return perm, ok
}

// ProposalActionPermission returns the permission createProposal requires for
// actionType. Unknown action types fail closed to policy.propose so a caller
// without the propose scope gets insufficient_scope before the action decoder
// reports invalid_parameter, matching the pre-registry behavior.
func ProposalActionPermission(actionType string) Permission {
	if perm, ok := proposalActionPermissions[actionType]; ok {
		return perm
	}
	return PermissionPolicyPropose
}

// OperationIDs returns every API operation ID registered in the registry,
// including #200 reserved operations, sorted by map iteration in the caller's
// test (returned as a slice).
func OperationIDs() []string {
	out := make([]string, 0, len(operationPermissions))
	for id := range operationPermissions {
		out = append(out, id)
	}
	return out
}

// MCPToolNames returns every registered MCP tool name.
func MCPToolNames() []string {
	out := make([]string, 0, len(mcpToolPermissions))
	for name := range mcpToolPermissions {
		out = append(out, name)
	}
	return out
}

// ProposalActionTypes returns every registered proposal action type.
func ProposalActionTypes() []string {
	out := make([]string, 0, len(proposalActionPermissions))
	for typ := range proposalActionPermissions {
		out = append(out, typ)
	}
	return out
}

// ValidateRegistry checks the fixed registry invariants: every entry maps to a
// valid permission (or PermissionNone for the pinned unpermissioned
// operations), every fixed permission guards at least one operation, proposal
// action or MCP tool, and the built-in role table only names valid permissions.
func ValidateRegistry() error {
	guarded := make(map[Permission]bool, len(allPermissions))
	for id, perm := range operationPermissions {
		if perm != PermissionNone && !perm.Valid() {
			return fmt.Errorf("authz: operation %q has unknown permission %q", id, perm)
		}
		if perm != PermissionNone {
			guarded[perm] = true
		}
	}
	for name, perm := range mcpToolPermissions {
		if !perm.Valid() {
			return fmt.Errorf("authz: MCP tool %q has unknown permission %q", name, perm)
		}
		guarded[perm] = true
	}
	for action, perm := range proposalActionPermissions {
		if !perm.Valid() {
			return fmt.Errorf("authz: proposal action %q has unknown permission %q", action, perm)
		}
		guarded[perm] = true
	}
	for _, perm := range allPermissions {
		if !guarded[perm] {
			return fmt.Errorf("authz: permission %q guards no operation, proposal action or MCP tool", perm)
		}
	}
	seenRoles := make(map[Role]bool, len(builtInRoles))
	for _, role := range builtInRoles {
		if role.ID == "" || seenRoles[role.ID] {
			return fmt.Errorf("authz: duplicate or empty built-in role %q", role.ID)
		}
		seenRoles[role.ID] = true
		if role.Name == "" || role.Description == "" {
			return fmt.Errorf("authz: built-in role %q lacks a name or description", role.ID)
		}
		if len(role.Permissions) == 0 {
			return fmt.Errorf("authz: built-in role %q grants no permissions", role.ID)
		}
		seenPerms := make(map[Permission]bool, len(role.Permissions))
		for _, perm := range role.Permissions {
			if !perm.Valid() {
				return fmt.Errorf("authz: built-in role %q has unknown permission %q", role.ID, perm)
			}
			if seenPerms[perm] {
				return fmt.Errorf("authz: built-in role %q lists permission %q twice", role.ID, perm)
			}
			seenPerms[perm] = true
		}
	}
	return nil
}
