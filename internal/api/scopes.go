package api

import (
	"fmt"
	"net/http"
	"strings"
)

// Scope is an API token scope. There are exactly two: read, and propose,
// which includes read. No token scope can release, approve, enroll a key or
// change a setting.
type Scope string

const (
	ScopeRead    Scope = "read"
	ScopePropose Scope = "propose"
)

// ParseScope parses a stored or spec scope name. Any other value is refused.
func ParseScope(raw string) (Scope, error) {
	switch scope := Scope(raw); scope {
	case ScopeRead, ScopePropose:
		return scope, nil
	default:
		return "", fmt.Errorf("api: unknown scope %q", raw)
	}
}

// Valid reports whether s is one of the two defined scopes.
func (s Scope) Valid() bool {
	return s == ScopeRead || s == ScopePropose
}

// Allows reports whether a token holding s may perform an operation requiring
// required. propose includes read; no other scope exists.
func (s Scope) Allows(required Scope) bool {
	switch required {
	case ScopeRead:
		return s == ScopeRead || s == ScopePropose
	case ScopePropose:
		return s == ScopePropose
	default:
		return false
	}
}

// Operation describes one OpenAPI operation and the credentials it accepts
// per api/openapi.yaml's security declarations.
//
// BearerScope is non-empty exactly when the operation accepts a bearer token,
// and names the token scope required. Session reports whether the browser
// session cookie is accepted. An operation with neither is public (for
// example WebAuthn sign-in begin and enrollment invite redemption, which
// authenticate with a one-time invite token in the body).
type Operation struct {
	ID             string
	Method         string
	Path           string
	BearerScope    Scope
	Session        bool
	FreshAssertion bool
	Implemented    bool
}

// AllowsBearer reports whether the operation accepts a bearer token.
func (o Operation) AllowsBearer() bool {
	return o.BearerScope != ""
}

// AllowsSession reports whether the operation accepts a browser session.
func (o Operation) AllowsSession() bool {
	return o.Session
}

// Public reports whether the operation accepts no API credential at all.
func (o Operation) Public() bool {
	return !o.AllowsBearer() && !o.AllowsSession()
}

// SessionOnly reports whether the operation accepts only a browser session.
func (o Operation) SessionOnly() bool {
	return o.Session && !o.AllowsBearer()
}

// PrivilegedAction reports whether the operation is session-only (a key,
// enrollment, session or approval act no bearer token can perform).
func (o Operation) PrivilegedAction() bool {
	return o.SessionOnly()
}

// ReadOrProposeStart reports whether a browser session may perform this
// operation: a read or a propose-start operation that also accepts bearer.
func (o Operation) ReadOrProposeStart() bool {
	return o.Session && o.AllowsBearer()
}

// operationScopes maps every generated apigen.ServerInterface method to the
// OpenAPI operation it serves and the credentials that operation accepts. A
// test checks this table against api/openapi.yaml and against the generated
// ServerInterface so an operation cannot skip its authorization check.
var operationScopes = map[string]Operation{
	"StreamEvents": {
		ID:          "streamEvents",
		Method:      http.MethodGet,
		Path:        "/v1/events",
		BearerScope: ScopeRead,
		Session:     true,
		Implemented: true,
	},
	"ListPRs": {
		ID:          "listPRs",
		Method:      http.MethodGet,
		Path:        "/v1/prs",
		BearerScope: ScopeRead,
		Session:     true,
		Implemented: true,
	},
	"GetPR": {
		ID:          "getPR",
		Method:      http.MethodGet,
		Path:        "/v1/prs/{owner}/{repo}/{number}",
		BearerScope: ScopeRead,
		Session:     true,
		Implemented: true,
	},
	"GetPRContent": {
		ID:          "getPRContent",
		Method:      http.MethodGet,
		Path:        "/v1/prs/{owner}/{repo}/{number}/content",
		BearerScope: ScopeRead,
		Session:     true,
		Implemented: true,
	},
	"GetDecision": {
		ID:          "getDecision",
		Method:      http.MethodGet,
		Path:        "/v1/decisions/{decision_id}",
		BearerScope: ScopeRead,
		Session:     true,
		Implemented: true,
	},
	"GetPolicy": {
		ID:          "getPolicy",
		Method:      http.MethodGet,
		Path:        "/v1/policy",
		BearerScope: ScopeRead,
		Session:     true,
		Implemented: true,
	},
	"ExplainHold": {
		ID:          "explainHold",
		Method:      http.MethodGet,
		Path:        "/v1/prs/{owner}/{repo}/{number}/explain",
		BearerScope: ScopeRead,
		Session:     true,
		Implemented: true,
	},
	"RunDoctor": {
		ID:          "runDoctor",
		Method:      http.MethodGet,
		Path:        "/v1/doctor",
		BearerScope: ScopeRead,
		Session:     true,
		Implemented: true,
	},
	"BeginSignIn": {
		ID:          "beginSignIn",
		Method:      http.MethodPost,
		Path:        "/v1/auth/sign-in/begin",
		Implemented: true,
	},
	"FinishSignIn": {
		ID:          "finishSignIn",
		Method:      http.MethodPost,
		Path:        "/v1/auth/sign-in/finish",
		Implemented: true,
	},
	"GetSession": {
		ID:          "getSession",
		Method:      http.MethodGet,
		Path:        "/v1/session",
		Session:     true,
		Implemented: true,
	},
	"EndSession": {
		ID:          "endSession",
		Method:      http.MethodDelete,
		Path:        "/v1/session",
		Session:     true,
		Implemented: true,
	},
	"BeginEnrollGitHubLink": {
		ID:          "beginEnrollGitHubLink",
		Method:      http.MethodPost,
		Path:        "/v1/enroll/github/start",
		Implemented: true,
	},
	"FinishEnrollGitHubLink": {
		ID:          "finishEnrollGitHubLink",
		Method:      http.MethodPost,
		Path:        "/v1/enroll/github/finish",
		Implemented: true,
	},
	"CreateEnrollInvite": {
		ID:          "createEnrollInvite",
		Method:      http.MethodPost,
		Path:        "/v1/enroll/invites",
		Session:     true,
		Implemented: true,
	},
	"RedeemEnrollInvite": {
		ID:          "redeemEnrollInvite",
		Method:      http.MethodPost,
		Path:        "/v1/enroll/redeem",
		Implemented: true,
	},
	"FinishEnroll": {
		ID:          "finishEnroll",
		Method:      http.MethodPost,
		Path:        "/v1/enroll/register",
		Implemented: true,
	},
	"ListKeys": {
		ID:          "listKeys",
		Method:      http.MethodGet,
		Path:        "/v1/keys",
		BearerScope: ScopeRead,
		Session:     true,
		Implemented: true,
	},
	"RevokeKey": {
		ID:          "revokeKey",
		Method:      http.MethodPost,
		Path:        "/v1/keys/{credential_id}/revoke",
		Session:     true,
		Implemented: true,
	},
	"CreateReleaseRequest": {
		ID:          "createReleaseRequest",
		Method:      http.MethodPost,
		Path:        "/v1/release-requests",
		BearerScope: ScopePropose,
		Session:     true,
		Implemented: true,
	},
	"GetReleaseRequest": {
		ID:          "getReleaseRequest",
		Method:      http.MethodGet,
		Path:        "/v1/release-requests/{request_id}",
		BearerScope: ScopeRead,
		Session:     true,
		Implemented: true,
	},
	"ApproveReleaseRequest": {
		ID:             "approveReleaseRequest",
		Method:         http.MethodPost,
		Path:           "/v1/release-requests/{request_id}/approve",
		Session:        true,
		FreshAssertion: true,
		Implemented:    true,
	},
	"CreateProposal": {
		ID:          "createProposal",
		Method:      http.MethodPost,
		Path:        "/v1/proposals",
		BearerScope: ScopePropose,
		Session:     true,
		Implemented: true,
	},
	"ListProposals": {
		ID:          "listProposals",
		Method:      http.MethodGet,
		Path:        "/v1/proposals",
		BearerScope: ScopeRead,
		Session:     true,
		Implemented: true,
	},
	"GetProposal": {
		ID:          "getProposal",
		Method:      http.MethodGet,
		Path:        "/v1/proposals/{proposal_id}",
		BearerScope: ScopeRead,
		Session:     true,
		Implemented: true,
	},
	"ApproveProposal": {
		ID:             "approveProposal",
		Method:         http.MethodPost,
		Path:           "/v1/proposals/{proposal_id}/approve",
		Session:        true,
		FreshAssertion: true,
		Implemented:    true,
	},
}

// LookupOperation returns the operation matching method and path, if any.
// Templated path segments ({name}) match one non-empty segment.
func LookupOperation(method, path string) (Operation, bool) {
	reqSegs, ok := splitPath(path)
	if !ok {
		return Operation{}, false
	}
	for _, op := range operationScopes {
		if op.Method != method {
			continue
		}
		opSegs, ok := splitPath(op.Path)
		if !ok || len(opSegs) != len(reqSegs) {
			continue
		}
		match := true
		for i := range opSegs {
			if strings.HasPrefix(opSegs[i], "{") && strings.HasSuffix(opSegs[i], "}") {
				if reqSegs[i] == "" {
					match = false
					break
				}
				continue
			}
			if opSegs[i] != reqSegs[i] {
				match = false
				break
			}
		}
		if match {
			return op, true
		}
	}
	return Operation{}, false
}

// RequiredScope returns the bearer scope required for method and path when
// the route matches an operation that accepts a bearer token. Session-only
// and public operations return false.
func RequiredScope(method, path string) (Scope, bool) {
	op, ok := LookupOperation(method, path)
	if !ok || !op.AllowsBearer() {
		return "", false
	}
	return op.BearerScope, true
}

// splitPath splits an absolute path into segments. Leading slash is required,
// and a trailing slash produces a final empty segment (which never matches a
// templated segment or a non-empty literal).
func splitPath(path string) ([]string, bool) {
	if !strings.HasPrefix(path, "/") {
		return nil, false
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	return parts, true
}

// OperationScopes returns a copy of the per-operation credential table keyed
// by generated ServerInterface method name.
func OperationScopes() map[string]Operation {
	out := make(map[string]Operation, len(operationScopes))
	for name, op := range operationScopes {
		out[name] = op
	}
	return out
}
