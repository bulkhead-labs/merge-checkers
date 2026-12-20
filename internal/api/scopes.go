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

// Operation describes one OpenAPI operation and the token scope it requires.
type Operation struct {
	ID     string
	Method string
	Path   string
	Scope  Scope
}

// operationScopes maps every generated apigen.ServerInterface method to the
// OpenAPI operation it serves and the scope that operation requires. A test
// checks this table against api/openapi.yaml and against the generated
// ServerInterface so an operation cannot skip its authorization check.
var operationScopes = map[string]Operation{
	"StreamEvents": {
		ID:     "streamEvents",
		Method: http.MethodGet,
		Path:   "/v1/events",
		Scope:  ScopeRead,
	},
	"ListPRs": {
		ID:     "listPRs",
		Method: http.MethodGet,
		Path:   "/v1/prs",
		Scope:  ScopeRead,
	},
	"GetPR": {
		ID:     "getPR",
		Method: http.MethodGet,
		Path:   "/v1/prs/{owner}/{repo}/{number}",
		Scope:  ScopeRead,
	},
	"GetDecision": {
		ID:     "getDecision",
		Method: http.MethodGet,
		Path:   "/v1/decisions/{decision_id}",
		Scope:  ScopeRead,
	},
}

// RequiredScope returns the scope required for method and path, if the route
// matches an authorized operation. Templated path segments ({name}) match one
// non-empty segment.
func RequiredScope(method, path string) (Scope, bool) {
	reqSegs, ok := splitPath(path)
	if !ok {
		return "", false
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
			return op.Scope, true
		}
	}
	return "", false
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

// OperationScopes returns a copy of the per-operation scope table keyed by
// generated ServerInterface method name.
func OperationScopes() map[string]Operation {
	out := make(map[string]Operation, len(operationScopes))
	for name, op := range operationScopes {
		out[name] = op
	}
	return out
}
