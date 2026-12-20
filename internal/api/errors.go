// Package api holds the service layer for the REST API and future MCP tools:
// scoped principals, token authentication, event/PR/decision reads and the API
// token projection.
package api

import "errors"

// Service-layer errors. Handlers map these to problem+json codes.
var (
	// ErrUnauthenticated means the credential is missing, malformed, unknown,
	// expired or revoked.
	ErrUnauthenticated = errors.New("api: unauthenticated")
	// ErrInsufficientScope means the credential is valid but its scope does
	// not allow the operation.
	ErrInsufficientScope = errors.New("api: insufficient scope")
	// ErrInvalidParameter means a query or path parameter is malformed.
	ErrInvalidParameter = errors.New("api: invalid parameter")
	// ErrInvalidCursor means the cursor is malformed or beyond the org's head.
	ErrInvalidCursor = errors.New("api: invalid cursor")
	// ErrNotFound means the requested resource does not exist in the caller's
	// org.
	ErrNotFound = errors.New("api: not found")
	// ErrForbidden means the authenticated caller or a valid assertion is
	// refused (not an admin, wrong GitHub account, policy refusal or missing
	// fresh assertion).
	ErrForbidden = errors.New("api: forbidden")
	// ErrInvalidState means the resource exists but its state refuses the
	// act (expired or superseded invite/proposal/request, stale base).
	ErrInvalidState = errors.New("api: invalid state")
	// ErrConflict means a duplicate, race, replay or idempotency-key conflict.
	ErrConflict = errors.New("api: conflict")
	// ErrNotImplemented means the operation is declared but not yet backed.
	ErrNotImplemented = errors.New("api: not implemented")
	// ErrChainInvalid means a stored row failed hash-chain verification.
	ErrChainInvalid = errors.New("api: event chain invalid")
	// ErrInternal means a fail-closed internal condition (for example no
	// configured relying party for sign-in).
	ErrInternal = errors.New("api: internal error")
)
