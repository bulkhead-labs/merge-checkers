// Package api holds the service layer for the REST API and future MCP tools:
// scoped principals, token authentication, the event-stream reads and the API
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
	// ErrInvalidCursor means the cursor is negative or beyond the org's head.
	ErrInvalidCursor = errors.New("api: invalid cursor")
	// ErrChainInvalid means a stored row failed hash-chain verification.
	ErrChainInvalid = errors.New("api: event chain invalid")
)
