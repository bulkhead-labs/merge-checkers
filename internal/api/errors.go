// Package api holds the service layer for the REST API and future MCP tools:
// scoped principals, token authentication, event/PR/decision reads and the API
// token projection.
package api

import (
	"errors"
	"fmt"
)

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
	// ErrAddKeyRestart wraps ErrInvalidState when this session has no open
	// confirmation or window to add a key, or its approval can no longer be
	// used. One error covers every cause: the next step is always begin.
	ErrAddKeyRestart = fmt.Errorf("%w: start adding the key again", ErrInvalidState)
	// ErrKeyWaiting wraps ErrInvalidState when the session's own key is still in
	// its waiting time and cannot confirm a new key.
	ErrKeyWaiting = fmt.Errorf("%w: the session's key is still waiting", ErrInvalidState)
	// ErrDenyRestart wraps ErrInvalidState when this session has no begun deny for
	// the pull request that can still be signed. One error covers every cause: the
	// next step is always begin.
	ErrDenyRestart = fmt.Errorf("%w: start the deny again", ErrInvalidState)
	// ErrDenyKeyWaiting wraps ErrInvalidState when the only keys the person could
	// deny with are still in their waiting time.
	ErrDenyKeyWaiting = fmt.Errorf("%w: the person's key is still waiting", ErrInvalidState)
	// ErrDenyRepeated, ErrDenyLimit and ErrDenyNotReady wrap ErrInvalidState when
	// the person's own deny of the pull request still stands, when they have
	// maxStandingDenies on its commit, and when its base branch isn't stored.
	ErrDenyRepeated = fmt.Errorf("%w: the person's deny still stands", ErrInvalidState)
	ErrDenyLimit    = fmt.Errorf("%w: too many denies by the person stand", ErrInvalidState)
	ErrDenyNotReady = fmt.Errorf("%w: the base branch isn't stored", ErrInvalidState)
	// ErrDenyRulesChanged wraps ErrConflict when the policy isn't the one the begun
	// deny names.
	ErrDenyRulesChanged = fmt.Errorf("%w: the rules changed since the deny began", ErrConflict)
	// ErrDenyNotListed and ErrDenyKeyRefused wrap ErrForbidden when the person isn't
	// on the release list, and when the rules accept none of their keys.
	ErrDenyNotListed  = fmt.Errorf("%w: not on the release list", ErrForbidden)
	ErrDenyKeyRefused = fmt.Errorf("%w: no key the rules accept", ErrForbidden)
	// ErrRejectRestart wraps ErrInvalidState when this session has no begun reject
	// of the proposal that can still be signed. The next step is always begin.
	ErrRejectRestart = fmt.Errorf("%w: start the reject again", ErrInvalidState)
	// ErrRejectKeyWaiting wraps ErrInvalidState when the only keys the person could
	// reject with are still in their waiting time.
	ErrRejectKeyWaiting = fmt.Errorf("%w: the person's key is still waiting", ErrInvalidState)
	// ErrRejectOwnRemoval wraps ErrForbidden when the proposal revokes one of the
	// person's own keys or takes them off the admin list.
	ErrRejectOwnRemoval = fmt.Errorf("%w: another admin has to reject this change", ErrForbidden)
	// ErrSyncedKeyNotAllowed and ErrKeyModelNotAllowed wrap ErrForbidden when
	// the current policy refuses the kind of key being added.
	ErrSyncedKeyNotAllowed = fmt.Errorf("%w: synced passkey is not allowed by the policy", ErrForbidden)
	ErrKeyModelNotAllowed  = fmt.Errorf("%w: key model is not allowed by the policy", ErrForbidden)
)
