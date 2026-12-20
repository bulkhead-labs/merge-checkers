package keys

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
)

// Shared assertion verification and recording errors. Callers map these to
// their own problem codes; they never turn a failure into a pass.
var (
	ErrCredentialNotFound = errors.New("keys: credential not found")
	ErrCredentialRevoked  = errors.New("keys: credential revoked")
	ErrCredentialNotReady = errors.New("keys: credential is not usable yet")
	ErrAssertionRejected  = errors.New("keys: assertion rejected")
	ErrCounterRegression  = errors.New("keys: assertion counter regression recorded")
)

// CounterRegressionError is returned after a valid assertion with a regressed
// sign counter was recorded as credential.counter_regression in the caller's
// transaction. The caller must commit the transaction (so the regression is
// kept) and refuse the action; the regression never changes the counter,
// inserts a nonce or auto-revokes. The error wraps ErrCounterRegression.
type CounterRegressionError struct {
	CredentialID       string
	PersonID           string
	Nonce              string
	Purpose            string
	Action             string
	PresentedSignCount int64
	StoredSignCount    int64
	Event              events.Event
}

func (e *CounterRegressionError) Error() string {
	return "keys: assertion counter regression recorded for credential " + e.CredentialID
}

func (e *CounterRegressionError) Unwrap() error { return ErrCounterRegression }

// AssertionRequest is one assertion to verify against the credential's
// verified fact state and record through Writer in the caller's transaction.
type AssertionRequest struct {
	Org          string
	Actor        string
	CredentialID string
	Nonce        string
	Purpose      string
	Action       string
	Expect       webauthn.Expect
	Assertion    webauthn.Assertion

	// RequireUsable enforces usable_after <= SignedAt when true.
	RequireUsable bool
	SignedAt      int64
}

// AssertionRecord is the verified credential state, cryptographic result and
// accepted credential.asserted event.
type AssertionRecord struct {
	State  facts.CredentialState
	Result webauthn.Result
	Event  events.Event
}

// VerifyAndRecordAssertion is the single verification and counter path shared
// by sign-in, enrollment approvals and approval flows. It loads the credential
// state from verified facts, verifies the assertion with the stdlib verifier,
// and appends credential.asserted (or credential.counter_regression) through w
// inside tx. Any failure other than a recorded counter regression appends
// nothing. On a recorded counter regression the returned error wraps
// ErrCounterRegression and is *CounterRegressionError.
func VerifyAndRecordAssertion(ctx context.Context, tx pgx.Tx, w *Writer, req AssertionRequest) (AssertionRecord, error) {
	if w == nil {
		return AssertionRecord{}, errors.New("keys: assertion writer is required")
	}
	if _, err := facts.ValidateCredentialID(req.CredentialID); err != nil {
		return AssertionRecord{}, fmt.Errorf("%w: %v", ErrAssertionRejected, err)
	}
	state, err := facts.LoadCredentialState(ctx, tx, req.Org, req.CredentialID)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return AssertionRecord{}, ErrCredentialNotFound
		}
		return AssertionRecord{}, fmt.Errorf("keys: load credential state: %w", err)
	}
	if state.Revoked {
		return AssertionRecord{}, ErrCredentialRevoked
	}
	if req.RequireUsable && state.Enrolled.UsableAfter > req.SignedAt {
		return AssertionRecord{}, ErrCredentialNotReady
	}
	credID, err := facts.ValidateCredentialID(req.CredentialID)
	if err != nil {
		return AssertionRecord{}, fmt.Errorf("%w: %v", ErrAssertionRejected, err)
	}
	spki, err := facts.DecodeCanonicalBase64URL(state.Enrolled.PublicKey, 1, 1024)
	if err != nil {
		return AssertionRecord{}, fmt.Errorf("keys: credential public key: %w", err)
	}
	result, verifyErr := webauthn.VerifyAssertion(
		webauthn.Credential{
			ID:             credID,
			Alg:            webauthn.Alg(state.Enrolled.Alg),
			PublicKey:      spki,
			BackupEligible: state.Enrolled.BackupEligible,
			SignCount:      state.SignCount,
		},
		req.Expect,
		req.Assertion,
	)
	if verifyErr != nil {
		if errors.Is(verifyErr, webauthn.ErrCounterRegression) {
			presented, err := webauthn.SignCountFromAuthenticatorData(req.Assertion.AuthenticatorData)
			if err != nil {
				return AssertionRecord{}, fmt.Errorf("%w: %v", ErrAssertionRejected, verifyErr)
			}
			reg := facts.CredentialCounterRegression{
				CredentialID:       req.CredentialID,
				PersonID:           state.Enrolled.PersonID,
				Nonce:              req.Nonce,
				PresentedSignCount: int64(presented),
				StoredSignCount:    int64(state.SignCount),
				Purpose:            req.Purpose,
				Action:             req.Action,
			}
			ev, err := w.RecordCounterRegression(ctx, tx, req.Org, req.Actor, reg)
			if err != nil {
				return AssertionRecord{}, fmt.Errorf("keys: record credential.counter_regression: %w", err)
			}
			return AssertionRecord{}, &CounterRegressionError{
				CredentialID:       req.CredentialID,
				PersonID:           state.Enrolled.PersonID,
				Nonce:              req.Nonce,
				Purpose:            req.Purpose,
				Action:             req.Action,
				PresentedSignCount: int64(presented),
				StoredSignCount:    int64(state.SignCount),
				Event:              ev,
			}
		}
		return AssertionRecord{}, fmt.Errorf("%w: %v", ErrAssertionRejected, verifyErr)
	}
	ev, err := w.RecordAssertion(ctx, tx, req.Org, req.Actor, facts.CredentialAsserted{
		CredentialID: req.CredentialID,
		PersonID:     state.Enrolled.PersonID,
		Nonce:        req.Nonce,
		SignCount:    int64(result.SignCount),
		Purpose:      req.Purpose,
		Action:       req.Action,
	})
	if err != nil {
		return AssertionRecord{}, fmt.Errorf("%w: %v", ErrAssertionRejected, err)
	}
	return AssertionRecord{State: state, Result: result, Event: ev}, nil
}

// AssertionClock returns now truncated to the event log's microsecond
// resolution. Callers use the same instant for action signed_at checks and
// event appends.
func AssertionClock(now time.Time) time.Time {
	return now.UTC().Truncate(time.Microsecond)
}
