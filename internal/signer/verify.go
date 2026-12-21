package signer

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
)

// ReleaseVerifier turns release.recorded facts into engine releases with
// verified signatures. It reads credentials, people, RP configuration and
// assertion timelines from the event log through tx and verifies each
// assertion with internal/webauthn. The signer never reads an engine.Signature
// from an event or a request itself.
type ReleaseVerifier interface {
	VerifyReleases(ctx context.Context, tx pgx.Tx, org, decisionID string, records []facts.ReleaseRecord) ([]engine.Release, error)
}

// WebAuthnVerifier is the signer's ReleaseVerifier: it delegates to the shared
// internal/release verifier used by the app. Now is the verifier clock; nil
// means time.Now.
type WebAuthnVerifier struct {
	Now func() time.Time
}

func (v WebAuthnVerifier) clock() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// VerifyReleases verifies every assertion in records inside tx and returns
// one engine.Release per distinct action, in first-seen order. Records with
// equal actions merge into one release so distinct people's approvals combine
// and signatures from different actions never add up. Every verifier or fact
// error fails closed.
func (v WebAuthnVerifier) VerifyReleases(ctx context.Context, tx pgx.Tx, org, decisionID string, records []facts.ReleaseRecord) ([]engine.Release, error) {
	verified, err := release.Verify(ctx, tx, org, decisionID, records, v.clock())
	if err != nil {
		return nil, err
	}
	return verified.Releases, nil
}
