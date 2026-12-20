package signer

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// ReleaseVerifier turns release.recorded facts into engine releases with
// verified signatures. M1 plugs in NoSignatureVerifier; M2's WebAuthn
// verifier reads credentials and nonces from the event log through tx and
// verifies each opaque assertion. The signer never reads an engine.Signature
// from an event or a request itself.
type ReleaseVerifier interface {
	VerifyReleases(ctx context.Context, tx pgx.Tx, org, decisionID string, records []facts.ReleaseRecord) ([]engine.Release, error)
}

// NoSignatureVerifier is the M1 implementation: it accepts no signatures, so
// every release.recorded fact is passed to the engine with zero signatures and
// can never release a held decision.
type NoSignatureVerifier struct{}

// VerifyReleases returns each recorded action with an empty signature list.
// Assertions stay unread and opaque until M2.
func (NoSignatureVerifier) VerifyReleases(_ context.Context, _ pgx.Tx, _ string, _ string, records []facts.ReleaseRecord) ([]engine.Release, error) {
	out := make([]engine.Release, len(records))
	for i, rec := range records {
		out[i] = engine.Release{Action: rec.Action}
	}
	return out, nil
}
