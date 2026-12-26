// Package policystore writes the first policy version. mc init (M5) and e2e
// setup call SeedFirst; there is no policy file loader or edit API in M1.
package policystore

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// ErrAlreadySeeded means the org already has a policy.version event.
var ErrAlreadySeeded = errors.New("policystore: org already has a policy")

// Seed describes the first policy version for one org.
type Seed struct {
	Org    string
	Actor  string
	Policy engine.Policy
}

// SeedFirst validates p.Policy, refuses if the org already has any
// policy.version event, and appends the first policy.version through log with
// its projectors in one transaction. The gated repo list lives in the policy
// itself and is covered by the policy hash.
func SeedFirst(ctx context.Context, pool *pgxpool.Pool, log *events.Log, seed Seed) (string, error) {
	if pool == nil {
		return "", errors.New("policystore: database pool is required")
	}
	if log == nil {
		return "", errors.New("policystore: event log is required")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("policystore: begin: %w", err)
	}
	defer tx.Rollback(context.Background())
	hash, err := SeedFirstTx(ctx, tx, log, seed)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("policystore: commit: %w", err)
	}
	return hash, nil
}

// SeedFirstTx validates and appends the first policy.version inside the
// caller's transaction. The caller commits or rolls back. log must carry the
// policy.version projector.
func SeedFirstTx(ctx context.Context, tx pgx.Tx, log *events.Log, seed Seed) (string, error) {
	if tx == nil {
		return "", errors.New("policystore: transaction is required")
	}
	if log == nil {
		return "", errors.New("policystore: event log is required")
	}
	if seed.Org == "" {
		return "", errors.New("policystore: org is required")
	}
	if seed.Actor == "" {
		return "", errors.New("policystore: actor is required")
	}
	if err := checks.ValidateNewPolicy(seed.Policy); err != nil {
		return "", fmt.Errorf("policystore: invalid policy: %w", err)
	}
	hash := engine.HashPolicy(seed.Policy)
	if hash == "" {
		return "", errors.New("policystore: policy cannot be hashed")
	}

	var headSeq int64
	var headHash []byte
	var writer string
	if err := tx.QueryRow(ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, seed.Org).
		Scan(&headSeq, &headHash, &writer); err != nil {
		return "", fmt.Errorf("policystore: lock head: %w", err)
	}
	_, err := queries.New(tx).LatestEventByType(ctx, queries.LatestEventByTypeParams{
		OrgID: seed.Org,
		Type:  facts.TypePolicyVersion,
	})
	switch {
	case err == nil:
		return "", ErrAlreadySeeded
	case errors.Is(err, pgx.ErrNoRows):
	default:
		return "", fmt.Errorf("policystore: check existing policy: %w", err)
	}
	if _, err := log.Append(ctx, tx, seed.Org, events.Draft{
		Type:    facts.TypePolicyVersion,
		Actor:   seed.Actor,
		Subject: hash,
		Payload: facts.PolicyVersion{Policy: seed.Policy},
	}); err != nil {
		return "", fmt.Errorf("policystore: append policy.version: %w", err)
	}
	return hash, nil
}
