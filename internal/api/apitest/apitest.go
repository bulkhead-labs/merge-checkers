// Package apitest issues real, hashed API tokens by appending real
// api_token.issued/api_token.revoked events. It is test-only: cmd/mc must not
// link it (a repotest enforces this). Issue #36 will add real token issuance.
package apitest

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// IssueToken appends an api_token.issued event through the real event log and
// token projector, and returns the plaintext token. The plaintext is never
// stored in Postgres or the log; only its SHA-256 hash is.
func IssueToken(ctx context.Context, pool *pgxpool.Pool, org string, scope api.Scope, owner string, ttl time.Duration) (string, error) {
	if !scope.Valid() {
		return "", fmt.Errorf("apitest: invalid scope %q", scope)
	}
	plaintext, hash, err := api.GenerateToken()
	if err != nil {
		return "", err
	}
	tokenID, err := api.NewTokenID()
	if err != nil {
		return "", err
	}
	expiresAt := time.Now().Add(ttl).Unix()
	if expiresAt <= 0 {
		return "", fmt.Errorf("apitest: expiry must be after the Unix epoch")
	}
	log := events.NewLog(api.TokenProjector{})
	tx, err := pool.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("apitest: begin issue tx: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := log.Append(ctx, tx, org, events.Draft{
		Type:    facts.TypeAPITokenIssued,
		Actor:   "apitest",
		Subject: tokenID,
		Payload: facts.APITokenIssued{
			TokenID:   tokenID,
			Scope:     string(scope),
			Owner:     owner,
			ExpiresAt: expiresAt,
			Hash:      hex.EncodeToString(hash[:]),
		},
	}); err != nil {
		return "", fmt.Errorf("apitest: append api_token.issued: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("apitest: commit issue: %w", err)
	}
	return plaintext, nil
}

// RevokeToken appends an api_token.revoked event for token.
func RevokeToken(ctx context.Context, pool *pgxpool.Pool, org, token string) error {
	hash := api.HashToken(token)
	row, err := queries.New(pool).GetAPITokenByOrgAndHash(ctx, queries.GetAPITokenByOrgAndHashParams{
		OrgID: org,
		Hash:  hash[:],
	})
	if err != nil {
		return fmt.Errorf("apitest: find token to revoke: %w", err)
	}
	log := events.NewLog(api.TokenProjector{})
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("apitest: begin revoke tx: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := log.Append(ctx, tx, org, events.Draft{
		Type:    facts.TypeAPITokenRevoked,
		Actor:   "apitest",
		Subject: row.TokenID,
		Payload: facts.APITokenRevoked{TokenID: row.TokenID},
	}); err != nil {
		return fmt.Errorf("apitest: append api_token.revoked: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("apitest: commit revoke: %w", err)
	}
	return nil
}

// NewServer starts an httptest server with the real API handler and returns
// it; the server closes on test cleanup.
func NewServer(t testing.TB, pool *pgxpool.Pool, opts httpapi.Options) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(httpapi.NewServer(pool, opts).Handler())
	t.Cleanup(srv.Close)
	return srv
}
