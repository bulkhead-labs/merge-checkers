// Package apitest issues real, hashed API tokens by appending real
// api_token.issued/api_token.revoked events through internal/tokenadmin. It
// is test-only: cmd/mc must not link it (a repotest enforces this).
package apitest

import (
	"context"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
	"github.com/bulkhead-labs/merge-checkers/internal/tokenadmin"
)

// IssueToken appends an api_token.issued event through the real event log and
// token projector, and returns the plaintext token. The plaintext is never
// stored in Postgres or the log; only its SHA-256 hash is.
func IssueToken(ctx context.Context, pool *pgxpool.Pool, org string, scope api.Scope, owner string, ttl time.Duration) (string, error) {
	if !scope.Valid() {
		return "", fmt.Errorf("apitest: invalid scope %q", scope)
	}
	admin, err := tokenadmin.New(pool, tokenadmin.ActorTest)
	if err != nil {
		return "", err
	}
	issued, err := admin.Issue(ctx, org, scope, owner, ttl)
	if err != nil {
		return "", err
	}
	return issued.Token, nil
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
	admin, err := tokenadmin.New(pool, tokenadmin.ActorTest)
	if err != nil {
		return err
	}
	if _, err := admin.Revoke(ctx, org, row.TokenID); err != nil {
		return err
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
