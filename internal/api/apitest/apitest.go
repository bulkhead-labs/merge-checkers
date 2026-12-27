// Package apitest issues real, hashed API tokens by appending real
// api_token.issued/api_token.revoked events through internal/tokenadmin, and
// stores real PR input blobs for seeds. It is test-only: cmd/mc must not link it (a repotest enforces this).
package apitest

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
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

// PutPRInput stores a real title/body blob and input manifest matching in, with
// no diff, and returns the manifest digest to use as in.InputHash. listPRs and
// getPRContent verify both blobs, so seeds must not make up an input hash.
func PutPRInput(ctx context.Context, pool *pgxpool.Pool, org string, in facts.PRInput, title, body string) (string, error) {
	blobs, err := pgblob.New(pool)
	if err != nil {
		return "", err
	}
	text, err := jcs.Marshal(prinput.PRText{Title: title, Body: body})
	if err != nil {
		return "", fmt.Errorf("apitest: marshal pr text: %w", err)
	}
	textDigest, err := blobs.Put(ctx, org, text)
	if err != nil {
		return "", fmt.Errorf("apitest: put pr text: %w", err)
	}
	reasons := in.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	manifest, err := jcs.Marshal(prinput.Manifest{
		V: prinput.ManifestV, Repo: in.Repo, PR: in.PR, Head: in.Head, Base: in.Base,
		MergeBase: strings.Repeat("9", 40), PolicyHash: strings.Repeat("b", 64), Snapshot: strings.Repeat("c", 64),
		Diff:  prinput.DiffRef{State: prinput.DiffStateUnavailable},
		Text:  prinput.TextRef{Blob: textDigest.Hex(), Untrusted: true},
		Files: []prinput.FileRef{}, LinksPrefixes: []string{},
		Complete: in.Complete, Readable: in.Readable, Reasons: reasons,
	})
	if err != nil {
		return "", fmt.Errorf("apitest: marshal manifest: %w", err)
	}
	digest, err := blobs.Put(ctx, org, manifest)
	if err != nil {
		return "", fmt.Errorf("apitest: put manifest: %w", err)
	}
	return digest.Hex(), nil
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
