package api_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func testDB(t *testing.T) (*pgtest.DB, *pgxpool.Pool, *pgxpool.Pool, context.Context) {
	t.Helper()
	return testDBWithin(t, 30*time.Second)
}

func testDBWithin(t *testing.T, limit time.Duration) (*pgtest.DB, *pgxpool.Pool, *pgxpool.Pool, context.Context) {
	t.Helper()
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	t.Cleanup(cancel)
	return db, admin, app, ctx
}

func appendFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org string, i int) {
	t.Helper()
	log := events.NewLog()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin append: %v", err)
	}
	defer tx.Rollback(context.Background())
	if _, err := log.Append(ctx, tx, org, events.Draft{
		Type:    "fixture.added",
		Actor:   "tester",
		Subject: "fixture",
		Payload: map[string]any{"i": i},
	}); err != nil {
		t.Fatalf("append fixture: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit fixture: %v", err)
	}
}

func TestS_23_3_BadTokensAreUnauthenticated(t *testing.T) {
	_, _, app, ctx := testDB(t)
	auth := api.NewAuthenticator(app)
	if _, err := apitest.IssueToken(ctx, app, "acme", api.ScopeRead, "alice", time.Hour); err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	expired, err := apitest.IssueToken(ctx, app, "acme", api.ScopeRead, "alice", -time.Minute)
	if err != nil {
		t.Fatalf("IssueToken expired: %v", err)
	}
	revoked, err := apitest.IssueToken(ctx, app, "acme", api.ScopeRead, "alice", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken revoked: %v", err)
	}
	if err := apitest.RevokeToken(ctx, app, "acme", revoked); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	unknown, _, err := api.GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}

	cases := map[string]string{
		"missing":   "",
		"garbage":   "not-a-token",
		"short":     "mct_short",
		"wrong pfx": "xxx_" + unknown[4:],
		"unknown":   unknown,
		"expired":   expired,
		"revoked":   revoked,
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			p, err := auth.Authenticate(ctx, token)
			if !errors.Is(err, api.ErrUnauthenticated) {
				t.Fatalf("Authenticate = %v (principal %+v), want ErrUnauthenticated", err, p)
			}
		})
	}
}

func TestS_23_3_TokenProjectionAndOrgBinding(t *testing.T) {
	_, admin, app, ctx := testDB(t)
	auth := api.NewAuthenticator(app)
	token, err := apitest.IssueToken(ctx, app, "alpha", api.ScopeRead, "alice", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	appendFixture(t, ctx, app, "alpha", 1)
	appendFixture(t, ctx, app, "beta", 1)

	p, err := auth.Authenticate(ctx, token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if p.Org != "alpha" || p.TokenID == "" || p.Scope != api.ScopeRead {
		t.Fatalf("principal = %+v", p)
	}
	svc := api.NewService(app)
	page, err := svc.ListEvents(ctx, p, 0, 100)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(page.Events) != 2 {
		t.Fatalf("alpha events = %d, want 2", len(page.Events))
	}
	for _, ev := range page.Events {
		if ev.Org != "alpha" {
			t.Errorf("org A token saw org %q event seq %d", ev.Org, ev.Seq)
		}
	}

	// The plaintext never appears in the projection or event bodies; the
	// stored hash is sha256(token).
	var storedHash []byte
	if err := admin.QueryRow(ctx, `SELECT hash FROM public.api_tokens WHERE org_id = 'alpha'`).Scan(&storedHash); err != nil {
		t.Fatalf("read api_tokens: %v", err)
	}
	wantHash := api.HashToken(token)
	if !bytes.Equal(storedHash, wantHash[:]) {
		t.Errorf("stored hash != sha256(token)")
	}
	rows, err := admin.Query(ctx, `SELECT body FROM public.events WHERE org_id = 'alpha' ORDER BY seq`)
	if err != nil {
		t.Fatalf("read event bodies: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte(token)) {
			t.Errorf("event body leaked plaintext token")
		}
		if bytes.Contains(body, []byte("mct_")) {
			t.Errorf("event body contains an mct_ token string")
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	// Revocation is re-checked on every service call.
	if err := apitest.RevokeToken(ctx, app, "alpha", token); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if _, err := svc.ListEvents(ctx, p, 0, 100); !errors.Is(err, api.ErrUnauthenticated) {
		t.Fatalf("ListEvents after revoke = %v, want ErrUnauthenticated", err)
	}

	// The projection is rebuildable from the log through the same projector.
	if _, err := admin.Exec(ctx, `TRUNCATE public.api_tokens`); err != nil {
		t.Fatalf("truncate api_tokens: %v", err)
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := events.Replay(ctx, tx, "alpha", api.TokenProjector{}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("Replay: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Authenticate(ctx, token); !errors.Is(err, api.ErrUnauthenticated) {
		t.Fatalf("replayed revoked token Authenticate = %v, want ErrUnauthenticated", err)
	}
}

func TestS_23_3_ScopeChecks(t *testing.T) {
	_, _, app, ctx := testDB(t)
	svc := api.NewService(app)
	auth := api.NewAuthenticator(app)
	readToken, err := apitest.IssueToken(ctx, app, "acme", api.ScopeRead, "alice", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken read: %v", err)
	}
	proposeToken, err := apitest.IssueToken(ctx, app, "acme", api.ScopePropose, "alice", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken propose: %v", err)
	}
	readPrincipal, err := auth.Authenticate(ctx, readToken)
	if err != nil {
		t.Fatalf("Authenticate read: %v", err)
	}
	proposePrincipal, err := auth.Authenticate(ctx, proposeToken)
	if err != nil {
		t.Fatalf("Authenticate propose: %v", err)
	}

	if err := svc.RequirePermission(ctx, api.Principal{}, authz.PermissionGateRead); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("zero principal = %v, want ErrUnauthenticated", err)
	}
	if err := svc.RequirePermission(ctx, readPrincipal, authz.PermissionPolicyPropose); !errors.Is(err, api.ErrInsufficientScope) {
		t.Errorf("read scope on propose = %v, want ErrInsufficientScope", err)
	}
	if err := svc.RequirePermission(ctx, readPrincipal, authz.PermissionGateRead); err != nil {
		t.Errorf("read scope on read = %v", err)
	}
	if err := svc.RequirePermission(ctx, proposePrincipal, authz.PermissionGateRead); err != nil {
		t.Errorf("propose scope on read = %v", err)
	}
	if err := svc.RequirePermission(ctx, proposePrincipal, authz.PermissionPolicyPropose); err != nil {
		t.Errorf("propose scope on propose = %v", err)
	}
	if _, err := svc.ListEvents(ctx, api.Principal{}, 0, 10); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("ListEvents zero principal = %v, want ErrUnauthenticated", err)
	}
}
