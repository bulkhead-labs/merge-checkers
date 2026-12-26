package tokenadmin_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/tokenadmin"
)

func TestS_235_7_TokenAdminOrgScoped(t *testing.T) {
	db := pgtest.NewDB(t)
	app := db.PoolAs(t, store.RoleApp)
	adminPool := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := tokenadmin.New(app, tokenadmin.ActorTest)
	if err != nil {
		t.Fatal(err)
	}
	issuedA, err := admin.Issue(ctx, "acme", api.ScopeRead, "alice", time.Hour)
	if err != nil {
		t.Fatalf("Issue acme: %v", err)
	}
	issuedB, err := admin.Issue(ctx, "beta", api.ScopePropose, "bob", time.Hour)
	if err != nil {
		t.Fatalf("Issue beta: %v", err)
	}
	auth := api.NewAuthenticator(app)
	principalA, err := auth.Authenticate(ctx, issuedA.Token)
	if err != nil || principalA.Org != "acme" || principalA.TokenID != issuedA.TokenID || principalA.Scope != api.ScopeRead {
		t.Errorf("Authenticate acme = %+v err=%v", principalA, err)
	}
	principalB, err := auth.Authenticate(ctx, issuedB.Token)
	if err != nil || principalB.Org != "beta" || principalB.TokenID != issuedB.TokenID || principalB.Scope != api.ScopePropose {
		t.Errorf("Authenticate beta = %+v err=%v", principalB, err)
	}

	listA, err := admin.List(ctx, "acme")
	if err != nil || len(listA) != 1 || listA[0].TokenID != issuedA.TokenID || listA[0].Org != "acme" || listA[0].Owner != "alice" {
		t.Errorf("List acme = %+v err=%v", listA, err)
	}
	listB, err := admin.List(ctx, "beta")
	if err != nil || len(listB) != 1 || listB[0].TokenID != issuedB.TokenID || listB[0].Org != "beta" || listB[0].Owner != "bob" {
		t.Errorf("List beta = %+v err=%v", listB, err)
	}

	// Revoking beta's token id under acme must not find or revoke beta's token.
	if _, err := admin.Revoke(ctx, "acme", issuedB.TokenID); !errors.Is(err, tokenadmin.ErrNotFound) {
		t.Errorf("Revoke acme with beta token id = %v, want ErrNotFound", err)
	}
	if _, err := auth.Authenticate(ctx, issuedB.Token); err != nil {
		t.Errorf("beta token no longer authenticates after acme revoke attempt: %v", err)
	}
	already, err := admin.Revoke(ctx, "acme", issuedA.TokenID)
	if err != nil || already {
		t.Fatalf("Revoke acme own = already %v err=%v", already, err)
	}
	if _, err := auth.Authenticate(ctx, issuedA.Token); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("revoked acme token auth = %v, want ErrUnauthenticated", err)
	}
	if _, err := auth.Authenticate(ctx, issuedB.Token); err != nil {
		t.Errorf("beta token affected by acme revoke: %v", err)
	}

	// Events written by tokenadmin are in the issuing org only.
	var acmeEvents, betaEvents int
	if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme'`).Scan(&acmeEvents); err != nil {
		t.Fatal(err)
	}
	if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='beta'`).Scan(&betaEvents); err != nil {
		t.Fatal(err)
	}
	if acmeEvents != 2 || betaEvents != 1 {
		t.Errorf("token events acme=%d beta=%d, want 2/1", acmeEvents, betaEvents)
	}
}
