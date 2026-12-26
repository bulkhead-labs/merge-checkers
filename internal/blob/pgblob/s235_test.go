package pgblob_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_235_6_PgblobSeparatesOrgs(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	app, err := pgblob.New(db.PoolAs(t, store.RoleApp))
	if err != nil {
		t.Fatal(err)
	}
	shared := []byte("same content in both orgs\n")
	acmeOnly := []byte("secret acme content\n")

	dShared, err := app.Put(ctx, "acme", shared)
	if err != nil {
		t.Fatalf("Put acme shared: %v", err)
	}
	dBeta, err := app.Put(ctx, "beta", shared)
	if err != nil {
		t.Fatalf("Put beta shared: %v", err)
	}
	if dShared != dBeta || dShared != blob.DigestOf(shared) {
		t.Errorf("digests = %s/%s, want equal %s", dShared, dBeta, blob.DigestOf(shared))
	}
	dAcmeOnly, err := app.Put(ctx, "acme", acmeOnly)
	if err != nil {
		t.Fatalf("Put acme only: %v", err)
	}
	if _, err := app.Get(ctx, "beta", dAcmeOnly); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("beta Get acme-only blob = %v, want ErrNotFound", err)
	}
	if _, err := app.Get(ctx, "acme", dAcmeOnly); err != nil {
		t.Errorf("acme Get own blob = %v", err)
	}
	for _, org := range []string{"acme", "beta"} {
		got, err := app.Get(ctx, org, dShared)
		if err != nil || !bytes.Equal(got, shared) {
			t.Errorf("Get %s shared = %q err=%v", org, got, err)
		}
	}

	// Tx variants use the same org scoping.
	tx, err := db.PoolAs(t, store.RoleApp).Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := app.GetTx(ctx, tx, "beta", dAcmeOnly); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("beta GetTx acme-only blob = %v, want ErrNotFound", err)
	}
	if got, err := app.GetTx(ctx, tx, "acme", dAcmeOnly); err != nil || !bytes.Equal(got, acmeOnly) {
		t.Errorf("acme GetTx own blob = %q err=%v", got, err)
	}
	dup, err := app.PutTx(ctx, tx, "beta", acmeOnly)
	if err != nil || dup != dAcmeOnly {
		t.Errorf("beta PutTx = %s err=%v, want %s", dup, err, dAcmeOnly)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit PutTx: %v", err)
	}

	// Rows are separate per org; the same digest may exist in both.
	var acmeRows, betaRows int
	if err := db.Pool(t).QueryRow(ctx, `SELECT count(*) FROM public.blobs WHERE org_id='acme'`).Scan(&acmeRows); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool(t).QueryRow(ctx, `SELECT count(*) FROM public.blobs WHERE org_id='beta'`).Scan(&betaRows); err != nil {
		t.Fatal(err)
	}
	if acmeRows != 2 || betaRows != 2 {
		t.Errorf("blob rows acme=%d beta=%d, want 2/2", acmeRows, betaRows)
	}
	var leaked int
	if err := db.Pool(t).QueryRow(ctx, `
		SELECT count(*) FROM public.blobs
		WHERE org_id='beta' AND digest = $1 AND data = $2`, dAcmeOnly[:], acmeOnly).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 1 {
		t.Errorf("beta row count for acme-only data = %d, want 1", leaked)
	}
}
