package pgblob_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_15_5_PgblobEnforcesContentAddressing(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	appPool := db.PoolAs(t, store.RoleApp)
	ownerPool := db.PoolAs(t, store.RoleOwner)
	storeApp, err := pgblob.New(appPool)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("hello content-addressed blob\n")
	d, err := storeApp.Put(ctx, "acme", data)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if d != blob.DigestOf(data) {
		t.Errorf("Put digest = %s, want %s", d, blob.DigestOf(data))
	}
	got, err := storeApp.Get(ctx, "acme", d)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("Get = %q, %v", got, err)
	}
	// Idempotent put.
	if d2, err := storeApp.Put(ctx, "acme", data); err != nil || d2 != d {
		t.Errorf("second Put = %s, %v; want %s", d2, err, d)
	}
	if _, err := storeApp.Get(ctx, "acme", blob.DigestOf([]byte("missing"))); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("missing Get error = %v, want ErrNotFound", err)
	}
	tooBig := make([]byte, blob.MaxBlobBytes+1)
	if _, err := storeApp.Put(ctx, "acme", tooBig); !errors.Is(err, blob.ErrTooLarge) {
		t.Errorf("too-large Put error = %v, want ErrTooLarge", err)
	}

	// Direct insert with a mismatched digest or size is refused by the trigger.
	wrong := blob.DigestOf([]byte("other"))
	if _, err := appPool.Exec(ctx,
		`INSERT INTO public.blobs (org_id, digest, size, data, created_at) VALUES ($1,$2,$3,$4,now())`,
		"acme", wrong[:], len(data), data); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Errorf("mismatched digest insert error = %v", err)
	}
	if _, err := appPool.Exec(ctx,
		`INSERT INTO public.blobs (org_id, digest, size, data, created_at) VALUES ($1,$2,$3,$4,now())`,
		"acme", d[:], len(data)+1, data); err == nil {
		t.Errorf("mismatched size insert succeeded")
	}

	// UPDATE, DELETE and TRUNCATE are refused even for the table owner.
	if _, err := ownerPool.Exec(ctx, `UPDATE public.blobs SET size=size WHERE org_id='acme'`); err == nil || !strings.Contains(err.Error(), "insert-only") {
		t.Errorf("owner UPDATE error = %v", err)
	}
	if _, err := ownerPool.Exec(ctx, `DELETE FROM public.blobs WHERE org_id='acme'`); err == nil || !strings.Contains(err.Error(), "insert-only") {
		t.Errorf("owner DELETE error = %v", err)
	}
	if _, err := ownerPool.Exec(ctx, `TRUNCATE public.blobs`); err == nil || !strings.Contains(err.Error(), "insert-only") {
		t.Errorf("owner TRUNCATE error = %v", err)
	}

	// mc_app has no UPDATE or DELETE grant; mc_signer can only read.
	checkPriv := func(pool *pgxpool.Pool, role, priv string) bool {
		t.Helper()
		var ok bool
		if err := pool.QueryRow(ctx, `SELECT has_table_privilege($1, 'public.blobs', $2)`, role, priv).Scan(&ok); err != nil {
			t.Fatalf("has_table_privilege(%s,%s): %v", role, priv, err)
		}
		return ok
	}
	admin := db.Pool(t)
	if checkPriv(admin, store.RoleApp, "UPDATE") || checkPriv(admin, store.RoleApp, "DELETE") || checkPriv(admin, store.RoleApp, "TRUNCATE") {
		t.Error("mc_app has UPDATE, DELETE or TRUNCATE on blobs")
	}
	if !checkPriv(admin, store.RoleApp, "SELECT") || !checkPriv(admin, store.RoleApp, "INSERT") {
		t.Error("mc_app lacks SELECT/INSERT on blobs")
	}
	if !checkPriv(admin, store.RoleSigner, "SELECT") || checkPriv(admin, store.RoleSigner, "INSERT") {
		t.Error("mc_signer blob privileges are not read-only")
	}
	if _, err := appPool.Exec(ctx, `UPDATE public.blobs SET size=size`); err == nil {
		t.Error("mc_app UPDATE succeeded")
	}

	// An owner-side corrupted row makes Get fail closed.
	if _, err := admin.Exec(ctx, `ALTER TABLE public.blobs DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	corrupted := bytes.Repeat([]byte("x"), len(data))
	if _, err := admin.Exec(ctx, `UPDATE public.blobs SET data=$1 WHERE org_id='acme' AND digest=$2`, corrupted, d[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := storeApp.Get(ctx, "acme", d); !errors.Is(err, blob.ErrDigestMismatch) {
		t.Errorf("corrupted row Get error = %v, want ErrDigestMismatch", err)
	}
}
