package store_test

// S-113: mirror_state migration, mc_mirror role and fail-closed privilege matrix.
import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func requirePGCode(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected PostgreSQL error %s, got nil", code)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code {
		t.Fatalf("error = %v, want SQLSTATE %s", err, code)
	}
}

func connectRole(t *testing.T, ctx context.Context, db *pgtest.DB, role string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(ctx, db.DSNAs(role))
	if err != nil {
		t.Fatalf("connect as %s: %v", role, err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func TestS_113_MirrorStateMigrationDefaultsAndConstraints(t *testing.T) {
	db := pgtest.NewDB(t)
	pool := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var tableCount int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM information_schema.tables
		WHERE table_schema = 'public' AND table_name = 'mirror_state'`).Scan(&tableCount); err != nil {
		t.Fatalf("check mirror_state table: %v", err)
	}
	if tableCount != 1 {
		t.Fatalf("mirror_state table count = %d, want 1", tableCount)
	}

	type colInfo struct {
		name       string
		dataType   string
		nullable   string
		defaultVal string
	}
	rows, err := pool.Query(ctx, `
		SELECT column_name, data_type, is_nullable, coalesce(column_default, '')
		FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'mirror_state'
		ORDER BY ordinal_position`)
	if err != nil {
		t.Fatalf("list mirror_state columns: %v", err)
	}
	var cols []colInfo
	for rows.Next() {
		var c colInfo
		if err := rows.Scan(&c.name, &c.dataType, &c.nullable, &c.defaultVal); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		cols = append(cols, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("list columns: %v", err)
	}
	wantCols := []string{
		"org_id", "last_seq", "last_hash", "last_manifest_key", "last_anchor_key",
		"last_success_at", "last_attempt_at", "last_error", "consecutive_failures",
	}
	if len(cols) != len(wantCols) {
		t.Fatalf("mirror_state columns = %v, want %v", cols, wantCols)
	}
	for i, want := range wantCols {
		if cols[i].name != want {
			t.Errorf("column %d = %q, want %q", i, cols[i].name, want)
		}
	}
	defaults := map[string]string{}
	nullable := map[string]string{}
	for _, c := range cols {
		defaults[c.name] = c.defaultVal
		nullable[c.name] = c.nullable
	}
	if defaults["last_seq"] == "" || !strings.Contains(defaults["last_seq"], "0") {
		t.Errorf("last_seq default = %q, want 0", defaults["last_seq"])
	}
	if defaults["consecutive_failures"] == "" || !strings.Contains(defaults["consecutive_failures"], "0") {
		t.Errorf("consecutive_failures default = %q, want 0", defaults["consecutive_failures"])
	}
	if defaults["last_hash"] != "" {
		t.Errorf("last_hash default = %q, want none", defaults["last_hash"])
	}
	for _, name := range []string{"org_id", "last_seq", "last_hash", "consecutive_failures"} {
		if nullable[name] != "NO" {
			t.Errorf("%s nullable = %q, want NO", name, nullable[name])
		}
	}
	for _, name := range []string{"last_manifest_key", "last_anchor_key", "last_success_at", "last_attempt_at", "last_error"} {
		if nullable[name] != "YES" {
			t.Errorf("%s nullable = %q, want YES", name, nullable[name])
		}
	}

	// Defaults and check constraints.
	_, err = pool.Exec(ctx, `INSERT INTO public.mirror_state (org_id, last_hash) VALUES ('acme', decode(repeat('00', 32), 'hex'))`)
	if err != nil {
		t.Fatalf("insert default mirror_state: %v", err)
	}
	var lastSeq int64
	var failures int
	var lastManifest, lastError *string
	var lastSuccess, lastAttempt *time.Time
	if err := pool.QueryRow(ctx, `
		SELECT last_seq, consecutive_failures, last_manifest_key, last_error, last_success_at, last_attempt_at
		FROM public.mirror_state WHERE org_id = 'acme'`).
		Scan(&lastSeq, &failures, &lastManifest, &lastError, &lastSuccess, &lastAttempt); err != nil {
		t.Fatalf("read defaults: %v", err)
	}
	if lastSeq != 0 || failures != 0 || lastManifest != nil || lastError != nil || lastSuccess != nil || lastAttempt != nil {
		t.Errorf("defaults = seq=%d failures=%d manifest=%v error=%v success=%v attempt=%v",
			lastSeq, failures, lastManifest, lastError, lastSuccess, lastAttempt)
	}

	badCases := []struct {
		name string
		sql  string
		code string
	}{
		{"missing hash", `INSERT INTO public.mirror_state (org_id) VALUES ('x')`, "23502"},
		{"empty org", `INSERT INTO public.mirror_state (org_id, last_hash) VALUES ('', decode(repeat('00', 32), 'hex'))`, "23514"},
		{"long org", `INSERT INTO public.mirror_state (org_id, last_hash) VALUES (repeat('a', 256), decode(repeat('00', 32), 'hex'))`, "23514"},
		{"short hash", `INSERT INTO public.mirror_state (org_id, last_hash) VALUES ('x', decode(repeat('00', 31), 'hex'))`, "23514"},
		{"long hash", `INSERT INTO public.mirror_state (org_id, last_hash) VALUES ('x', decode(repeat('00', 33), 'hex'))`, "23514"},
		{"negative seq", `INSERT INTO public.mirror_state (org_id, last_seq, last_hash) VALUES ('x', -1, decode(repeat('00', 32), 'hex'))`, "23514"},
		{"negative failures", `INSERT INTO public.mirror_state (org_id, last_hash, consecutive_failures) VALUES ('x', decode(repeat('00', 32), 'hex'), -1)`, "23514"},
		{"update negative seq", `UPDATE public.mirror_state SET last_seq = -1 WHERE org_id = 'acme'`, "23514"},
		{"update short hash", `UPDATE public.mirror_state SET last_hash = decode(repeat('00', 31), 'hex') WHERE org_id = 'acme'`, "23514"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := pool.Exec(ctx, tc.sql)
			requirePGCode(t, err, tc.code)
		})
	}

	// Re-running goose is idempotent and includes 00019.
	ownerDSN, err := store.DSNAs(db.DSN, store.RoleOwner)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, ownerDSN); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	var applied int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM goose_db_version WHERE version_id = 19 AND is_applied`).Scan(&applied); err != nil {
		t.Fatalf("check goose 19: %v", err)
	}
	if applied != 1 {
		t.Errorf("goose version 19 applied count = %d, want 1", applied)
	}
}

func TestS_113_MirrorRoleAttributesAndFailClosedMembership(t *testing.T) {
	db := pgtest.NewDB(t)
	pool := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
		return store.EnsureRoles(ctx, c)
	}); err != nil {
		t.Fatalf("EnsureRoles: %v", err)
	}
	var super, createRole, createDB, repl, bypass, canLogin bool
	var password *string
	if err := pool.QueryRow(ctx, `
		SELECT r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolreplication,
		       r.rolbypassrls, r.rolcanlogin, a.rolpassword
		FROM pg_catalog.pg_roles r
		LEFT JOIN pg_catalog.pg_authid a ON a.oid = r.oid
		WHERE r.rolname = $1`, store.RoleMirror).
		Scan(&super, &createRole, &createDB, &repl, &bypass, &canLogin, &password); err != nil {
		t.Fatalf("inspect mc_mirror: %v", err)
	}
	if super || createRole || createDB || repl || bypass || !canLogin {
		t.Errorf("mc_mirror attributes super=%v createrole=%v createdb=%v replication=%v bypassrls=%v login=%v",
			super, createRole, createDB, repl, bypass, canLogin)
	}
	if password != nil {
		t.Errorf("mc_mirror has a password (rolpassword is not NULL)")
	}

	suffix := fmt.Sprintf("%d_%d", os.Getpid(), time.Now().UnixNano())
	name := func(part string) string { return "mc_tm_" + part + "_" + suffix }
	var cleanup []string
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer ccancel()
		for i := len(cleanup) - 1; i >= 0; i-- {
			_, _ = pool.Exec(cctx, "DROP ROLE IF EXISTS "+pgx.Identifier{cleanup[i]}.Sanitize())
		}
	})
	create := func(role, attrs string) {
		cleanup = append(cleanup, role)
		if _, err := pool.Exec(ctx, "CREATE ROLE "+pgx.Identifier{role}.Sanitize()+attrs); err != nil {
			t.Fatalf("create scratch role %s: %v", role, err)
		}
	}

	// Dangerous attributes on the mirror role are refused with no partial set.
	for _, tc := range []struct {
		name  string
		attrs string
		want  string
	}{
		{"createrole", " LOGIN CREATEROLE", "CREATEROLE"},
		{"superuser", " LOGIN SUPERUSER", "SUPERUSER"},
	} {
		t.Run("mirror-"+tc.name, func(t *testing.T) {
			badMirror := name("bad" + tc.name)
			create(badMirror, tc.attrs)
			roles := store.Roles{
				Owner: name("bo" + tc.name), App: name("ba" + tc.name),
				Signer: name("bs" + tc.name), Mirror: badMirror,
				Worker: name("bw" + tc.name),
			}
			err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
				return store.EnsureRolesNamed(ctx, c, roles)
			})
			if err == nil {
				t.Fatalf("EnsureRolesNamed accepted mirror with %s", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want mention of %s", err, tc.want)
			}
			var exists bool
			if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, roles.Owner).Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if exists {
				t.Errorf("refused EnsureRolesNamed still created %s", roles.Owner)
			}
		})
	}

	// Mirror membership in another runtime role or built-in role is refused.
	t.Run("mirror-member-of-owner", func(t *testing.T) {
		mem := name("memowner")
		create(mem, " LOGIN")
		if _, err := pool.Exec(ctx, "GRANT "+store.RoleOwner+" TO "+pgx.Identifier{mem}.Sanitize()); err != nil {
			t.Fatalf("grant owner: %v", err)
		}
		roles := store.Roles{Owner: store.RoleOwner, App: name("moapp"), Signer: name("mosigner"), Mirror: mem, Worker: name("moworker")}
		if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
			return store.EnsureRolesNamed(ctx, c, roles)
		}); err == nil || !strings.Contains(err.Error(), "member of") {
			t.Errorf("EnsureRolesNamed accepted mirror member of mc_owner: %v", err)
		}
	})
	t.Run("mirror-member-of-app", func(t *testing.T) {
		appRole := name("crossapp")
		mirrorRole := name("crossmirror")
		create(appRole, " LOGIN")
		create(mirrorRole, " LOGIN")
		if _, err := pool.Exec(ctx, "GRANT "+pgx.Identifier{appRole}.Sanitize()+" TO "+pgx.Identifier{mirrorRole}.Sanitize()); err != nil {
			t.Fatalf("grant cross: %v", err)
		}
		roles := store.Roles{Owner: name("crossowner"), App: appRole, Signer: name("crosssigner"), Mirror: mirrorRole, Worker: name("crossworker")}
		if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
			return store.EnsureRolesNamed(ctx, c, roles)
		}); err == nil || !strings.Contains(err.Error(), "member of") {
			t.Errorf("EnsureRolesNamed accepted mirror member of app: %v", err)
		}
	})
	t.Run("app-member-of-mirror", func(t *testing.T) {
		mirrorRole := name("crossmirror2")
		appRole := name("crossapp2")
		create(mirrorRole, " LOGIN")
		create(appRole, " LOGIN")
		if _, err := pool.Exec(ctx, "GRANT "+pgx.Identifier{mirrorRole}.Sanitize()+" TO "+pgx.Identifier{appRole}.Sanitize()); err != nil {
			t.Fatalf("grant cross: %v", err)
		}
		roles := store.Roles{Owner: name("crossowner2"), App: appRole, Signer: name("crosssigner2"), Mirror: mirrorRole, Worker: name("crossworker2")}
		if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
			return store.EnsureRolesNamed(ctx, c, roles)
		}); err == nil || !strings.Contains(err.Error(), "member of") {
			t.Errorf("EnsureRolesNamed accepted app member of mirror: %v", err)
		}
	})

	// Pairwise distinct name validation covers the mirror name.
	dup := store.Roles{Owner: store.RoleOwner, App: store.RoleApp, Signer: store.RoleSigner, Mirror: store.RoleSigner, Worker: store.RoleWorker}
	if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
		return store.EnsureRolesNamed(ctx, c, dup)
	}); err == nil || !strings.Contains(err.Error(), "distinct") {
		t.Errorf("EnsureRolesNamed accepted duplicate mirror/signer name: %v", err)
	}
}

func TestS_113_MirrorPrivilegeMatrix(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Seed one event/head pair and a mirror_state row for actual DML tests.
	app := db.PoolAs(t, store.RoleApp)
	body := []byte(`{"actor":"tester","at":"2026-12-19T12:00:00.123456Z","org":"acme","payload":{"i":1},"seq":1,"subject":"s","type":"fixture.added","v":1,"writer":"mc_app"}`)
	var hash []byte
	if err := admin.QueryRow(ctx, `SELECT pg_catalog.sha256(decode(repeat('00', 32), 'hex') || $1)`, body).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var headSeq int64
	var headHash []byte
	if err := tx.QueryRow(ctx, `SELECT seq, hash FROM public.mc_lock_head('acme')`).Scan(&headSeq, &headHash); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("lock head: %v", err)
	}
	if headSeq != 0 || len(headHash) != 32 {
		_ = tx.Rollback(ctx)
		t.Fatalf("unexpected initial head %d/%d", headSeq, len(headHash))
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO public.events (org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash)
		VALUES ('acme', 1, '2026-12-19T12:00:00.123456Z', 'fixture.added', 'tester', 's', 'mc_app', $1,
		        decode(repeat('00', 32), 'hex'), $2)`, body, hash); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("insert event as mc_app: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit seed event: %v", err)
	}
	if _, err := admin.Exec(ctx, `INSERT INTO public.mirror_state (org_id, last_hash) VALUES ('acme', decode(repeat('00', 32), 'hex'))`); err != nil {
		t.Fatalf("seed mirror_state: %v", err)
	}

	// Privilege matrix through has_table_privilege and schema checks.
	type privCase struct {
		role, table, priv string
		want              bool
	}
	cases := []privCase{
		{store.RoleMirror, "events", "SELECT", true},
		{store.RoleMirror, "events", "INSERT", false},
		{store.RoleMirror, "events", "UPDATE", false},
		{store.RoleMirror, "events", "DELETE", false},
		{store.RoleMirror, "event_heads", "SELECT", true},
		{store.RoleMirror, "event_heads", "INSERT", false},
		{store.RoleMirror, "event_heads", "UPDATE", false},
		{store.RoleMirror, "event_heads", "DELETE", false},
		{store.RoleMirror, "mirror_state", "SELECT", true},
		{store.RoleMirror, "mirror_state", "INSERT", true},
		{store.RoleMirror, "mirror_state", "UPDATE", true},
		{store.RoleMirror, "mirror_state", "DELETE", false},
		{store.RoleMirror, "blobs", "SELECT", false},
		{store.RoleMirror, "api_tokens", "SELECT", false},
		{store.RoleMirror, "proposals", "SELECT", false},
		{store.RoleMirror, "river_job", "SELECT", false},
		{store.RoleApp, "mirror_state", "SELECT", true},
		{store.RoleApp, "mirror_state", "INSERT", false},
		{store.RoleApp, "mirror_state", "UPDATE", false},
		{store.RoleApp, "mirror_state", "DELETE", false},
		{store.RoleSigner, "mirror_state", "SELECT", false},
		{store.RoleSigner, "mirror_state", "INSERT", false},
		{store.RoleSigner, "mirror_state", "UPDATE", false},
		{store.RoleSigner, "mirror_state", "DELETE", false},
		{store.RoleSigner, "events", "SELECT", true},
		{store.RoleSigner, "events", "INSERT", true},
	}
	for _, tc := range cases {
		var got bool
		if err := admin.QueryRow(ctx, `SELECT pg_catalog.has_table_privilege($1::name, $2::text, $3::text)`, tc.role, "public."+tc.table, tc.priv).Scan(&got); err != nil {
			t.Fatalf("has_table_privilege(%s,%s,%s): %v", tc.role, tc.table, tc.priv, err)
		}
		if got != tc.want {
			t.Errorf("has_table_privilege(%s,%s,%s) = %v, want %v", tc.role, tc.table, tc.priv, got, tc.want)
		}
	}
	var publicGrants int
	if err := admin.QueryRow(ctx, `
		SELECT count(*) FROM information_schema.table_privileges
		WHERE table_schema = 'public' AND table_name = 'mirror_state' AND grantee = 'PUBLIC'`).Scan(&publicGrants); err != nil {
		t.Fatal(err)
	}
	if publicGrants != 0 {
		t.Errorf("PUBLIC has %d privileges on mirror_state, want 0", publicGrants)
	}
	for _, role := range []string{store.RoleApp, store.RoleSigner, store.RoleMirror, store.RoleWorker} {
		var usage, create bool
		if err := admin.QueryRow(ctx, `SELECT pg_catalog.has_schema_privilege($1::name, 'public', 'USAGE'), pg_catalog.has_schema_privilege($1::name, 'public', 'CREATE')`, role).Scan(&usage, &create); err != nil {
			t.Fatal(err)
		}
		if !usage || create {
			t.Errorf("role %s public schema usage=%v create=%v, want true/false", role, usage, create)
		}
	}

	// Actual behavior as mc_mirror.
	mirrorConn := connectRole(t, ctx, db, store.RoleMirror)
	var n int
	if err := mirrorConn.QueryRow(ctx, `SELECT count(*) FROM public.events`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("mc_mirror SELECT events: n=%d err=%v", n, err)
	}
	if err := mirrorConn.QueryRow(ctx, `SELECT count(*) FROM public.event_heads`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("mc_mirror SELECT event_heads: n=%d err=%v", n, err)
	}
	if _, err := mirrorConn.Exec(ctx, `INSERT INTO public.mirror_state (org_id, last_hash) VALUES ('beta', decode(repeat('00', 32), 'hex'))`); err != nil {
		t.Fatalf("mc_mirror INSERT mirror_state: %v", err)
	}
	if _, err := mirrorConn.Exec(ctx, `UPDATE public.mirror_state SET last_seq = 1, last_error = NULL WHERE org_id = 'beta'`); err != nil {
		t.Fatalf("mc_mirror UPDATE mirror_state: %v", err)
	}
	mirrorDenied := []string{
		`DELETE FROM public.mirror_state WHERE org_id = 'beta'`,
		`INSERT INTO public.events (org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash) VALUES ('acme', 2, now(), 'fixture.added', 'a', 's', 'mc_mirror', '{}', decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))`,
		`UPDATE public.events SET actor = 'x' WHERE org_id = 'acme'`,
		`DELETE FROM public.events WHERE org_id = 'acme'`,
		`SELECT count(*) FROM public.blobs`,
		`SELECT count(*) FROM public.api_tokens`,
		`SELECT count(*) FROM public.river_job`,
		`SELECT count(*) FROM public.proposals`,
		`CREATE TABLE public.mirror_bad (x int)`,
	}
	for _, stmt := range mirrorDenied {
		if _, err := mirrorConn.Exec(ctx, stmt); err == nil {
			t.Errorf("mc_mirror unexpectedly succeeded: %s", stmt)
		} else {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code != "42501" {
				t.Errorf("mc_mirror denied %q with code %s (%v), want 42501", stmt, pgErr.Code, err)
			}
		}
	}

	// Actual behavior as mc_app: SELECT mirror_state only.
	appConn := connectRole(t, ctx, db, store.RoleApp)
	if err := appConn.QueryRow(ctx, `SELECT count(*) FROM public.mirror_state`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("mc_app SELECT mirror_state: n=%d err=%v", n, err)
	}
	for _, stmt := range []string{
		`INSERT INTO public.mirror_state (org_id, last_hash) VALUES ('gamma', decode(repeat('00', 32), 'hex'))`,
		`UPDATE public.mirror_state SET last_error = 'x' WHERE org_id = 'acme'`,
		`DELETE FROM public.mirror_state WHERE org_id = 'acme'`,
	} {
		_, err := appConn.Exec(ctx, stmt)
		requirePGCode(t, err, "42501")
	}

	// mc_signer has nothing on mirror_state; PUBLIC likewise.
	signerConn := connectRole(t, ctx, db, store.RoleSigner)
	if _, err := signerConn.Exec(ctx, `SELECT count(*) FROM public.mirror_state`); err == nil {
		t.Error("mc_signer SELECT mirror_state succeeded")
	} else {
		requirePGCode(t, err, "42501")
	}
}
