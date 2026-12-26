package store_test

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/db/migrations"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_10_5_EveryTableHasOrgID(t *testing.T) {
	db := pgtest.NewDB(t)
	pool := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	rows, err := pool.Query(ctx, `
		SELECT table_name
		FROM information_schema.tables
		WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
		ORDER BY table_name`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table: %v", err)
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("list tables: %v", err)
	}

	seenGoose := false
	seenEvents := false
	// The named org_id exceptions: goose's bookkeeping table and River's
	// tables (change-log row; every job's args carry org).
	orglessExceptions := map[string]bool{
		"goose_db_version":   true,
		"river_job":          true,
		"river_leader":       true,
		"river_migration":    true,
		"river_notification": true,
		"river_queue":        true,
	}
	seenExceptions := map[string]bool{}
	for _, table := range tables {
		if orglessExceptions[table] {
			if table == "goose_db_version" {
				seenGoose = true
			}
			seenExceptions[table] = true
			continue
		}
		if table == "events" {
			seenEvents = true
		}
		var hasOrg bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = 'public' AND table_name = $1
				  AND column_name = 'org_id' AND data_type = 'text' AND is_nullable = 'NO'
			)`, table).Scan(&hasOrg); err != nil {
			t.Fatalf("check org_id on %s: %v", table, err)
		}
		if !hasOrg {
			t.Errorf("table %s has no org_id text NOT NULL column", table)
		}
		var pkFirst string
		if err := pool.QueryRow(ctx, `
			SELECT kcu.column_name
			FROM information_schema.table_constraints tc
			JOIN information_schema.key_column_usage kcu
			  ON tc.constraint_name = kcu.constraint_name
			 AND tc.table_schema = kcu.table_schema
			 AND tc.table_name = kcu.table_name
			WHERE tc.table_schema = 'public' AND tc.table_name = $1
			  AND tc.constraint_type = 'PRIMARY KEY'
			  AND kcu.ordinal_position = 1`, table).Scan(&pkFirst); err != nil {
			t.Errorf("table %s primary key does not lead with org_id: %v", table, err)
		} else if pkFirst != "org_id" {
			t.Errorf("table %s primary key starts with %q, want org_id", table, pkFirst)
		}
	}
	if !seenGoose {
		t.Error("goose_db_version table not found")
	}
	for table := range orglessExceptions {
		if !seenExceptions[table] {
			t.Errorf("expected org_id exception table %s not found", table)
		}
	}
	if !seenEvents {
		t.Error("events table not found")
	}
	if len(tables) < 3 {
		t.Errorf("found only %d tables: %v", len(tables), tables)
	}
}

func TestS_10_5_MigrationsRunWithGoose(t *testing.T) {
	db := pgtest.NewDB(t)
	pool := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	entries, err := migrations.FS.ReadDir(".")
	if err != nil {
		t.Fatalf("read embedded migrations: %v", err)
	}
	namePattern := regexp.MustCompile(`^([0-9]+)_.*\.sql$`)
	var want []int64
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		m := namePattern.FindStringSubmatch(entry.Name())
		if m == nil {
			continue
		}
		v, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil {
			t.Fatalf("parse migration version %s: %v", entry.Name(), err)
		}
		want = append(want, v)
	}
	if len(want) == 0 {
		t.Fatal("no embedded migrations found")
	}

	readApplied := func() []int64 {
		rows, err := pool.Query(ctx, `SELECT version_id FROM goose_db_version WHERE is_applied AND version_id > 0 ORDER BY version_id`)
		if err != nil {
			t.Fatalf("query goose_db_version: %v", err)
		}
		defer rows.Close()
		var got []int64
		for rows.Next() {
			var v int64
			if err := rows.Scan(&v); err != nil {
				t.Fatalf("scan goose version: %v", err)
			}
			got = append(got, v)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("query goose_db_version: %v", err)
		}
		return got
	}
	got := readApplied()
	sort.Slice(want, func(i, j int) bool { return want[i] < want[j] })
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("goose applied versions = %v, want %v", got, want)
	}

	ownerDSN, err := store.DSNAs(db.DSN, store.RoleOwner)
	if err != nil {
		t.Fatalf("rewrite owner DSN: %v", err)
	}
	if err := store.Migrate(ctx, ownerDSN); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if got2 := readApplied(); fmt.Sprint(got2) != fmt.Sprint(got) {
		t.Errorf("second Migrate changed applied versions: %v, want %v", got2, got)
	}
}

func TestS_10_5_EnsureRolesIdempotentAndStrict(t *testing.T) {
	db := pgtest.NewDB(t)
	pool := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire admin connection: %v", err)
	}
	if err := store.EnsureRoles(ctx, conn.Conn()); err != nil {
		conn.Release()
		t.Fatalf("EnsureRoles first run: %v", err)
	}
	if err := store.EnsureRoles(ctx, conn.Conn()); err != nil {
		conn.Release()
		t.Fatalf("EnsureRoles second run: %v", err)
	}
	conn.Release()

	suffix := fmt.Sprintf("%d_%d", os.Getpid(), time.Now().UnixNano())
	roleName := func(part string) string { return "mc_t_" + part + "_" + suffix }
	var cleanup []string
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer ccancel()
		for i := len(cleanup) - 1; i >= 0; i-- {
			_, _ = pool.Exec(cctx, "DROP ROLE IF EXISTS "+pgx.Identifier{cleanup[i]}.Sanitize())
		}
	})
	create := func(name, attrs string) {
		cleanup = append(cleanup, name)
		if _, err := pool.Exec(ctx, "CREATE ROLE "+pgx.Identifier{name}.Sanitize()+attrs); err != nil {
			t.Fatalf("create scratch role %s: %v", name, err)
		}
	}

	owner := roleName("owner")
	app := roleName("app")
	signer := roleName("signer")
	mirror := roleName("mirror")
	worker := roleName("worker")
	roles := store.Roles{Owner: owner, App: app, Signer: signer, Mirror: mirror, Worker: worker}
	cleanup = append(cleanup, owner, app, signer, mirror, worker)
	if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
		return store.EnsureRolesNamed(ctx, c, roles)
	}); err != nil {
		t.Fatalf("EnsureRolesNamed create: %v", err)
	}
	if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
		return store.EnsureRolesNamed(ctx, c, roles)
	}); err != nil {
		t.Fatalf("EnsureRolesNamed second run: %v", err)
	}
	for _, name := range []string{owner, app, signer, mirror, worker} {
		var super, createRole, createDB, replication, bypass, canLogin bool
		if err := pool.QueryRow(ctx, `
			SELECT rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls, rolcanlogin
			FROM pg_roles WHERE rolname = $1`, name,
		).Scan(&super, &createRole, &createDB, &replication, &bypass, &canLogin); err != nil {
			t.Fatalf("inspect scratch role %s: %v", name, err)
		}
		if super || createRole || createDB || replication || bypass || !canLogin {
			t.Errorf("role %s attributes super=%v createrole=%v createdb=%v replication=%v bypassrls=%v login=%v",
				name, super, createRole, createDB, replication, bypass, canLogin)
		}
	}

	bad := roleName("bad")
	create(bad, " LOGIN CREATEDB")
	badRoles := store.Roles{Owner: roleName("badowner"), App: bad, Signer: roleName("badsigner"), Mirror: roleName("badmirror"), Worker: roleName("badworker")}
	if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
		return store.EnsureRolesNamed(ctx, c, badRoles)
	}); err == nil {
		t.Error("EnsureRolesNamed accepted a role with CREATEDB")
	} else if !strings.Contains(err.Error(), "CREATEDB") {
		t.Errorf("error = %v, want mention of CREATEDB", err)
	}
	var badOwnerExists bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, badRoles.Owner).Scan(&badOwnerExists); err != nil {
		t.Fatalf("check partial role creation: %v", err)
	}
	if badOwnerExists {
		t.Errorf("refused EnsureRolesNamed still created %s", badRoles.Owner)
	}

	member := roleName("member")
	create(member, " LOGIN")
	if _, err := pool.Exec(ctx, "GRANT "+store.RoleOwner+" TO "+pgx.Identifier{member}.Sanitize()); err != nil {
		t.Fatalf("grant mc_owner to scratch role: %v", err)
	}
	memberRoles := store.Roles{Owner: store.RoleOwner, App: member, Signer: roleName("memsigner"), Mirror: roleName("memmirror"), Worker: roleName("memworker")}
	if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
		return store.EnsureRolesNamed(ctx, c, memberRoles)
	}); err == nil {
		t.Error("EnsureRolesNamed accepted a role that is a member of mc_owner")
	}

	repl := roleName("repl")
	create(repl, " LOGIN REPLICATION")
	replRoles := store.Roles{Owner: roleName("replowner"), App: repl, Signer: roleName("replsigner"), Mirror: roleName("replmirror"), Worker: roleName("replworker")}
	if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
		return store.EnsureRolesNamed(ctx, c, replRoles)
	}); err == nil {
		t.Error("EnsureRolesNamed accepted a role with REPLICATION")
	} else if !strings.Contains(err.Error(), "REPLICATION") {
		t.Errorf("error = %v, want mention of REPLICATION", err)
	}

	privMember := roleName("privmember")
	create(privMember, " LOGIN")
	if _, err := pool.Exec(ctx, "GRANT pg_write_all_data TO "+pgx.Identifier{privMember}.Sanitize()); err != nil {
		t.Fatalf("grant pg_write_all_data to scratch role: %v", err)
	}
	privRoles := store.Roles{Owner: roleName("privowner"), App: privMember, Signer: roleName("privsigner"), Mirror: roleName("privmirror"), Worker: roleName("privworker")}
	if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
		return store.EnsureRolesNamed(ctx, c, privRoles)
	}); err == nil {
		t.Error("EnsureRolesNamed accepted a role that is a member of pg_write_all_data")
	} else if !strings.Contains(err.Error(), "pg_write_all_data") {
		t.Errorf("error = %v, want mention of pg_write_all_data", err)
	}

	for _, tc := range []struct {
		name string
		// granted is granted to member; create granted first so reverse-order
		// cleanup drops member before granted.
		granted string
		member  string
	}{
		{"app-member-of-signer", roleName("crosssigner"), roleName("crossapp")},
		{"signer-member-of-app", roleName("crossapp2"), roleName("crosssigner2")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			granted := tc.granted
			member := tc.member
			create(granted, " LOGIN")
			create(member, " LOGIN")
			if _, err := pool.Exec(ctx,
				"GRANT "+pgx.Identifier{granted}.Sanitize()+" TO "+pgx.Identifier{member}.Sanitize(),
			); err != nil {
				t.Fatalf("grant %s to %s: %v", granted, member, err)
			}
			roles := store.Roles{Owner: roleName("crossowner"), App: member, Signer: granted, Mirror: roleName("crossmirror"), Worker: roleName("crossworker")}
			if tc.name == "signer-member-of-app" {
				roles.App, roles.Signer = granted, member
			}
			if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
				return store.EnsureRolesNamed(ctx, c, roles)
			}); err == nil {
				t.Errorf("EnsureRolesNamed accepted %s", tc.name)
			} else if !strings.Contains(err.Error(), "member of") {
				t.Errorf("error = %v, want mention of membership", err)
			}
		})
	}
}

func withAdminConn(ctx context.Context, t *testing.T, pool *pgxpool.Pool, fn func(*pgx.Conn) error) error {
	t.Helper()
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire admin connection: %v", err)
	}
	defer conn.Release()
	return fn(conn.Conn())
}

func TestS_10_5_RealPostgres(t *testing.T) {
	db := pgtest.NewDB(t)
	pool := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var version string
	if err := pool.QueryRow(ctx, `SHOW server_version`).Scan(&version); err != nil {
		t.Fatalf("show server_version: %v", err)
	}
	if !regexp.MustCompile(`^18\.`).MatchString(version) {
		t.Errorf("server_version = %q, want 18.x", version)
	}
	var socketOnly bool
	if err := pool.QueryRow(ctx, `SELECT inet_server_addr() IS NULL`).Scan(&socketOnly); err != nil {
		t.Fatalf("check socket connection: %v", err)
	}
	if !socketOnly {
		t.Error("connection is not over the Unix socket (inet_server_addr is not NULL)")
	}
}
