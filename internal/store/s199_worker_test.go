package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// TestS_199_8_McWorkerRoleAttributesAndMembership covers the mc_worker role
// attributes and fail-closed EnsureRolesNamed checks.
func TestS_199_8_McWorkerRoleAttributesAndMembership(t *testing.T) {
	db := pgtest.NewDB(t)
	pool := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var super, createRole, createDB, repl, bypass, canLogin bool
	var password *string
	if err := pool.QueryRow(ctx, `
		SELECT r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolreplication,
		       r.rolbypassrls, r.rolcanlogin, a.rolpassword
		FROM pg_catalog.pg_roles r
		LEFT JOIN pg_catalog.pg_authid a ON a.oid = r.oid
		WHERE r.rolname = $1`, store.RoleWorker).
		Scan(&super, &createRole, &createDB, &repl, &bypass, &canLogin, &password); err != nil {
		t.Fatalf("inspect mc_worker: %v", err)
	}
	if super || createRole || createDB || repl || bypass || !canLogin {
		t.Errorf("mc_worker attributes super=%v createrole=%v createdb=%v replication=%v bypassrls=%v login=%v",
			super, createRole, createDB, repl, bypass, canLogin)
	}
	if password != nil {
		t.Error("mc_worker has a password (rolpassword is not NULL)")
	}
	for _, other := range []string{store.RoleOwner, store.RoleApp, store.RoleSigner, store.RoleMirror} {
		var member bool
		if err := pool.QueryRow(ctx, `SELECT pg_catalog.pg_has_role($1::name, $2::name, 'MEMBER')`, store.RoleWorker, other).Scan(&member); err != nil {
			t.Fatalf("membership %s in %s: %v", store.RoleWorker, other, err)
		}
		if member {
			t.Errorf("%s is a member of %s", store.RoleWorker, other)
		}
	}

	suffix := time.Now().UnixNano()
	unique := func(part string) string { return "mc_tw_" + part + "_" + itoa64(suffix) }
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
	baseRoles := func(tag string) store.Roles {
		return store.Roles{
			Owner: unique("owner" + tag), App: unique("app" + tag),
			Signer: unique("signer" + tag), Mirror: unique("mirror" + tag),
			Worker: unique("worker" + tag),
		}
	}

	t.Run("worker dangerous attributes refused without partial creation", func(t *testing.T) {
		for _, tc := range []struct{ attr, want string }{
			{" LOGIN SUPERUSER", "SUPERUSER"},
			{" LOGIN CREATEDB", "CREATEDB"},
			{" LOGIN CREATEROLE", "CREATEROLE"},
			{" LOGIN REPLICATION", "REPLICATION"},
			{" LOGIN BYPASSRLS", "BYPASSRLS"},
			{" NOLOGIN", "not LOGIN"},
		} {
			tag := strings.ReplaceAll(strings.TrimSpace(tc.attr), " ", "_")
			bad := unique("bad" + tag)
			create(bad, tc.attr)
			roles := baseRoles("bad" + tag)
			roles.Worker = bad
			err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
				return store.EnsureRolesNamed(ctx, c, roles)
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("EnsureRolesNamed(worker %s) = %v, want mention %s", tc.attr, err, tc.want)
			}
			var exists bool
			if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, roles.Owner).Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if exists {
				t.Errorf("refused EnsureRolesNamed created %s", roles.Owner)
			}
		}
	})

	t.Run("worker membership refused", func(t *testing.T) {
		for _, granted := range []string{store.RoleOwner, store.RoleApp, store.RoleSigner, store.RoleMirror} {
			worker := unique("memworker" + strings.TrimPrefix(granted, "mc_"))
			create(worker, " LOGIN")
			if _, err := pool.Exec(ctx, "GRANT "+pgx.Identifier{granted}.Sanitize()+" TO "+pgx.Identifier{worker}.Sanitize()); err != nil {
				t.Fatalf("grant %s: %v", granted, err)
			}
			roles := baseRoles("mem" + strings.TrimPrefix(granted, "mc_"))
			roles.Worker = worker
			err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
				return store.EnsureRolesNamed(ctx, c, roles)
			})
			if err == nil || !strings.Contains(err.Error(), "member of") {
				t.Errorf("EnsureRolesNamed accepted worker member of %s: %v", granted, err)
			}
		}
	})

	t.Run("duplicate name and empty worker name refused", func(t *testing.T) {
		dup := store.Roles{Owner: store.RoleOwner, App: store.RoleApp, Signer: store.RoleSigner, Mirror: store.RoleMirror, Worker: store.RoleApp}
		if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
			return store.EnsureRolesNamed(ctx, c, dup)
		}); err == nil || !strings.Contains(err.Error(), "distinct") {
			t.Errorf("EnsureRolesNamed duplicate worker/app = %v, want distinct error", err)
		}
		empty := store.Roles{Owner: store.RoleOwner, App: store.RoleApp, Signer: store.RoleSigner, Mirror: store.RoleMirror}
		if err := withAdminConn(ctx, t, pool, func(c *pgx.Conn) error {
			return store.EnsureRolesNamed(ctx, c, empty)
		}); err == nil || !strings.Contains(err.Error(), "invalid role name") {
			t.Errorf("EnsureRolesNamed empty worker = %v, want invalid role name", err)
		}
	})
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// TestS_199_8_McWorkerGrantMatrix is the full object/function/sequence/type
// privilege matrix for mc_worker.
func TestS_199_8_McWorkerGrantMatrix(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin := db.Pool(t)

	expectedTables := map[string]map[string]bool{
		"events":             {"SELECT": true, "INSERT": true},
		"blobs":              {"SELECT": true, "INSERT": true},
		"runs":               {"SELECT": true, "INSERT": true},
		"verdicts":           {"SELECT": true, "INSERT": true},
		"decisions":          {"SELECT": true},
		"river_job":          {"SELECT": true, "INSERT": true, "UPDATE": true},
		"river_queue":        {"SELECT": true, "INSERT": true, "UPDATE": true},
		"event_heads":        {},
		"signer_facts":       {},
		"api_tokens":         {},
		"policy_versions":    {},
		"gate_rp":            {},
		"persons":            {},
		"credentials":        {},
		"nonce_uses":         {},
		"sessions":           {},
		"enroll_invites":     {},
		"enroll_challenges":  {},
		"release_requests":   {},
		"api_idempotency":    {},
		"proposals":          {},
		"proposal_approvals": {},
		"person_access":      {},
		"repo_identities":    {},
		"mirror_state":       {},
		"river_leader":       {},
		"river_notification": {},
		"river_migration":    {},
		"goose_db_version":   {},
	}
	privs := []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
	rows, err := admin.Query(ctx, `
		SELECT table_name FROM information_schema.tables
		WHERE table_schema = 'public' AND table_type IN ('BASE TABLE', 'VIEW')
		ORDER BY table_name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	for _, table := range tables {
		want, ok := expectedTables[table]
		if !ok {
			t.Errorf("unexpected table/view %q in public; declare its mc_worker grant", table)
			continue
		}
		delete(expectedTables, table)
		for _, priv := range privs {
			var has bool
			if err := admin.QueryRow(ctx, `SELECT pg_catalog.has_table_privilege('mc_worker', $1, $2)`,
				"public."+pgx.Identifier{table}.Sanitize(), priv).Scan(&has); err != nil {
				t.Fatalf("has_table_privilege(mc_worker,%s,%s): %v", table, priv, err)
			}
			if has != want[priv] {
				t.Errorf("mc_worker %s on %s = %v, want %v", priv, table, has, want[priv])
			}
		}
	}
	for table := range expectedTables {
		t.Errorf("expected table/view %q not found in public", table)
	}

	// Sequences: only river_job_id_seq USAGE (no SELECT/UPDATE, no
	// river_notification_id_seq).
	type seqCase struct {
		name                string
		usage, select_, upd bool
	}
	for _, tc := range []seqCase{
		{"river_job_id_seq", true, false, false},
		{"river_notification_id_seq", false, false, false},
	} {
		var usage, sel, upd bool
		if err := admin.QueryRow(ctx, `
			SELECT pg_catalog.has_sequence_privilege('mc_worker', $1, 'USAGE'),
			       pg_catalog.has_sequence_privilege('mc_worker', $1, 'SELECT'),
			       pg_catalog.has_sequence_privilege('mc_worker', $1, 'UPDATE')`,
			"public."+tc.name).Scan(&usage, &sel, &upd); err != nil {
			t.Fatalf("sequence privilege %s: %v", tc.name, err)
		}
		if usage != tc.usage || sel != tc.select_ || upd != tc.upd {
			t.Errorf("mc_worker %s USAGE/SELECT/UPDATE = %v/%v/%v, want %v/%v/%v",
				tc.name, usage, sel, upd, tc.usage, tc.select_, tc.upd)
		}
	}
	var typeUsage bool
	if err := admin.QueryRow(ctx, `SELECT pg_catalog.has_type_privilege('mc_worker', 'public.river_job_state', 'USAGE')`).Scan(&typeUsage); err != nil {
		t.Fatal(err)
	}
	if !typeUsage {
		t.Error("mc_worker lacks USAGE on type river_job_state")
	}

	expectedFuncs := map[string]bool{
		"mc_lock_head(text)":                               true,
		"mc_lock_decision(text, text)":                     true,
		"river_job_state_in_bitmask(bit, river_job_state)": true,
		"events_before_insert()":                           false,
		"events_refuse_change()":                           false,
		"event_heads_guard()":                              false,
		"blobs_before_insert()":                            false,
		"blobs_refuse_change()":                            false,
	}
	frows, err := admin.Query(ctx, `
		SELECT p.proname || '(' || pg_catalog.oidvectortypes(p.proargtypes) || ')'
		FROM pg_catalog.pg_proc p
		JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = 'public' AND p.prokind IN ('f', 'p')
		ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var funcs []string
	for frows.Next() {
		var name string
		if err := frows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		funcs = append(funcs, name)
	}
	if err := frows.Err(); err != nil {
		t.Fatal(err)
	}
	frows.Close()
	for _, fn := range funcs {
		want, ok := expectedFuncs[fn]
		if !ok {
			t.Errorf("unexpected function %q in public; declare its mc_worker grant", fn)
			continue
		}
		delete(expectedFuncs, fn)
		var has bool
		if err := admin.QueryRow(ctx, `SELECT pg_catalog.has_function_privilege('mc_worker', $1, 'EXECUTE')`, "public."+fn).Scan(&has); err != nil {
			t.Fatal(err)
		}
		if has != want {
			t.Errorf("mc_worker EXECUTE on %s = %v, want %v", fn, has, want)
		}
	}
	for fn := range expectedFuncs {
		t.Errorf("expected function %q not found in public", fn)
	}
	for _, role := range []string{store.RoleApp, store.RoleSigner, store.RoleMirror} {
		var has bool
		if err := admin.QueryRow(ctx, `SELECT pg_catalog.has_function_privilege($1, 'public.mc_lock_decision(text,text)', 'EXECUTE')`, role).Scan(&has); err != nil {
			t.Fatal(err)
		}
		if has {
			t.Errorf("%s can execute mc_lock_decision", role)
		}
	}
	var usage, create bool
	if err := admin.QueryRow(ctx, `SELECT pg_catalog.has_schema_privilege('mc_worker', 'public', 'USAGE'), pg_catalog.has_schema_privilege('mc_worker', 'public', 'CREATE')`).Scan(&usage, &create); err != nil {
		t.Fatal(err)
	}
	if !usage || create {
		t.Errorf("mc_worker public schema usage=%v create=%v, want true/false", usage, create)
	}
}

// TestS_199_8_McLockDecision exercises the SECURITY DEFINER decision row lock
// that lets the worker serialize with serve's combine/sweep without UPDATE on
// decisions.
func TestS_199_8_McLockDecision(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin := db.Pool(t)
	const org = "acme"
	const decisionID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if _, err := admin.Exec(ctx, `
		INSERT INTO public.decisions (
			org_id, decision_id, repo, pr, head_sha, base_sha, policy_hash,
			class, snapshot_seq, input_hash, opened_seq
		) VALUES ($1, $2, 'app', 1, $3, $4, $5, 'ordinary', 1, $6, 1)`,
		org, decisionID, strings.Repeat("a", 40), strings.Repeat("b", 40),
		strings.Repeat("c", 64), strings.Repeat("d", 64)); err != nil {
		t.Fatalf("seed decision: %v", err)
	}
	worker := connectRole(t, ctx, db, store.RoleWorker)

	// Missing row returns false; invalid inputs are refused with 22023.
	var locked bool
	if err := worker.QueryRow(ctx, `SELECT public.mc_lock_decision($1::text, $2::text)`, org, strings.Repeat("f", 64)).Scan(&locked); err != nil || locked {
		t.Fatalf("missing decision lock = %v, %v; want false, nil", locked, err)
	}
	_, err := worker.Exec(ctx, `SELECT public.mc_lock_decision('', $1::text)`, decisionID)
	requirePGCode(t, err, "22023")
	_, err = worker.Exec(ctx, `SELECT public.mc_lock_decision($1::text, 'bad')`, org)
	requirePGCode(t, err, "22023")

	tx, err := worker.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT public.mc_lock_decision($1::text, $2::text)`, org, decisionID).Scan(&locked); err != nil || !locked {
		_ = tx.Rollback(ctx)
		t.Fatalf("row lock = %v, %v; want true, nil", locked, err)
	}
	// A competing FOR UPDATE times out while the worker holds the lock.
	conn2, err := pgx.Connect(ctx, db.DSNAs(store.RoleApp))
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	defer conn2.Close(context.Background())
	tx2, err := conn2.Begin(ctx)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err := tx2.Exec(ctx, `SET LOCAL lock_timeout = '150ms'`); err != nil {
		_ = tx2.Rollback(ctx)
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	_, err = tx2.Exec(ctx, `SELECT decision_id FROM public.decisions WHERE org_id=$1 AND decision_id=$2 FOR UPDATE`, org, decisionID)
	_ = tx2.Rollback(context.Background())
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		_ = tx.Rollback(ctx)
		t.Fatalf("competitor lock error = %v, want lock_not_available 55P03", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// After release the lock is available.
	tx3, err := conn2.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx3.Exec(ctx, `SELECT decision_id FROM public.decisions WHERE org_id=$1 AND decision_id=$2 FOR UPDATE`, org, decisionID); err != nil {
		_ = tx3.Rollback(ctx)
		t.Fatalf("lock after release: %v", err)
	}
	_ = tx3.Rollback(ctx)
}

// TestS_199_8_WorkerDMLRefusals checks a representative set of denied
// operations as the real mc_worker session.
func TestS_199_8_WorkerDMLRefusals(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	worker := connectRole(t, ctx, db, store.RoleWorker)
	denied := []string{
		`UPDATE public.decisions SET outcome = 'held'`,
		`DELETE FROM public.decisions`,
		`INSERT INTO public.decisions (org_id, decision_id, repo, pr, head_sha, base_sha, policy_hash, class, snapshot_seq, input_hash, opened_seq) VALUES ('acme', repeat('a', 64), 'app', 1, repeat('b', 40), repeat('c', 40), repeat('d', 64), 'ordinary', 1, repeat('e', 64), 1)`,
		`SELECT count(*) FROM public.persons`,
		`SELECT count(*) FROM public.credentials`,
		`SELECT count(*) FROM public.sessions`,
		`SELECT count(*) FROM public.api_tokens`,
		`SELECT count(*) FROM public.proposals`,
		`SELECT count(*) FROM public.release_requests`,
		`SELECT count(*) FROM public.enroll_invites`,
		`SELECT count(*) FROM public.event_heads`,
		`SELECT count(*) FROM public.policy_versions`,
		`SELECT count(*) FROM public.signer_facts`,
		`SELECT count(*) FROM public.mirror_state`,
		`SELECT count(*) FROM public.river_leader`,
		`DELETE FROM public.river_job`,
		`SELECT last_value FROM public.river_notification_id_seq`,
		`CREATE TABLE public.mc_worker_bad (x int)`,
		`CREATE TEMP TABLE bad (x int); CREATE TRIGGER bad_trig BEFORE INSERT ON bad FOR EACH ROW EXECUTE FUNCTION public.events_before_insert()`,
	}
	for _, stmt := range denied {
		if _, err := worker.Exec(ctx, stmt); err == nil {
			t.Errorf("mc_worker unexpectedly succeeded: %s", stmt)
		} else {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code != "42501" {
				t.Errorf("mc_worker denied %q with code %s (%v), want 42501", stmt, pgErr.Code, err)
			}
		}
	}
}
