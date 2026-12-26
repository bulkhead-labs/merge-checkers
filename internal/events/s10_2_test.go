package events_test

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
)

func TestS_10_2_RuntimeRolesCannotMutateEvents(t *testing.T) {
	db := pgtest.NewDB(t)
	app := db.PoolAs(t, roleApp)
	signer := db.PoolAs(t, roleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	appendN(t, ctx, app, "acme", 2)

	worker := db.PoolAs(t, roleWorker)
	roles := map[string]interface {
		Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	}{
		roleApp:    app,
		roleSigner: signer,
		roleWorker: worker,
	}
	statements := []string{
		`UPDATE public.events SET actor = 'x' WHERE org_id = 'acme' AND seq = 1`,
		`DELETE FROM public.events WHERE org_id = 'acme' AND seq = 1`,
		`TRUNCATE public.events`,
		`INSERT INTO public.event_heads (org_id, seq, hash, updated_at) VALUES ('x', 0, decode(repeat('00', 32), 'hex'), now())`,
		`UPDATE public.event_heads SET seq = seq WHERE org_id = 'acme'`,
		`DELETE FROM public.event_heads WHERE org_id = 'acme'`,
		`TRUNCATE public.event_heads`,
		`ALTER TABLE public.events DISABLE TRIGGER ALL`,
		`DROP TRIGGER events_refuse_update_delete ON public.events`,
	}
	for role, pool := range roles {
		for _, stmt := range statements {
			t.Run(role+"/"+strings.Fields(stmt)[0], func(t *testing.T) {
				_, err := pool.Exec(ctx, stmt)
				expectPgCode(t, err, "42501")
			})
		}
	}
}

func TestS_10_2_TempTriggerCannotBypassEventLog(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, roleApp)
	signer := db.PoolAs(t, roleSigner)
	worker := db.PoolAs(t, roleWorker)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	appendN(t, ctx, app, "acme", 1)

	headSnapshot := func() string {
		t.Helper()
		rows, err := admin.Query(ctx, `
			SELECT org_id, seq, pg_catalog.encode(hash, 'hex'), updated_at
			FROM public.event_heads
			ORDER BY org_id`)
		if err != nil {
			t.Fatalf("snapshot event_heads: %v", err)
		}
		defer rows.Close()
		var lines []string
		for rows.Next() {
			var org, hash string
			var seq int64
			var updated time.Time
			if err := rows.Scan(&org, &seq, &hash, &updated); err != nil {
				t.Fatalf("scan head: %v", err)
			}
			lines = append(lines, org+"|"+strconv.FormatInt(seq, 10)+"|"+hash+"|"+updated.UTC().Format(time.RFC3339Nano))
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("snapshot event_heads: %v", err)
		}
		return strings.Join(lines, "\n")
	}
	before := headSnapshot()

	for _, tc := range []struct {
		name string
		pool *pgxpool.Pool
	}{
		{roleApp, app},
		{roleSigner, signer},
		{roleWorker, worker},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := tc.pool.Acquire(ctx)
			if err != nil {
				t.Fatalf("acquire connection: %v", err)
			}
			defer conn.Release()
			_, err = conn.Exec(ctx, `
				CREATE TEMP TABLE evil (
					org_id text, seq bigint, at timestamptz, type text,
					actor text, subject text, writer name, body bytea,
					prev_hash bytea, hash bytea
				)`)
			if err != nil {
				t.Fatalf("create temp table: %v", err)
			}
			_, err = conn.Exec(ctx, `
				CREATE TRIGGER evil_trig BEFORE INSERT ON evil
				FOR EACH ROW EXECUTE FUNCTION public.events_before_insert()`)
			expectPgCode(t, err, "42501")
		})
	}

	if after := headSnapshot(); after != before {
		t.Errorf("event_heads changed after refused TEMP trigger attempt:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if n := eventCount(t, ctx, admin, "acme"); n != 1 {
		t.Errorf("event count = %d, want 1", n)
	}
}

func TestS_10_2_TriggerRefusesEvenOwner(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, roleApp)
	owner := db.PoolAs(t, roleOwner)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	appendN(t, ctx, app, "acme", 2)

	const appendOnly = "mc: events are append-only"
	for _, stmt := range []string{
		`UPDATE public.events SET actor = 'x' WHERE org_id = 'acme' AND seq = 1`,
		`DELETE FROM public.events WHERE org_id = 'acme' AND seq = 1`,
		`TRUNCATE public.events`,
	} {
		t.Run("owner/"+strings.Fields(stmt)[0], func(t *testing.T) {
			_, err := owner.Exec(ctx, stmt)
			expectPgMessage(t, err, "P0001", appendOnly)
		})
	}

	t.Run("owner/event_heads", func(t *testing.T) {
		_, err := owner.Exec(ctx, `UPDATE public.event_heads SET seq = seq WHERE org_id = 'acme'`)
		expectPgMessage(t, err, "23514", "mc: event head seq must increase")
		_, err = owner.Exec(ctx, `DELETE FROM public.event_heads WHERE org_id = 'acme'`)
		expectPgMessage(t, err, "P0001", "mc: event_heads are append-only")
		_, err = owner.Exec(ctx, `TRUNCATE public.event_heads`)
		expectPgMessage(t, err, "P0001", "mc: event_heads are append-only")
	})

	replicaStatements := []string{
		`UPDATE public.events SET actor = 'x' WHERE org_id = 'acme' AND seq = 1`,
		`DELETE FROM public.events WHERE org_id = 'acme' AND seq = 1`,
		`TRUNCATE public.events`,
	}
	for _, stmt := range replicaStatements {
		t.Run("superuser_replica/"+strings.Fields(stmt)[0], func(t *testing.T) {
			tx, err := admin.Begin(ctx)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			defer tx.Rollback(context.Background())
			if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
				t.Fatalf("set replica mode: %v", err)
			}
			_, err = tx.Exec(ctx, stmt)
			expectPgMessage(t, err, "P0001", appendOnly)
		})
	}
	if n := eventCount(t, ctx, admin, "acme"); n != 2 {
		t.Errorf("event count changed to %d", n)
	}
}

func TestS_10_2_GrantMatrix(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	expected := map[string]map[string]map[string]bool{
		"events": {
			roleApp:    {"SELECT": true, "INSERT": true},
			roleSigner: {"SELECT": true, "INSERT": true},
			roleWorker: {"SELECT": true, "INSERT": true},
		},
		"event_heads": {
			roleApp:    {"SELECT": true},
			roleSigner: {"SELECT": true},
			roleWorker: {},
		},
		"signer_facts": {
			roleApp:    {"SELECT": true},
			roleSigner: {"SELECT": true},
			roleWorker: {},
		},
		"api_tokens": {
			roleApp:    {"SELECT": true, "INSERT": true, "UPDATE": true},
			roleSigner: {},
			roleWorker: {},
		},
		"blobs": {
			roleApp:    {"SELECT": true, "INSERT": true},
			roleSigner: {"SELECT": true},
			roleWorker: {"SELECT": true, "INSERT": true},
		},
		"policy_versions": {
			roleApp:    {"SELECT": true, "INSERT": true},
			roleSigner: {"SELECT": true},
			roleWorker: {},
		},
		"decisions": {
			roleApp:    {"SELECT": true, "INSERT": true, "UPDATE": true},
			roleSigner: {"SELECT": true},
			roleWorker: {"SELECT": true},
		},
		"runs": {
			roleApp:    {"SELECT": true, "INSERT": true},
			roleSigner: {"SELECT": true},
			roleWorker: {"SELECT": true, "INSERT": true},
		},
		"verdicts": {
			roleApp:    {"SELECT": true, "INSERT": true},
			roleSigner: {"SELECT": true},
			roleWorker: {"SELECT": true, "INSERT": true},
		},
		"gate_rp": {
			roleApp:    {"SELECT": true, "INSERT": true},
			roleSigner: {"SELECT": true},
			roleWorker: {},
		},
		"persons": {
			roleApp:    {"SELECT": true, "INSERT": true, "UPDATE": true},
			roleSigner: {"SELECT": true},
			roleWorker: {},
		},
		"credentials": {
			roleApp:    {"SELECT": true, "INSERT": true, "UPDATE": true},
			roleSigner: {"SELECT": true},
			roleWorker: {},
		},
		"nonce_uses": {
			roleApp:    {"SELECT": true, "INSERT": true},
			roleSigner: {"SELECT": true},
			roleWorker: {},
		},
		"sessions": {
			roleApp:    {"SELECT": true, "INSERT": true, "UPDATE": true},
			roleSigner: {"SELECT": true},
			roleWorker: {},
		},
		"enroll_invites": {
			roleApp:    {"SELECT": true, "INSERT": true, "UPDATE": true},
			roleSigner: {},
			roleWorker: {},
		},
		"enroll_challenges": {
			roleApp:    {"SELECT": true, "INSERT": true, "UPDATE": true},
			roleSigner: {},
			roleWorker: {},
		},
		"release_requests": {
			roleApp:    {"SELECT": true, "INSERT": true},
			roleSigner: {"SELECT": true},
			roleWorker: {},
		},
		"api_idempotency": {
			roleApp:    {"SELECT": true, "INSERT": true},
			roleSigner: {},
			roleWorker: {},
		},
		"proposals": {
			roleApp:    {"SELECT": true, "INSERT": true, "UPDATE": true},
			roleSigner: {},
			roleWorker: {},
		},
		"proposal_approvals": {
			roleApp:    {"SELECT": true, "INSERT": true},
			roleSigner: {},
			roleWorker: {},
		},
		"person_access": {
			roleApp:    {"SELECT": true, "INSERT": true},
			roleSigner: {"SELECT": true},
			roleWorker: {},
		},
		"repo_identities": {
			roleApp:    {"SELECT": true, "INSERT": true},
			roleSigner: {"SELECT": true},
			roleWorker: {},
		},
		"mirror_state": {
			roleApp:    {"SELECT": true},
			roleSigner: {},
			roleWorker: {},
		},
		"river_job": {
			roleApp:    {"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true},
			roleSigner: {},
			roleWorker: {"SELECT": true, "INSERT": true, "UPDATE": true},
		},
		"river_leader": {
			roleApp:    {"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true},
			roleSigner: {},
			roleWorker: {},
		},
		"river_queue": {
			roleApp:    {"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true},
			roleSigner: {},
			roleWorker: {"SELECT": true, "INSERT": true, "UPDATE": true},
		},
		"river_notification": {
			roleApp:    {"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true},
			roleSigner: {},
			roleWorker: {},
		},
		"river_migration": {
			roleApp:    {"SELECT": true},
			roleSigner: {},
			roleWorker: {},
		},
		"goose_db_version": {
			roleApp:    {},
			roleSigner: {},
			roleWorker: {},
		},
	}
	privileges := []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}

	rows, err := admin.Query(ctx, `
		SELECT table_name
		FROM information_schema.tables
		WHERE table_schema = 'public' AND table_type IN ('BASE TABLE', 'VIEW')
		ORDER BY table_name`)
	if err != nil {
		t.Fatalf("list public tables and views: %v", err)
	}
	var found []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		found = append(found, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("list public tables and views: %v", err)
	}

	seen := map[string]bool{}
	for _, table := range found {
		roleMatrix, ok := expected[table]
		if !ok {
			t.Errorf("unexpected table or view %q in public; declare its grants in the grant matrix test", table)
			continue
		}
		seen[table] = true
		for _, role := range []string{roleApp, roleSigner, roleWorker} {
			wantPrivs := roleMatrix[role]
			for _, priv := range privileges {
				var has bool
				if err := admin.QueryRow(ctx,
					`SELECT pg_catalog.has_table_privilege($1, $2, $3)`,
					role, "public."+pgx.Identifier{table}.Sanitize(), priv,
				).Scan(&has); err != nil {
					t.Fatalf("has_table_privilege(%s, %s, %s): %v", role, table, priv, err)
				}
				if has != wantPrivs[priv] {
					t.Errorf("role %s privilege %s on %s = %v, want %v", role, priv, table, has, wantPrivs[priv])
				}
			}
		}
	}
	for table := range expected {
		if !seen[table] {
			t.Errorf("expected table or view %q not found in public", table)
		}
	}

	for _, role := range []string{roleApp, roleSigner, roleWorker} {
		var super, createRole, createDB, bypass, login bool
		if err := admin.QueryRow(ctx, `
			SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolcanlogin
			FROM pg_catalog.pg_roles WHERE rolname = $1`, role,
		).Scan(&super, &createRole, &createDB, &bypass, &login); err != nil {
			t.Fatalf("inspect role %s: %v", role, err)
		}
		if super || createRole || createDB || bypass || !login {
			t.Errorf("role %s attributes super=%v createrole=%v createdb=%v bypassrls=%v login=%v",
				role, super, createRole, createDB, bypass, login)
		}
		var member, createSchema bool
		if err := admin.QueryRow(ctx, `
			SELECT pg_catalog.pg_has_role($1::name, $2::name, 'MEMBER'),
			       pg_catalog.has_schema_privilege($1::name, 'public', 'CREATE')`,
			role, roleOwner).Scan(&member, &createSchema); err != nil {
			t.Fatalf("inspect role %s memberships: %v", role, err)
		}
		if member {
			t.Errorf("role %s is a member of %s", role, roleOwner)
		}
		if createSchema {
			t.Errorf("role %s has CREATE on schema public", role)
		}
		var canExec bool
		if err := admin.QueryRow(ctx,
			`SELECT pg_catalog.has_function_privilege($1::name, 'public.mc_lock_head(text)', 'EXECUTE')`, role,
		).Scan(&canExec); err != nil {
			t.Fatalf("has_function_privilege(%s, mc_lock_head): %v", role, err)
		}
		if !canExec {
			t.Errorf("role %s cannot execute mc_lock_head", role)
		}
	}
	var lockExecPublic bool
	if err := admin.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM pg_catalog.pg_proc p,
			     pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
			WHERE p.oid = 'public.mc_lock_head(text)'::regprocedure
			  AND a.grantee = 0 AND a.privilege_type = 'EXECUTE'
		)`).Scan(&lockExecPublic); err != nil {
		t.Fatalf("check PUBLIC execute on mc_lock_head: %v", err)
	}
	if lockExecPublic {
		t.Error("PUBLIC can execute mc_lock_head")
	}

	expectedFuncs := map[string]map[string]bool{
		"mc_lock_head(text)": {
			roleApp:    true,
			roleSigner: true,
			roleWorker: true,
		},
		"mc_lock_decision(text, text)": {
			roleApp:    false,
			roleSigner: false,
			roleWorker: true,
		},
		"events_before_insert()": {
			roleApp:    false,
			roleSigner: false,
			roleWorker: false,
		},
		"events_refuse_change()": {
			roleApp:    false,
			roleSigner: false,
			roleWorker: false,
		},
		"event_heads_guard()": {
			roleApp:    false,
			roleSigner: false,
			roleWorker: false,
		},
		"blobs_before_insert()": {
			roleApp:    false,
			roleSigner: false,
			roleWorker: false,
		},
		"blobs_refuse_change()": {
			roleApp:    false,
			roleSigner: false,
			roleWorker: false,
		},
		"river_job_state_in_bitmask(bit, river_job_state)": {
			roleApp:    true,
			roleSigner: false,
			roleWorker: true,
		},
	}
	frows, err := admin.Query(ctx, `
		SELECT p.proname || '(' || pg_catalog.oidvectortypes(p.proargtypes) || ')'
		FROM pg_catalog.pg_proc p
		JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = 'public' AND p.prokind IN ('f', 'p')
		ORDER BY 1`)
	if err != nil {
		t.Fatalf("list public functions: %v", err)
	}
	var foundFuncs []string
	for frows.Next() {
		var name string
		if err := frows.Scan(&name); err != nil {
			t.Fatalf("scan function name: %v", err)
		}
		foundFuncs = append(foundFuncs, name)
	}
	if err := frows.Err(); err != nil {
		t.Fatalf("list public functions: %v", err)
	}
	frows.Close()

	seenFuncs := map[string]bool{}
	for _, fn := range foundFuncs {
		wantRoles, ok := expectedFuncs[fn]
		if !ok {
			t.Errorf("unexpected function %q in public; declare its grants in the grant matrix test", fn)
			continue
		}
		seenFuncs[fn] = true
		for _, role := range []string{roleApp, roleSigner, roleWorker} {
			var has bool
			if err := admin.QueryRow(ctx,
				`SELECT pg_catalog.has_function_privilege($1::name, $2, 'EXECUTE')`,
				role, "public."+fn,
			).Scan(&has); err != nil {
				t.Fatalf("has_function_privilege(%s, %s, EXECUTE): %v", role, fn, err)
			}
			if has != wantRoles[role] {
				t.Errorf("role %s EXECUTE on %s = %v, want %v", role, fn, has, wantRoles[role])
			}
		}
		var execPublic bool
		if err := admin.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM pg_catalog.pg_proc p,
				     pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
				WHERE p.pronamespace = 'public'::regnamespace
				  AND p.proname || '(' || pg_catalog.oidvectortypes(p.proargtypes) || ')' = $1
				  AND a.grantee = 0 AND a.privilege_type = 'EXECUTE'
			)`, fn).Scan(&execPublic); err != nil {
			t.Fatalf("check PUBLIC execute on %s: %v", fn, err)
		}
		if execPublic {
			t.Errorf("PUBLIC can execute %s", fn)
		}
	}
	for fn := range expectedFuncs {
		if !seenFuncs[fn] {
			t.Errorf("expected function %q not found in public", fn)
		}
	}
}
