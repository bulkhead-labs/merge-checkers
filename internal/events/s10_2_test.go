package events_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
)

func TestS_10_2_RuntimeRolesCannotMutateEvents(t *testing.T) {
	db := pgtest.NewDB(t)
	app := db.PoolAs(t, roleApp)
	signer := db.PoolAs(t, roleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	appendN(t, ctx, app, "acme", 2)

	roles := map[string]interface {
		Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	}{
		roleApp:    app,
		roleSigner: signer,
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
		},
		"event_heads": {
			roleApp:    {"SELECT": true},
			roleSigner: {"SELECT": true},
		},
		"signer_facts": {
			roleApp:    {"SELECT": true},
			roleSigner: {"SELECT": true},
		},
		"goose_db_version": {
			roleApp:    {},
			roleSigner: {},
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
		for _, role := range []string{roleApp, roleSigner} {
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

	for _, role := range []string{roleApp, roleSigner} {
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
}
