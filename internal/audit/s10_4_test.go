package audit_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/audit"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

var fixedTime = time.Date(2026, 12, 19, 12, 0, 0, 123456000, time.UTC)

func withoutPGPASSWORD(t *testing.T) {
	t.Helper()
	for _, name := range []string{"PGPASSWORD", "PGPASSFILE", "PGSERVICE", "PGSERVICEFILE"} {
		old, had := os.LookupEnv(name)
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("unset %s: %v", name, err)
		}
		t.Cleanup(func() {
			if had {
				_ = os.Setenv(name, old)
			} else {
				_ = os.Unsetenv(name)
			}
		})
	}
}

func appendAuditEvents(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org string, n int) {
	t.Helper()
	log := events.NewLog()
	log.Clock = func() time.Time { return fixedTime }
	drafts := make([]events.Draft, n)
	for i := range drafts {
		drafts[i] = events.Draft{
			Type:    "fixture.added",
			Actor:   "tester",
			Subject: "s",
			Payload: map[string]any{"i": i + 1, "marker": fmt.Sprintf("SECRET-BODY-MARKER-%s-%d", org, i+1)},
		}
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin append: %v", err)
	}
	defer tx.Rollback(context.Background())
	if _, err := log.Append(ctx, tx, org, drafts...); err != nil {
		t.Fatalf("append %s: %v", org, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit append %s: %v", org, err)
	}
}

func TestS_10_4_CLIExitsNonZeroNamingFirstBadSeq(t *testing.T) {
	withoutPGPASSWORD(t)
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	appendAuditEvents(t, ctx, app, "acme", 8)

	if _, err := admin.Exec(ctx, `
		ALTER TABLE public.events DISABLE TRIGGER ALL;
		ALTER TABLE public.event_heads DISABLE TRIGGER ALL;
	`); err != nil {
		t.Fatalf("disable triggers: %v", err)
	}
	var body []byte
	if err := admin.QueryRow(ctx, `SELECT body FROM public.events WHERE org_id = 'acme' AND seq = 7`).Scan(&body); err != nil {
		t.Fatalf("read event 7: %v", err)
	}
	body[len(body)-1] ^= 1
	if _, err := admin.Exec(ctx, `UPDATE public.events SET body = $1 WHERE org_id = 'acme' AND seq = 7`, body); err != nil {
		t.Fatalf("tamper event 7: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := audit.Run(ctx, []string{"--dsn", db.DSN}, &stdout, &stderr)
	if code != 1 {
		t.Errorf("exit code = %d, want 1; stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	want := `FAIL org="acme" first_bad_seq=7 reason=hash_mismatch`
	if !strings.Contains(stdout.String(), want) {
		t.Errorf("stdout = %q, want line containing %q", stdout.String(), want)
	}
	if strings.Contains(stdout.String(), "SECRET-BODY-MARKER") {
		t.Errorf("stdout leaked event body contents: %q", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

func TestS_10_4_CLIOK(t *testing.T) {
	withoutPGPASSWORD(t)
	db := pgtest.NewDB(t)
	app := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	appendAuditEvents(t, ctx, app, "beta", 2)
	appendAuditEvents(t, ctx, app, "acme", 2)

	var stdout, stderr bytes.Buffer
	code := audit.Run(ctx, []string{"--dsn", db.DSN}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("stdout lines = %v, want 2", lines)
	}
	if !strings.HasPrefix(lines[0], `ok org="acme" events=2 head=`) ||
		!strings.HasPrefix(lines[1], `ok org="beta" events=2 head=`) {
		t.Errorf("stdout lines = %v", lines)
	}
	if strings.Contains(stdout.String(), "SECRET-BODY-MARKER") {
		t.Errorf("stdout leaked event body contents: %q", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}

	var stdout2, stderr2 bytes.Buffer
	code = audit.Run(ctx, []string{"--dsn", db.DSN, "--org", "beta"}, &stdout2, &stderr2)
	if code != 0 {
		t.Fatalf("exit code with --org = %d, want 0; stderr=%q", code, stderr2.String())
	}
	if strings.Count(stdout2.String(), "\n") != 1 || !strings.HasPrefix(stdout2.String(), `ok org="beta" events=2 head=`) {
		t.Errorf("--org stdout = %q, want only the beta line", stdout2.String())
	}

	t.Run("PG env", func(t *testing.T) {
		cfg, err := pgx.ParseConfig(db.DSN)
		if err != nil {
			t.Fatalf("parse dsn: %v", err)
		}
		t.Setenv("PGHOST", cfg.Host)
		t.Setenv("PGPORT", strconv.Itoa(int(cfg.Port)))
		t.Setenv("PGUSER", cfg.User)
		t.Setenv("PGDATABASE", cfg.Database)
		t.Setenv("PGSSLMODE", "disable")
		var out, errOut bytes.Buffer
		code := audit.Run(ctx, nil, &out, &errOut)
		if code != 0 {
			t.Fatalf("exit code reading PG env = %d, want 0; stderr=%q", code, errOut.String())
		}
		if !strings.Contains(out.String(), `ok org="acme"`) || !strings.Contains(out.String(), `ok org="beta"`) {
			t.Errorf("PG env stdout = %q", out.String())
		}
	})
}

func TestS_10_4_CLIRefusesPasswordAndBadUsage(t *testing.T) {
	withoutPGPASSWORD(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "keyword dsn password",
			args: []string{"--dsn", "host=/nonexistent user=postgres dbname=x password=secret"},
			want: "password",
		},
		{
			name: "url dsn password",
			args: []string{"--dsn", "postgres://user:secret@127.0.0.1:1/db"},
			want: "password",
		},
		{
			name: "url query password",
			args: []string{"--dsn", "postgres://user@127.0.0.1:1/db?password=secret"},
			want: "password",
		},
		{
			name: "keyword dsn passfile",
			args: []string{"--dsn", "host=/nonexistent user=postgres dbname=x passfile=/tmp/pgpass"},
			want: "passfile",
		},
		{
			name: "url query passfile",
			args: []string{"--dsn", "postgres://user@127.0.0.1:1/db?passfile=/tmp/pgpass"},
			want: "passfile",
		},
		{
			name: "url query percent-encoded passfile",
			args: []string{"--dsn", "postgres://user@127.0.0.1:1/db?pass%66ile=/tmp/pgpass"},
			want: "passfile",
		},
		{
			name: "keyword dsn service",
			args: []string{"--dsn", "host=/nonexistent user=postgres dbname=x service=prod"},
			want: "service",
		},
		{
			name: "url query service",
			args: []string{"--dsn", "postgres://user@127.0.0.1:1/db?service=prod"},
			want: "service",
		},
		{
			name: "keyword dsn servicefile",
			args: []string{"--dsn", "host=/nonexistent user=postgres dbname=x servicefile=/tmp/pg_service.conf"},
			want: "servicefile",
		},
		{
			name: "unknown flag",
			args: []string{"--bogus"},
			want: "usage",
		},
		{
			name: "extra argument",
			args: []string{"--org", "acme", "extra"},
			want: "usage",
		},
		{
			name: "missing flag value",
			args: []string{"--org"},
			want: "usage",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := audit.Run(ctx, tc.args, &stdout, &stderr)
			if code != 2 {
				t.Errorf("exit code = %d, want 2; stderr=%q", code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
			if !strings.Contains(strings.ToLower(stderr.String()), tc.want) {
				t.Errorf("stderr = %q, want mention of %q", stderr.String(), tc.want)
			}
		})
	}

	for _, name := range []string{"PGPASSWORD", "PGPASSFILE", "PGSERVICE", "PGSERVICEFILE"} {
		t.Run(name+" set", func(t *testing.T) {
			t.Setenv(name, "secret")
			var stdout, stderr bytes.Buffer
			code := audit.Run(ctx, []string{"--dsn", "host=/nonexistent user=postgres dbname=x"}, &stdout, &stderr)
			if code != 2 {
				t.Errorf("exit code = %d, want 2; stderr=%q", code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
			if !strings.Contains(stderr.String(), name) {
				t.Errorf("stderr = %q, want mention of %s", stderr.String(), name)
			}
		})
	}
}
