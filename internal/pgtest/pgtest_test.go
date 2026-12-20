package pgtest_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
)

const testRole = "mc_boot_role"

var bootstrapCalls atomic.Int32

func TestMain(m *testing.M) {
	if os.Getenv("PGTEST_NO_MAIN_HELPER") == "1" {
		os.Exit(m.Run())
	}
	pgtest.Main(m, pgtest.Options{
		Bootstrap: func(ctx context.Context, conn *pgx.Conn) error {
			bootstrapCalls.Add(1)
			_, err := conn.Exec(ctx, "CREATE ROLE "+testRole+" LOGIN")
			return err
		},
		Migrate: func(ctx context.Context, dsn string) error {
			conn, err := pgx.Connect(ctx, dsn)
			if err != nil {
				return err
			}
			defer conn.Close(context.Background())
			_, err = conn.Exec(ctx, `
				CREATE TABLE template_things (
					id integer PRIMARY KEY,
					label text NOT NULL
				);
				INSERT INTO template_things (id, label) VALUES (1, 'from template');
			`)
			return err
		},
	})
}

func TestS_19_2_ParallelTestsGetIsolatedClones(t *testing.T) {
	const workers = 4
	var namesMu sync.Mutex
	names := make(map[string]int, workers)
	t.Cleanup(func() {
		namesMu.Lock()
		defer namesMu.Unlock()
		if len(names) != workers {
			t.Errorf("saw %d database names, want %d: %v", len(names), workers, names)
			return
		}
		for name, count := range names {
			if name == "" || count != 1 {
				t.Errorf("parallel tests received duplicate or empty database names: %v", names)
				return
			}
		}
	})
	for i := 0; i < workers; i++ {
		i := i
		t.Run(fmt.Sprintf("worker%d", i), func(t *testing.T) {
			// No cross-worker barrier: t.Parallel only runs up to -parallel
			// subtests at once, so waiting for all workers deadlocks when
			// -parallel is lower than workers. Each worker still inserts a
			// unique row and verifies its clone sees only that row; if clones
			// shared state, later workers would see earlier workers' rows.
			t.Parallel()
			db := pgtest.NewDB(t)
			pool := db.Pool(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			if _, err := pool.Exec(ctx,
				"INSERT INTO template_things (id, label) VALUES ($1, $2)", 100+i, fmt.Sprintf("w%d", i)); err != nil {
				t.Fatalf("insert own row: %v", err)
			}

			var templateRows, extraRows, ownRows int
			if err := pool.QueryRow(ctx, "SELECT count(*) FROM template_things WHERE id = 1 AND label = 'from template'").Scan(&templateRows); err != nil {
				t.Fatalf("query template row: %v", err)
			}
			if templateRows != 1 {
				t.Errorf("template rows = %d, want 1 (clone missing migrated data)", templateRows)
			}
			if err := pool.QueryRow(ctx, "SELECT count(*) FROM template_things WHERE id = $1 AND label = $2", 100+i, fmt.Sprintf("w%d", i)).Scan(&ownRows); err != nil {
				t.Fatalf("query own row: %v", err)
			}
			if ownRows != 1 {
				t.Errorf("own rows = %d, want 1", ownRows)
			}
			if err := pool.QueryRow(ctx, "SELECT count(*) FROM template_things WHERE id <> 1").Scan(&extraRows); err != nil {
				t.Fatalf("count non-template rows: %v", err)
			}
			if extraRows != 1 {
				t.Errorf("saw %d non-template rows, want only own row (databases share state)", extraRows)
			}

			namesMu.Lock()
			names[db.Name]++
			namesMu.Unlock()
		})
	}
}

func TestS_19_2_BootstrapRoleAndTemplateAreClusterWide(t *testing.T) {
	if got := bootstrapCalls.Load(); got != 1 {
		t.Fatalf("bootstrap calls = %d, want 1 (roles are created once at bootstrap)", got)
	}
	db := pgtest.NewDB(t)
	pool := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var exists, canLogin bool
	if err := pool.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1), coalesce(bool_or(rolcanlogin), false) FROM pg_roles WHERE rolname = $1",
		testRole).Scan(&exists, &canLogin); err != nil {
		t.Fatalf("query bootstrap role: %v", err)
	}
	if !exists || !canLogin {
		t.Errorf("bootstrap role %s: exists=%v canLogin=%v, want true/true", testRole, exists, canLogin)
	}
	var templateFlag bool
	if err := pool.QueryRow(ctx,
		"SELECT datistemplate FROM pg_database WHERE datname = 'mc_template'").Scan(&templateFlag); err != nil {
		t.Fatalf("query template flag: %v", err)
	}
	if !templateFlag {
		t.Error("mc_template is not marked IS_TEMPLATE")
	}
	_ = pgtest.NewDB(t)
	if got := bootstrapCalls.Load(); got != 1 {
		t.Errorf("bootstrap calls after second database = %d, want 1", got)
	}
}

func TestS_19_2_CloneSpeed(t *testing.T) {
	const n = 5
	times := make([]time.Duration, 0, n)
	for i := 0; i < n; i++ {
		start := time.Now()
		db := pgtest.NewDB(t)
		elapsed := time.Since(start)
		pool := db.Pool(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		var label string
		err := pool.QueryRow(ctx, "SELECT label FROM template_things WHERE id = 1").Scan(&label)
		cancel()
		if err != nil {
			t.Fatalf("query cloned database %s: %v", db.Name, err)
		}
		if label != "from template" {
			t.Fatalf("label = %q, want from template", label)
		}
		times = append(times, elapsed)
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	median := times[len(times)/2]
	t.Logf("clone times %v; median %v", times, median)
	if median > 2*time.Second {
		t.Fatalf("median clone time %v exceeds generous 2s bound", median)
	}
}

func TestS_19_2_NewDBWithoutMainFails(t *testing.T) {
	if os.Getenv("PGTEST_NO_MAIN_HELPER") == "1" {
		pgtest.NewDB(t)
		t.Fatal("pgtest.NewDB succeeded without pgtest.Main")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestS_19_2_NewDBWithoutMainFails$")
	cmd.Env = append(os.Environ(), "PGTEST_NO_MAIN_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("helper succeeded without pgtest.Main:\n%s", out)
	}
	if !strings.Contains(string(out), "TestMain") {
		t.Errorf("failure output does not mention TestMain:\n%s", out)
	}
}

func TestS_19_2_PoolAsConnectsAsRole(t *testing.T) {
	db := pgtest.NewDB(t)
	dsn := db.DSNAs(testRole)
	if !strings.Contains(dsn, "user="+testRole) {
		t.Errorf("DSNAs(%s) = %q, want user=%s", testRole, dsn, testRole)
	}
	pool := db.PoolAs(t, testRole)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var current string
	if err := pool.QueryRow(ctx, "SELECT current_user").Scan(&current); err != nil {
		t.Fatalf("query current_user as %s: %v", testRole, err)
	}
	if current != testRole {
		t.Errorf("current_user = %q, want %q", current, testRole)
	}
}

func TestHelperSweepChild(t *testing.T) {
	// Does nothing; the child process exists so pgtest.Main sweeps dead dirs.
	_ = os.Getenv("PGTEST_SWEEP_HELPER")
}

func TestS_19_2_MainSweepsDeadTestDir(t *testing.T) {
	root := testRepoRoot(t)
	mcDir := filepath.Join(root, ".mc")
	dead := filepath.Join(mcDir, fmt.Sprintf("test-deadsweep-%d-%d", os.Getpid(), time.Now().UnixNano()))
	if err := os.MkdirAll(filepath.Join(dead, "pg", "data"), 0o755); err != nil {
		t.Fatalf("create dead test dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dead, "pg", "owner.lock"), nil, 0o600); err != nil {
		t.Fatalf("write dead owner lock: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dead, "pg", "data", "marker"), []byte("dead"), 0o600); err != nil {
		t.Fatalf("write dead marker: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dead) })

	// This package's own live state dir must survive the sweep.
	live := filepath.Join(mcDir, fmt.Sprintf("test-pgtest-%d", os.Getpid()))

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSweepChild$")
	cmd.Env = append(os.Environ(), "PGTEST_SWEEP_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sweep child failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(dead); !os.IsNotExist(err) {
		t.Errorf("dead test dir %s still exists after pgtest.Main sweep: %v", dead, err)
	}
	if _, err := os.Stat(live); err != nil {
		t.Errorf("live test dir %s was removed by sweep: %v", live, err)
	}
}

func testRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("cannot find go.mod above test working directory")
		}
		dir = parent
	}
}
