// Package pgtest gives a Go test package one pinned, socket-only PostgreSQL
// cluster and gives each test its own database cloned from a once-migrated
// template.
//
// Add a TestMain to the test package:
//
//	func TestMain(m *testing.M) { pgtest.Main(m, pgtest.Options{}) }
//
// Then each test can call pgtest.NewDB(t) and db.Pool(t). NewDB never skips:
// without pgtest.Main, or without binaries or a cluster, it fails the test.
package pgtest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/pgcluster"
)

const templateDB = "mc_template"

// Options configures the package cluster.
type Options struct {
	// Bootstrap runs once on the cluster's admin connection when the cluster
	// is first initialized. Roles are cluster-wide and belong here.
	Bootstrap func(ctx context.Context, c *pgx.Conn) error
	// Migrate runs once against the mc_template database before it is marked
	// as a template. Migration tooling (goose) plugs in here later.
	Migrate func(ctx context.Context, dsn string) error
}

var (
	activeCluster atomic.Pointer[pgcluster.Cluster]
	dbSeq         atomic.Uint64
)

// Main starts one temporary cluster for the test package, sweeps dead
// pgtest directories from earlier runs, runs m, stops the cluster and exits.
// It never returns.
func Main(m *testing.M, opts Options) {
	root, err := findRepoRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgtest: %v\n", err)
		os.Exit(1)
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgtest: get working directory: %v\n", err)
		os.Exit(1)
	}
	sweepDead(root)

	pkg := sanitizeName(filepath.Base(cwd))
	stateDir := filepath.Join(root, ".mc", fmt.Sprintf("test-%s-%d", pkg, os.Getpid()))
	startCtx, cancelStart := context.WithTimeout(context.Background(), 60*time.Second)
	cluster, err := pgcluster.Start(startCtx, pgcluster.Config{
		StateDir:  stateDir,
		Temporary: true,
		Bootstrap: opts.Bootstrap,
	})
	cancelStart()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgtest: start cluster: %v\n", err)
		os.Exit(1)
	}

	tctx, cancelTemplate := context.WithTimeout(context.Background(), 60*time.Second)
	err = setupTemplate(tctx, cluster, opts.Migrate)
	cancelTemplate()
	if err != nil {
		stopCtx, cancelStop := context.WithTimeout(context.Background(), 30*time.Second)
		_ = cluster.Stop(stopCtx)
		cancelStop()
		fmt.Fprintf(os.Stderr, "pgtest: prepare template database: %v\n", err)
		os.Exit(1)
	}

	activeCluster.Store(cluster)
	code := m.Run()
	activeCluster.Store(nil)

	stopCtx, cancelStop := context.WithTimeout(context.Background(), 30*time.Second)
	if err := cluster.Stop(stopCtx); err != nil {
		fmt.Fprintf(os.Stderr, "pgtest: stop cluster: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	cancelStop()
	os.Exit(code)
}

func setupTemplate(ctx context.Context, cluster *pgcluster.Cluster, migrate func(context.Context, string) error) error {
	if err := cluster.CreateDatabase(ctx, templateDB, "template0"); err != nil {
		return err
	}
	if migrate != nil {
		if err := migrate(ctx, cluster.DSN(templateDB)); err != nil {
			return fmt.Errorf("migrate %s: %w", templateDB, err)
		}
	}
	conn, err := pgx.Connect(ctx, cluster.DSN("postgres"))
	if err != nil {
		return fmt.Errorf("connect to mark template: %w", err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(ctx, "ALTER DATABASE mc_template WITH IS_TEMPLATE true ALLOW_CONNECTIONS false"); err != nil {
		return fmt.Errorf("mark %s as template: %w", templateDB, err)
	}
	return nil
}

func findRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("get working directory: %w", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("cannot find go.mod above the working directory")
		}
		dir = parent
	}
}

var unsafeNameChars = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

func sanitizeName(name string) string {
	name = unsafeNameChars.ReplaceAllString(name, "_")
	if name == "" || name == "." || name == ".." {
		return "pkg"
	}
	return name
}

// sweepDead removes test-* state directories under root/.mc whose owner lock
// is free. Live clusters keep their lock and are left alone.
func sweepDead(root string) {
	mcDir := filepath.Join(root, ".mc")
	entries, err := os.ReadDir(mcDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "test-") {
			continue
		}
		_ = pgcluster.Reclaim(filepath.Join(mcDir, entry.Name()), true)
	}
}

// DB is one test database cloned from the migrated template.
type DB struct {
	Name string
	DSN  string
}

// NewDB creates a fresh database cloned from mc_template and drops it on
// test cleanup. It never skips: calling it without pgtest.Main fails the test.
func NewDB(t testing.TB) *DB {
	t.Helper()
	cluster := activeCluster.Load()
	if cluster == nil {
		t.Fatal("pgtest.NewDB called without pgtest.Main: add `func TestMain(m *testing.M) { pgtest.Main(m, pgtest.Options{}) }` to this package")
	}
	name := fmt.Sprintf("t_%d", dbSeq.Add(1))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := cluster.CreateDatabase(ctx, name, templateDB); err != nil {
		t.Fatalf("pgtest: create test database %s: %v", name, err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dropCancel()
		if err := cluster.DropDatabase(dropCtx, name); err != nil {
			t.Errorf("pgtest: drop test database %s: %v", name, err)
		}
	})
	return &DB{Name: name, DSN: cluster.DSN(name)}
}

// Pool opens a pgx pool against the test database and closes it on test
// cleanup.
func (d *DB) Pool(t testing.TB) *pgxpool.Pool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, d.DSN)
	if err != nil {
		t.Fatalf("pgtest: open pool for %s: %v", d.Name, err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// DSNAs returns the test database's trusted socket DSN with the user
// rewritten to role.
func (d *DB) DSNAs(role string) string {
	cfg, err := pgx.ParseConfig(d.DSN)
	if err != nil {
		panic(fmt.Sprintf("pgtest: parse internal DSN for %s: %v", d.Name, err))
	}
	return fmt.Sprintf("host=%s port=%d user=%s dbname=%s sslmode=disable",
		conninfoValue(cfg.Host), cfg.Port, conninfoValue(role), conninfoValue(cfg.Database))
}

// PoolAs opens a pgx pool against the test database as role and closes it on
// test cleanup.
func (d *DB) PoolAs(t testing.TB, role string) *pgxpool.Pool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, d.DSNAs(role))
	if err != nil {
		t.Fatalf("pgtest: open pool for %s as %s: %v", d.Name, role, err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func conninfoValue(v string) string {
	if v == "" || strings.ContainsAny(v, " \t\r\n'\\") {
		v = strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v)
		return "'" + v + "'"
	}
	return v
}
