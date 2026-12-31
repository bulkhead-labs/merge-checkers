package pgcluster

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	socketFileName = ".s.PGSQL.5432"
	maxSocketPath  = 107
	startupTimeout = 30 * time.Second

	// cloneStrategy is the CREATE DATABASE strategy used for template clones.
	// FILE_COPY cloned the tiny template slightly faster than WAL_LOG
	// (median 10.2ms vs 11.5ms, 15 runs each, 2026-12-19).
	cloneStrategy = "FILE_COPY"
)

// Config configures a cluster start.
type Config struct {
	// StateDir is required and must be absolute. The cluster keeps its data
	// directory, log and owner lock under StateDir/pg.
	StateDir string
	// Temporary removes StateDir on Stop.
	Temporary bool
	// Bootstrap runs once on the admin connection when the cluster is first
	// initialized (cluster-wide setup such as roles). It is skipped when an
	// existing initialized data directory is restarted.
	Bootstrap func(ctx context.Context, c *pgx.Conn) error
	// Env, when non-nil, is the complete environment for initdb and postgres.
	// Nil inherits the current process environment.
	Env []string
}

// Cluster is one running PostgreSQL postmaster.
type Cluster struct {
	stateDir  string
	sockDir   string
	dataDir   string
	logPath   string
	binDir    string
	temporary bool
	env       []string
	ownerLock *os.File
	pid       int
	waitDone  chan struct{}

	stopMu  sync.Mutex
	stopped bool
	stopErr error
}

// Start starts a PostgreSQL cluster in cfg.StateDir, reclaiming a dead
// owner's stale cluster first. A live owner returns an error rather than
// blocking or disturbing it.
func Start(ctx context.Context, cfg Config) (*Cluster, error) {
	if cfg.StateDir == "" || !filepath.IsAbs(cfg.StateDir) {
		return nil, errors.New("pgcluster: StateDir must be an absolute path")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stateDir := filepath.Clean(cfg.StateDir)
	binDir, err := EnsureBinaries(ctx)
	if err != nil {
		return nil, err
	}

	pgDir := filepath.Join(stateDir, "pg")
	dataDir := filepath.Join(pgDir, "data")
	logPath := filepath.Join(pgDir, "postgres.log")
	if err := os.MkdirAll(pgDir, 0o755); err != nil {
		return nil, fmt.Errorf("pgcluster: create state directory: %w", err)
	}
	lockFile, err := os.OpenFile(filepath.Join(pgDir, "owner.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("pgcluster: open owner lock: %w", err)
	}
	release := func() {
		_ = platformUnlock(lockFile)
		_ = lockFile.Close()
	}
	if err := platformLock(lockFile); err != nil {
		_ = lockFile.Close()
		if isLockBusy(err) {
			return nil, fmt.Errorf("%w: %s", ErrInUse, stateDir)
		}
		return nil, fmt.Errorf("pgcluster: lock state directory: %w", err)
	}

	// The owner lock is free, so any previous owner is gone. Reclaim its
	// stale postmaster through the data directory's own pidfile.
	if err := reclaimLocked(dataDir, binDir); err != nil {
		release()
		return nil, err
	}

	sockDir, err := socketDirFor(stateDir)
	if err != nil {
		release()
		return nil, err
	}
	if err := ensureSocketDir(sockDir); err != nil {
		release()
		return nil, err
	}
	for _, name := range []string{socketFileName, socketFileName + ".lock"} {
		if err := os.Remove(filepath.Join(sockDir, name)); err != nil && !os.IsNotExist(err) {
			release()
			return nil, fmt.Errorf("pgcluster: remove stale socket file: %w", err)
		}
	}

	fresh := false
	if _, err := os.Stat(filepath.Join(dataDir, "PG_VERSION")); err != nil {
		if !os.IsNotExist(err) {
			release()
			return nil, fmt.Errorf("pgcluster: inspect data directory: %w", err)
		}
		if err := os.RemoveAll(dataDir); err != nil {
			release()
			return nil, fmt.Errorf("pgcluster: clear data directory: %w", err)
		}
		initCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		cmd := exec.CommandContext(initCtx, filepath.Join(binDir, "initdb"),
			"-D", dataDir, "-U", "postgres", "-A", "trust", "-E", "UTF8", "--locale=C", "--no-sync")
		if cfg.Env != nil {
			cmd.Env = cfg.Env
		}
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			release()
			return nil, fmt.Errorf("pgcluster: initdb: %w: %s", err, strings.TrimSpace(string(out)))
		}
		fresh = true
	}

	// Only trust auth on the private Unix socket; no host lines.
	hbaPath := filepath.Join(dataDir, "pg_hba.conf")
	if err := os.WriteFile(hbaPath, []byte("local all all trust\n"), 0o600); err != nil {
		release()
		return nil, fmt.Errorf("pgcluster: write pg_hba.conf: %w", err)
	}
	if err := os.Chmod(hbaPath, 0o600); err != nil {
		release()
		return nil, fmt.Errorf("pgcluster: chmod pg_hba.conf: %w", err)
	}

	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		release()
		return nil, fmt.Errorf("pgcluster: open postgres log: %w", err)
	}

	c := &Cluster{
		stateDir:  stateDir,
		sockDir:   sockDir,
		dataDir:   dataDir,
		logPath:   logPath,
		binDir:    binDir,
		temporary: cfg.Temporary,
		env:       cfg.Env,
		ownerLock: lockFile,
		waitDone:  make(chan struct{}),
	}
	pid, err := c.launchPostgres(postgresArgs(dataDir, sockDir), logFile, cfg.Env)
	_ = logFile.Close()
	if err != nil {
		release()
		return nil, fmt.Errorf("pgcluster: start postgres: %w", err)
	}
	c.pid = pid

	readyCtx, cancelReady := context.WithTimeout(ctx, startupTimeout)
	err = c.waitReady(readyCtx)
	cancelReady()
	if err != nil {
		tail := readTail(logPath, 4096)
		stopCtx, cancelStop := context.WithTimeout(context.Background(), 20*time.Second)
		_ = c.Stop(stopCtx)
		cancelStop()
		if tail != "" {
			return nil, fmt.Errorf("pgcluster: postgres not ready: %w\n%s", err, tail)
		}
		return nil, fmt.Errorf("pgcluster: postgres not ready: %w", err)
	}

	if fresh && cfg.Bootstrap != nil {
		bootCtx, cancelBoot := context.WithTimeout(ctx, startupTimeout)
		conn, err := pgx.Connect(bootCtx, c.DSN("postgres"))
		if err == nil {
			err = cfg.Bootstrap(bootCtx, conn)
			closeErr := conn.Close(bootCtx)
			if err == nil {
				err = closeErr
			}
		}
		cancelBoot()
		if err != nil {
			stopCtx, cancelStop := context.WithTimeout(context.Background(), 20*time.Second)
			_ = c.Stop(stopCtx)
			cancelStop()
			return nil, fmt.Errorf("pgcluster: bootstrap: %w", err)
		}
	}
	return c, nil
}

func postgresArgs(dataDir, sockDir string) []string {
	return []string{
		"-D", dataDir,
		"-k", sockDir,
		"-c", "listen_addresses=",
		"-c", "unix_socket_permissions=0700",
		"-c", "fsync=off",
		// synchronous_commit stays on so a commit waits until its WAL is
		// written to the OS: a committed row then survives the Pdeathsig
		// SIGQUIT immediate shutdown and restart. fsync stays off because
		// tests simulate process death, not host power loss.
		"-c", "synchronous_commit=on",
		"-c", "full_page_writes=off",
		"-c", "shared_buffers=16MB",
		"-c", "max_connections=50",
	}
}

func (c *Cluster) launchPostgres(args []string, logFile *os.File, env []string) (int, error) {
	type launchResult struct {
		pid int
		err error
	}
	started := make(chan launchResult, 1)
	go func() {
		// Pdeathsig follows the thread that starts the child, so keep this
		// goroutine on one OS thread until the postmaster exits.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		cmd := exec.Command(filepath.Join(c.binDir, "postgres"), args...)
		if env != nil {
			cmd.Env = env
		}
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		configureSysProcAttr(cmd)
		if err := cmd.Start(); err != nil {
			started <- launchResult{err: err}
			return
		}
		started <- launchResult{pid: cmd.Process.Pid}
		_ = cmd.Wait()
		close(c.waitDone)
	}()
	res := <-started
	if res.err != nil {
		return 0, res.err
	}
	return res.pid, nil
}

func (c *Cluster) waitReady(ctx context.Context) error {
	sockPath := filepath.Join(c.sockDir, socketFileName)
	for {
		select {
		case <-c.waitDone:
			return errors.New("postgres exited during startup")
		default:
		}
		if _, err := os.Stat(sockPath); err == nil {
			attemptCtx, cancel := context.WithTimeout(ctx, time.Second)
			conn, err := pgx.Connect(attemptCtx, c.DSN("postgres"))
			if err == nil {
				var one int
				queryErr := conn.QueryRow(attemptCtx, "SELECT 1").Scan(&one)
				_ = conn.Close(attemptCtx)
				cancel()
				if queryErr == nil && one == 1 {
					return nil
				}
			} else {
				cancel()
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.waitDone:
			return errors.New("postgres exited during startup")
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func socketDirFor(stateDir string) (string, error) {
	abs, err := filepath.Abs(stateDir)
	if err != nil {
		return "", fmt.Errorf("pgcluster: resolve state directory: %w", err)
	}
	sum := sha256.Sum256([]byte(abs))
	hash := hex.EncodeToString(sum[:])[:12]
	var dir string
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); runtimeDir != "" {
		dir = filepath.Join(runtimeDir, "mc-"+hash)
	} else {
		dir = filepath.Join(os.TempDir(), fmt.Sprintf("mc-%d-%s", os.Getuid(), hash))
	}
	sockPath := filepath.Join(dir, socketFileName)
	if len(sockPath) > maxSocketPath {
		return "", fmt.Errorf("pgcluster: socket path %q is %d bytes, over the %d-byte limit", sockPath, len(sockPath), maxSocketPath)
	}
	return dir, nil
}

func ensureSocketDir(dir string) error {
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return fmt.Errorf("pgcluster: create socket directory: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("pgcluster: inspect socket directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("pgcluster: socket path %s is not a directory", dir)
	}
	if info.Mode().Perm() != 0o700 {
		return fmt.Errorf("pgcluster: socket directory %s has mode %o, want 0700", dir, info.Mode().Perm())
	}
	if !ownedByCurrentUser(info) {
		return fmt.Errorf("pgcluster: socket directory %s is not owned by uid %d", dir, os.Getuid())
	}
	return nil
}

// DSN returns the libpq connection string for dbname on this cluster's
// private socket.
func (c *Cluster) DSN(dbname string) string {
	return fmt.Sprintf("host=%s port=5432 user=postgres dbname=%s sslmode=disable",
		conninfoValue(c.sockDir), conninfoValue(dbname))
}

func conninfoValue(v string) string {
	if v == "" || strings.ContainsAny(v, " \t\r\n'\\") {
		v = strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v)
		return "'" + v + "'"
	}
	return v
}

// SocketDir returns the private socket directory.
func (c *Cluster) SocketDir() string { return c.sockDir }

// StateDir returns the cluster's state directory.
func (c *Cluster) StateDir() string { return c.stateDir }

// PID returns the postmaster process id.
func (c *Cluster) PID() int { return c.pid }

// Done is closed when the postmaster process exits.
func (c *Cluster) Done() <-chan struct{} { return c.waitDone }

// CreateDatabase clones template into a new database named name.
func (c *Cluster) CreateDatabase(ctx context.Context, name, template string) error {
	if name == "" || template == "" {
		return errors.New("pgcluster: database name and template are required")
	}
	conn, err := pgx.Connect(ctx, c.DSN("postgres"))
	if err != nil {
		return fmt.Errorf("pgcluster: connect for create database: %w", err)
	}
	defer conn.Close(context.Background())
	sql := fmt.Sprintf("CREATE DATABASE %s TEMPLATE %s STRATEGY %s",
		pgx.Identifier{name}.Sanitize(), pgx.Identifier{template}.Sanitize(), cloneStrategy)
	if _, err := conn.Exec(ctx, sql); err != nil {
		return fmt.Errorf("pgcluster: create database %s from %s: %w", name, template, err)
	}
	return nil
}

// DropDatabase drops name, forcing any open sessions closed.
func (c *Cluster) DropDatabase(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("pgcluster: database name is required")
	}
	conn, err := pgx.Connect(ctx, c.DSN("postgres"))
	if err != nil {
		return fmt.Errorf("pgcluster: connect for drop database: %w", err)
	}
	defer conn.Close(context.Background())
	sql := fmt.Sprintf("DROP DATABASE %s WITH (FORCE)", pgx.Identifier{name}.Sanitize())
	if _, err := conn.Exec(ctx, sql); err != nil {
		return fmt.Errorf("pgcluster: drop database %s: %w", name, err)
	}
	return nil
}

// Stop shuts the cluster down with SIGINT (fast shutdown), escalating to
// SIGQUIT after 10 seconds and SIGKILL after that, then removes the socket
// directory and, for a temporary cluster, the state directory.
func (c *Cluster) Stop(ctx context.Context) error {
	c.stopMu.Lock()
	defer c.stopMu.Unlock()
	if c.stopped {
		return c.stopErr
	}
	c.stopped = true

	var errs []error
	if err := signalInterrupt(c.pid); err != nil {
		errs = append(errs, err)
	}
	gone := waitDone(c.waitDone, 10*time.Second, ctx)
	if !gone {
		if err := signalQuit(c.pid); err != nil {
			errs = append(errs, err)
		}
		gone = waitDone(c.waitDone, 5*time.Second, ctx)
	}
	if !gone {
		if err := signalKill(c.pid); err != nil {
			errs = append(errs, err)
		}
		gone = waitDone(c.waitDone, 5*time.Second, context.Background())
	}
	if !gone {
		errs = append(errs, fmt.Errorf("pgcluster: postgres %d did not exit after SIGKILL", c.pid))
	} else {
		if err := os.RemoveAll(c.sockDir); err != nil {
			errs = append(errs, fmt.Errorf("pgcluster: remove socket directory: %w", err))
		}
		if c.temporary {
			if err := os.RemoveAll(c.stateDir); err != nil {
				errs = append(errs, fmt.Errorf("pgcluster: remove state directory: %w", err))
			}
		}
	}
	if c.ownerLock != nil {
		_ = platformUnlock(c.ownerLock)
		_ = c.ownerLock.Close()
		c.ownerLock = nil
	}
	c.stopErr = errors.Join(errs...)
	return c.stopErr
}

func waitDone(done <-chan struct{}, timeout time.Duration, ctx context.Context) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	case <-ctx.Done():
		return false
	}
}

func readTail(path string, max int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(b) > max {
		b = b[len(b)-max:]
	}
	return strings.TrimSpace(string(b))
}
