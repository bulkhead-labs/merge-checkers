package devstack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/pgcluster"
)

const (
	stackLockName       = "stack.lock"
	supervisorPIDName   = "supervisor.pid"
	runDirName          = "run"
	logsDirName         = "logs"
	ghfakeDirName       = "ghfake"
	keysDirName         = "keys"
	secretsDirName      = "secrets"
	defaultStartTimeout = 30 * time.Second
	postgresTimeout     = 60 * time.Second
	defaultStopGrace    = 10 * time.Second
)

// ProcessRecord identifies one process strongly enough to reclaim it later
// without matching by name.
type ProcessRecord struct {
	PID        int      `json:"pid"`
	PGID       int      `json:"pgid"`
	StartTicks uint64   `json:"start_ticks"`
	Exe        string   `json:"exe"`
	Argv       []string `json:"argv"`
}

// complete reports whether the record names a process strongly enough to be
// written or used for reclaim.
func (r ProcessRecord) complete() error {
	if r.PID <= 0 || r.StartTicks == 0 || r.Exe == "" || len(r.Argv) == 0 {
		return errors.New("incomplete process record")
	}
	return nil
}

func writeProcessRecord(path string, rec ProcessRecord) error {
	if err := rec.complete(); err != nil {
		return err
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(data, '\n'), 0o600)
}

func readProcessRecord(path string) (ProcessRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ProcessRecord{}, err
	}
	var rec ProcessRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return ProcessRecord{}, err
	}
	if err := rec.complete(); err != nil {
		return ProcessRecord{}, err
	}
	return rec, nil
}

// reclaimStalePidfiles stops process groups recorded by this stack's own
// run/*.pid files only when the pid, start time, executable and command line
// still match. Unrelated processes are never signalled, even if their name
// matches a role or postgres. The pidfiles are removed either way.
func reclaimStalePidfiles(stackDir string, grace time.Duration) error {
	runDir := filepath.Join(stackDir, runDirName)
	entries, err := os.ReadDir(runDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read run directory: %w", err)
	}
	var errs []error
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".pid") {
			continue
		}
		path := filepath.Join(runDir, entry.Name())
		rec, err := readProcessRecord(path)
		if err == nil && processMatches(rec) {
			pgid := rec.PGID
			if pgid <= 0 {
				pgid = rec.PID
			}
			if err := stopProcessGroup(pgid, grace); err != nil {
				errs = append(errs, fmt.Errorf("reclaim %s: %w", entry.Name(), err))
			}
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("remove stale pidfile %s: %w", path, err))
		}
	}
	if err := os.Remove(runDir); err != nil && !os.IsNotExist(err) {
		errs = append(errs, fmt.Errorf("remove run directory: %w", err))
	}
	return errors.Join(errs...)
}

func stopProcessGroup(pgid int, grace time.Duration) error {
	if pgid <= 0 {
		return nil
	}
	if !processGroupAlive(pgid) {
		return nil
	}
	if err := signalGroup(pgid, syscall.SIGTERM); err != nil {
		return fmt.Errorf("signal process group %d: %w", pgid, err)
	}
	if !waitGroupGone(pgid, grace) {
		if err := signalGroup(pgid, syscall.SIGKILL); err != nil {
			return fmt.Errorf("kill process group %d: %w", pgid, err)
		}
		if !waitGroupGone(pgid, 5*time.Second) {
			return fmt.Errorf("process group %d did not exit after SIGKILL", pgid)
		}
	}
	return nil
}

// reclaimStack reclaims stale child pidfiles and any stale Postgres recorded
// by this stack's own pidfiles and Postgres data directory.
func reclaimStack(stackDir string, grace time.Duration) error {
	if err := reclaimStalePidfiles(stackDir, grace); err != nil {
		return err
	}
	if err := pgcluster.Reclaim(stackDir, false); err != nil {
		if errors.Is(err, pgcluster.ErrInUse) {
			return fmt.Errorf("stack %s is in use by a live Postgres owner", stackDir)
		}
		return err
	}
	return nil
}

// cleanupTemporary removes state that only belongs to a running stack and is
// safe to drop on stop. Postgres data, ghfake state, logs, keys and sealed
// secrets stay so a restart resumes.
func cleanupTemporary(stackDir string) error {
	var errs []error
	for _, path := range []string{
		StackFilePath(stackDir),
		filepath.Join(stackDir, supervisorPIDName),
		filepath.Join(stackDir, ghfakeDirName, "control.token"),
	} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("remove %s: %w", path, err))
		}
	}
	if err := os.RemoveAll(filepath.Join(stackDir, runDirName)); err != nil {
		errs = append(errs, fmt.Errorf("remove run directory: %w", err))
	}
	return errors.Join(errs...)
}

// Stop stops the running stack identified by root and name, or reclaims a dead
// stack's stale processes and temporary state through its own pidfiles. It
// never touches another stack. With remove it deletes <root>/.mc/<name>/.
func Stop(ctx context.Context, root, name string, remove bool) error {
	if !platformSupported() {
		return errors.New("mc dev: Linux only for now")
	}
	if err := validateName(name); err != nil {
		return err
	}
	stackDir, err := StackDir(root, name)
	if err != nil {
		return err
	}
	info, err := os.Lstat(stackDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect stack directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("stack directory %s is not a directory", stackDir)
	}

	lockPath := filepath.Join(stackDir, stackLockName)
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open stack lock: %w", err)
	}
	defer lockFile.Close()
	defer func() { _ = platformUnlock(lockFile) }()

	locked := false
	lockErr := platformLock(lockFile)
	if lockErr == nil {
		locked = true
	} else if !isLockBusy(lockErr) {
		return fmt.Errorf("lock stack: %w", lockErr)
	}

	if !locked {
		rec, err := waitSupervisorRecord(ctx, stackDir, 2*time.Second)
		if err != nil {
			return fmt.Errorf("stack %s is running but supervisor.pid is not usable: %w", name, err)
		}
		if !processMatches(rec) {
			return fmt.Errorf("stack %s is running but supervisor pid %d does not match its pidfile", name, rec.PID)
		}
		if err := signalProcess(rec.PID, syscall.SIGTERM); err != nil {
			return fmt.Errorf("stop supervisor %d: %w", rec.PID, err)
		}
		deadline := time.Now().Add(60 * time.Second)
		for {
			err := platformLock(lockFile)
			if err == nil {
				locked = true
				break
			}
			if !isLockBusy(err) {
				return fmt.Errorf("lock stack: %w", err)
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out waiting for stack %s supervisor %d to stop", name, rec.PID)
			}
			time.Sleep(25 * time.Millisecond)
		}
		// The supervisor unlocked only at the end of shutdown; let it exit.
		_ = waitPIDGone(rec.PID, 5*time.Second)
	}
	if err := reclaimStack(stackDir, defaultStopGrace); err != nil {
		return err
	}
	if err := cleanupTemporary(stackDir); err != nil {
		return err
	}
	if remove {
		if err := os.RemoveAll(stackDir); err != nil {
			return fmt.Errorf("remove stack directory: %w", err)
		}
	}
	return nil
}

func waitSupervisorRecord(ctx context.Context, stackDir string, timeout time.Duration) (ProcessRecord, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		rec, err := readProcessRecord(filepath.Join(stackDir, supervisorPIDName))
		if err == nil {
			return rec, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return ProcessRecord{}, lastErr
		}
		select {
		case <-ctx.Done():
			return ProcessRecord{}, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}
