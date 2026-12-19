package pgcluster

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ErrInUse means a live owner still holds the state directory's owner lock.
var ErrInUse = errors.New("pgcluster: state directory is in use by a live owner")

const (
	quitWait = 5 * time.Second
	killWait = 5 * time.Second
)

// Reclaim cleans up a state directory whose owner lock is free. It stops a
// stale postmaster only if the pid in data/postmaster.pid is the cached
// postgres binary started with this data directory; another live pid in a
// stale pidfile is never signalled. If removeState is true, the state
// directory is removed. A live owner makes Reclaim return ErrInUse without
// changing anything.
func Reclaim(stateDir string, removeState bool) error {
	abs, err := filepath.Abs(stateDir)
	if err != nil {
		return fmt.Errorf("pgcluster: resolve state directory: %w", err)
	}
	if _, err := os.Stat(abs); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return fmt.Errorf("pgcluster: inspect state directory: %w", err)
	}
	pgDir := filepath.Join(abs, "pg")
	lockPath := filepath.Join(pgDir, "owner.lock")
	lockFile, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if os.IsNotExist(err) {
		if removeState {
			return os.RemoveAll(abs)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("pgcluster: open owner lock: %w", err)
	}
	defer lockFile.Close()
	if err := platformLock(lockFile); err != nil {
		if isLockBusy(err) {
			return ErrInUse
		}
		return fmt.Errorf("pgcluster: lock state directory: %w", err)
	}
	defer func() { _ = platformUnlock(lockFile) }()

	dataDir := filepath.Join(pgDir, "data")
	if _, err := os.Lstat(filepath.Join(dataDir, "postmaster.pid")); err == nil {
		binDir, err := EnsureBinaries(context.Background())
		if err != nil {
			return err
		}
		if err := reclaimLocked(dataDir, binDir); err != nil {
			return err
		}
	}
	if sockDir, err := socketDirFor(abs); err == nil {
		_ = os.RemoveAll(sockDir)
	}
	if removeState {
		if err := os.RemoveAll(abs); err != nil {
			return fmt.Errorf("pgcluster: remove state directory: %w", err)
		}
	}
	return nil
}

// reclaimLocked stops a stale postmaster recorded in the state directory's
// own postmaster.pid and removes the stale pidfile. The caller holds the
// owner lock for dataDir's state directory. It never signals a pid that does
// not match the cached postgres binary running with dataDir.
func reclaimLocked(dataDir, binDir string) error {
	pidPath := filepath.Join(dataDir, "postmaster.pid")
	data, err := os.ReadFile(pidPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("pgcluster: read postmaster.pid: %w", err)
	}
	pid := parsePID(data)
	if pid > 0 && processMatches(pid, filepath.Join(binDir, "postgres"), dataDir) {
		if err := signalQuit(pid); err != nil {
			return fmt.Errorf("pgcluster: stop stale postgres %d: %w", pid, err)
		}
		if !waitPIDGone(pid, quitWait) {
			if err := signalKill(pid); err != nil {
				return fmt.Errorf("pgcluster: kill stale postgres %d: %w", pid, err)
			}
			if !waitPIDGone(pid, killWait) {
				return fmt.Errorf("pgcluster: stale postgres %d did not exit", pid)
			}
		}
	}
	if err := os.Remove(pidPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("pgcluster: remove stale postmaster.pid: %w", err)
	}
	return nil
}

func parsePID(data []byte) int {
	line := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
	pid, err := strconv.Atoi(line)
	if err != nil {
		return 0
	}
	return pid
}
