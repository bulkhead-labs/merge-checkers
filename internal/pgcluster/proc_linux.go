//go:build linux

package pgcluster

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func platformLock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func platformUnlock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

func isLockBusy(err error) bool {
	return errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN)
}

func ownedByCurrentUser(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// acquireLock waits for an exclusive flock, honoring ctx while waiting.
// platformLock is non-blocking; this loops around it.
func acquireLock(ctx context.Context, f *os.File) error {
	for {
		err := platformLock(f)
		if err == nil {
			return nil
		}
		if !isLockBusy(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func configureSysProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGQUIT,
	}
}

func processMatches(pid int, exePath, dataDir string) bool {
	if pid <= 0 {
		return false
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	if !samePath(exe, exePath) {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	args := strings.Split(string(b), "\x00")
	wantData := filepath.Clean(dataDir)
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-D" && i+1 < len(args):
			if filepath.Clean(args[i+1]) == wantData {
				return true
			}
		case strings.HasPrefix(args[i], "-D") && len(args[i]) > 2:
			if filepath.Clean(strings.TrimPrefix(args[i], "-D")) == wantData {
				return true
			}
		}
	}
	return false
}

func samePath(a, b string) bool {
	ea, err := filepath.EvalSymlinks(a)
	if err != nil {
		ea = filepath.Clean(a)
	}
	eb, err := filepath.EvalSymlinks(b)
	if err != nil {
		eb = filepath.Clean(b)
	}
	return filepath.Clean(ea) == filepath.Clean(eb)
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	// /proc/<pid>/stat is "pid (comm) state ..."; comm can contain spaces and
	// parentheses, so find the last ')'.
	text := string(data)
	idx := strings.LastIndexByte(text, ')')
	if idx < 0 || idx+1 >= len(text) {
		return syscall.Kill(pid, 0) == nil
	}
	state := strings.TrimSpace(text[idx+1:])
	if len(state) > 0 && state[0] == 'Z' {
		return false
	}
	return true
}

func waitPIDGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if !processAlive(pid) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func signalProcess(pid int, sig syscall.Signal) error {
	if pid <= 0 {
		return errors.New("invalid pid")
	}
	err := syscall.Kill(pid, sig)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

func signalInterrupt(pid int) error { return signalProcess(pid, syscall.SIGINT) }
func signalQuit(pid int) error      { return signalProcess(pid, syscall.SIGQUIT) }
func signalKill(pid int) error      { return signalProcess(pid, syscall.SIGKILL) }
