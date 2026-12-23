package demo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// CheckPlatform refuses non-Linux hosts, matching mc dev and pgcluster.
func CheckPlatform() error {
	if runtime.GOOS != "linux" {
		return errors.New("mc demo is Linux only for now")
	}
	return nil
}

var gitVersionRe = regexp.MustCompile(`(?m)git version (\d+)\.(\d+)`)

// CheckGit verifies that a system git >= 2.40 is on PATH (ghfake needs
// merge-tree --write-tree and --merge-base) for mc demo.
func CheckGit(ctx context.Context) error {
	return CheckGitFor(ctx, "mc demo")
}

// CheckGitFor verifies system git >= 2.40 for the named command.
func CheckGitFor(ctx context.Context, program string) error {
	if program == "" {
		program = "mc demo"
	}
	path, err := exec.LookPath("git")
	if err != nil {
		return errors.New("git is required on PATH (ghfake needs git 2.40 or newer)")
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, path, "--version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("run git --version: %w", err)
	}
	text := strings.TrimSpace(string(out))
	m := gitVersionRe.FindStringSubmatch(text)
	if m == nil {
		return fmt.Errorf("cannot read git version from %q (need git 2.40 or newer)", text)
	}
	var major, minor int
	if _, err := fmt.Sscan(m[1], &major); err != nil {
		return fmt.Errorf("cannot read git version from %q (need git 2.40 or newer)", text)
	}
	if _, err := fmt.Sscan(m[2], &minor); err != nil {
		return fmt.Errorf("cannot read git version from %q (need git 2.40 or newer)", text)
	}
	if major < 2 || (major == 2 && minor < 40) {
		return fmt.Errorf("git %d.%d is too old; ghfake and %s need git 2.40 or newer", major, minor, program)
	}
	return nil
}

var stackNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// ValidateName checks a demo stack name with mc dev's exact rules: it must
// match ^[a-z][a-z0-9-]{0,31}$ and may not start with test-.
func ValidateName(name string) error {
	if !stackNamePattern.MatchString(name) {
		return fmt.Errorf("invalid stack name %q: must match ^[a-z][a-z0-9-]{0,31}$", name)
	}
	if strings.HasPrefix(name, "test-") {
		return fmt.Errorf("invalid stack name %q: names may not start with test-", name)
	}
	return nil
}

// StackDir returns <abs root>/.mc/<name> after validating name.
func StackDir(root, name string) (string, error) {
	if err := ValidateName(name); err != nil {
		return "", err
	}
	if root == "" {
		return "", errors.New("demo: root directory is required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve root: %w", err)
	}
	return filepath.Join(filepath.Clean(abs), ".mc", name), nil
}

// PrepareStack refuses a busy stack, or removes a leftover stack whose lock is
// free (an earlier --keep run or a kill -9) through stopRemove (cmd/mc passes
// devstack.Stop, the same reclaim and remove path as mc dev stop --remove).
func PrepareStack(ctx context.Context, root, name string, out io.Writer, stopRemove func(ctx context.Context, root, name string, remove bool) error) error {
	return PrepareStackFor(ctx, root, name, "demo", out, stopRemove)
}

// PrepareStackFor refuses a busy stack, or removes a leftover stack whose lock
// is free through stopRemove. label names the command in the removal line.
func PrepareStackFor(ctx context.Context, root, name, label string, out io.Writer, stopRemove func(ctx context.Context, root, name string, remove bool) error) error {
	if label == "" {
		label = "demo"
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
	lockPath := filepath.Join(stackDir, "stack.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open stack lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			if pid := readSupervisorPID(filepath.Join(stackDir, "supervisor.pid")); pid > 0 {
				return fmt.Errorf("stack %s is already running (pid %d); stop it with mc dev stop --name %s", name, pid, name)
			}
			return fmt.Errorf("stack %s is already running; stop it with mc dev stop --name %s", name, name)
		}
		return fmt.Errorf("lock stack: %w", err)
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
	if out != nil {
		fmt.Fprintf(out, "removing previous %s stack .mc/%s/\n", label, name)
	}
	if stopRemove == nil {
		return errors.New("demo: stale stack cleanup is not configured")
	}
	if err := stopRemove(ctx, root, name, true); err != nil {
		return fmt.Errorf("remove previous demo stack: %w", err)
	}
	return nil
}

func readSupervisorPID(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	var rec struct {
		PID int `json:"pid"`
	}
	if err := json.Unmarshal(data, &rec); err != nil || rec.PID <= 0 {
		return 0
	}
	return rec.PID
}
