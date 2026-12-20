package devstack

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const helperConfigEnv = "DEVSTACK_SUPERVISOR_CONFIG"

type helperConfig struct {
	Root           string              `json:"root"`
	Name           string              `json:"name"`
	Roles          []string            `json:"roles"`
	RoleArgs       map[string][]string `json:"role_args,omitempty"`
	Executable     string              `json:"executable,omitempty"`
	RoleExecutable string              `json:"role_executable,omitempty"`
	Provision      string              `json:"provision,omitempty"`
	StopGraceNS    int64               `json:"stop_grace_ns,omitempty"`
}

// TestDevstackSupervisorHelper is the supervisor subprocess used by tests that
// need to signal or SIGKILL a real supervisor process.
func TestDevstackSupervisorHelper(t *testing.T) {
	configPath := os.Getenv(helperConfigEnv)
	if configPath == "" {
		return
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper read config: %v\n", err)
		os.Exit(2)
	}
	var hc helperConfig
	if err := json.Unmarshal(data, &hc); err != nil {
		fmt.Fprintf(os.Stderr, "helper parse config: %v\n", err)
		os.Exit(2)
	}
	cfg := Config{
		Root:           hc.Root,
		Name:           hc.Name,
		Roles:          hc.Roles,
		Executable:     hc.Executable,
		RoleExecutable: hc.RoleExecutable,
		RoleArgs:       hc.RoleArgs,
		StopGrace:      time.Duration(hc.StopGraceNS),
	}
	if hc.Provision == "fake" {
		cfg.Provision = func(ctx context.Context, req ProvisionRequest) (string, error) {
			return "1", nil
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := Run(ctx, cfg, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "mc dev: %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func testRepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

var (
	fakeRoleOnce sync.Once
	fakeRoleBin  string
	fakeRoleErr  error
	mcOnce       sync.Once
	mcBin        string
	mcBuildErr   error
)

func buildFakeRole(t *testing.T) string {
	t.Helper()
	fakeRoleOnce.Do(func() {
		root := testRepoRoot(t)
		dir, err := os.MkdirTemp("", "fakerole-bin-")
		if err != nil {
			fakeRoleErr = err
			return
		}
		bin := filepath.Join(dir, "fakerole")
		cmd := exec.Command("go", "build", "-o", bin, "./internal/devstack/testdata/fakerole")
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			fakeRoleErr = fmt.Errorf("build fakerole: %v\n%s", err, out)
			return
		}
		fakeRoleBin = bin
	})
	if fakeRoleErr != nil {
		t.Fatal(fakeRoleErr)
	}
	return fakeRoleBin
}

func buildMCForGhfake(t *testing.T) string {
	t.Helper()
	mcOnce.Do(func() {
		root := testRepoRoot(t)
		dir, err := os.MkdirTemp("", "mc-bin-")
		if err != nil {
			mcBuildErr = err
			return
		}
		bin := filepath.Join(dir, "mc")
		cmd := exec.Command("go", "build", "-o", bin, "./cmd/mc")
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			mcBuildErr = fmt.Errorf("build mc: %v\n%s", err, out)
			return
		}
		mcBin = bin
	})
	if mcBuildErr != nil {
		t.Fatal(mcBuildErr)
	}
	return mcBin
}

func tempWorktreeRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module testroot\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

type supervisorProc struct {
	t       *testing.T
	cmd     *exec.Cmd
	done    chan error
	stderr  *bytes.Buffer
	ready   string
	stack   *StackFile
	root    string
	name    string
	stopped bool
}

func startSupervisorConfig(t *testing.T, hc helperConfig) *supervisorProc {
	t.Helper()
	if hc.Root == "" {
		hc.Root = tempWorktreeRoot(t)
	}
	if hc.Executable == "" {
		hc.Executable = buildMCForGhfake(t)
	}
	if len(hc.Roles) > 0 && hc.RoleExecutable == "" {
		hc.RoleExecutable = buildFakeRole(t)
	}
	cfgPath := filepath.Join(t.TempDir(), "supervisor.json")
	data, err := json.Marshal(hc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDevstackSupervisorHelper$")
	cmd.Env = append(os.Environ(), helperConfigEnv+"="+cfgPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start supervisor helper: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	p := &supervisorProc{t: t, cmd: cmd, done: done, stderr: &stderr, root: hc.Root, name: hc.Name}
	lineCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		r := bufio.NewReader(stdout)
		line, err := r.ReadString('\n')
		if err != nil {
			errCh <- err
			return
		}
		lineCh <- line
	}()
	select {
	case p.ready = <-lineCh:
	case err := <-errCh:
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("supervisor exited before ready: %v\nstderr: %s", err, stderr.String())
	case <-time.After(90 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("timed out waiting for supervisor ready\nstderr: %s", stderr.String())
	}
	var ready struct {
		Event string `json:"event"`
		Stack string `json:"stack"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(p.ready)), &ready); err != nil || ready.Event != "ready" || ready.Stack == "" {
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("invalid supervisor ready line %q: %v\nstderr: %s", p.ready, err, stderr.String())
	}
	sf, err := ReadStack(filepath.Dir(ready.Stack))
	if err != nil {
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("ReadStack: %v", err)
	}
	p.stack = sf
	t.Cleanup(func() {
		if p.stopped {
			return
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
		}
	})
	return p
}

func (p *supervisorProc) signal(sig syscall.Signal) error {
	return p.cmd.Process.Signal(sig)
}

func (p *supervisorProc) kill() {
	if p.stopped {
		return
	}
	_ = p.cmd.Process.Kill()
	select {
	case err := <-p.done:
		_ = err
	case <-time.After(10 * time.Second):
		p.t.Fatalf("supervisor did not exit after SIGKILL")
	}
	p.stopped = true
}

func (p *supervisorProc) waitExit(timeout time.Duration) error {
	select {
	case err := <-p.done:
		p.stopped = true
		return err
	case <-time.After(timeout):
		return errors.New("timed out waiting for supervisor exit")
	}
}

func (p *supervisorProc) termAndWait() int {
	p.t.Helper()
	if err := p.signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		p.t.Fatalf("SIGTERM supervisor: %v", err)
	}
	err := p.waitExit(20 * time.Second)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		if err.Error() == "timed out waiting for supervisor exit" {
			p.t.Fatalf("%v", err)
		}
		return 0
	}
	return 0
}

func readRunPidRecords(t *testing.T, stackDir string) map[string]ProcessRecord {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(stackDir, runDirName))
	if err != nil {
		t.Fatalf("read run dir: %v", err)
	}
	out := map[string]ProcessRecord{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".pid") {
			continue
		}
		rec, err := readProcessRecord(filepath.Join(stackDir, runDirName, entry.Name()))
		if err != nil {
			t.Fatalf("read pidfile %s: %v", entry.Name(), err)
		}
		out[strings.TrimSuffix(entry.Name(), ".pid")] = rec
	}
	return out
}

func readPostgresPID(t *testing.T, stackDir string) int {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(stackDir, "pg", "data", "postmaster.pid"))
	if err != nil {
		t.Fatalf("read postmaster.pid: %v", err)
	}
	var pid int
	if _, err := fmt.Sscanf(strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0]), "%d", &pid); err != nil {
		t.Fatalf("parse postmaster.pid: %v", err)
	}
	return pid
}
