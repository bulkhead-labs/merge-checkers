// Package devstacktest starts an `mc dev` stack in a test and returns its
// parsed stack.json. Tests find ports and URLs only through the returned
// StackFile, never by assuming a port.
package devstacktest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
)

// Options configures a test stack.
type Options struct {
	// Bin is the mc binary; empty builds ./cmd/mc once per test process.
	Bin string
	// Root is the worktree root holding go.mod; empty finds this repo.
	Root string
	// Name is the stack name; empty generates a unique name.
	Name string
	// Roles is passed to --roles. Nil uses mc dev's default roles; an empty
	// non-nil slice runs Postgres and ghfake only.
	Roles []string
	// Env, when non-nil, replaces the supervisor's environment.
	Env []string
}

var (
	buildOnce sync.Once
	builtBin  string
	buildErr  error
	seq       atomic.Uint64
)

func repoRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", errors.New("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..")), nil
}

func mcBinary(t testing.TB) string {
	t.Helper()
	buildOnce.Do(func() {
		root, err := repoRoot()
		if err != nil {
			buildErr = err
			return
		}
		dir, err := os.MkdirTemp("", "mc-devstacktest-")
		if err != nil {
			buildErr = err
			return
		}
		bin := filepath.Join(dir, "mc")
		cmd := exec.Command("go", "build", "-o", bin, "./cmd/mc")
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("build mc: %v\n%s", err, out)
			return
		}
		builtBin = bin
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return builtBin
}

// Start launches mc dev for one stack, waits for its ready line, returns the
// parsed stack.json, and registers cleanup that stops and removes the stack.
func Start(t testing.TB, opts Options) *devstack.StackFile {
	t.Helper()
	bin := opts.Bin
	if bin == "" {
		bin = mcBinary(t)
	}
	root := opts.Root
	if root == "" {
		var err error
		root, err = repoRoot()
		if err != nil {
			t.Fatal(err)
		}
	}
	name := opts.Name
	if name == "" {
		name = fmt.Sprintf("devtest-%d-%d", os.Getpid(), seq.Add(1))
	}
	args := []string{"dev", "--name", name}
	if opts.Roles != nil {
		if len(opts.Roles) == 0 {
			args = append(args, "--roles", "none")
		} else {
			args = append(args, "--roles", strings.Join(opts.Roles, ","))
		}
	}
	cmd := exec.Command(bin, args...)
	cmd.Dir = root
	if opts.Env != nil {
		cmd.Env = opts.Env
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start mc dev: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	reader := bufio.NewReader(stdout)
	lineCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		line, err := reader.ReadString('\n')
		if err != nil {
			errCh <- err
			return
		}
		lineCh <- line
	}()
	var line string
	select {
	case line = <-lineCh:
	case err := <-errCh:
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("mc dev exited before ready: %v\nstderr: %s", err, stderr.String())
	case <-time.After(120 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("timed out waiting for mc dev ready line\nstderr: %s", stderr.String())
	}
	var ready struct {
		Event string `json:"event"`
		Stack string `json:"stack"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &ready); err != nil || ready.Event != "ready" || ready.Stack == "" {
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("invalid mc dev ready line %q (err %v)\nstderr: %s", line, err, stderr.String())
	}
	sf, err := devstack.ReadStack(filepath.Dir(ready.Stack))
	if err != nil {
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("read stack.json: %v", err)
	}
	t.Cleanup(func() {
		stop := exec.Command(bin, "dev", "stop", "--name", name, "--remove")
		stop.Dir = root
		if out, err := stop.CombinedOutput(); err != nil {
			t.Logf("mc dev stop %s: %v: %s", name, err, out)
			_ = cmd.Process.Signal(os.Interrupt)
		}
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})
	return sf
}
