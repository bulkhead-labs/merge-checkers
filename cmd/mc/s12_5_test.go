package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/google/go-github/v93/github"
)

func buildMC(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "mc")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/mc: %v\n%s", err, out)
	}
	return bin
}

type ghfakeProcess struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr *bytes.Buffer
	ready  map[string]string
}

func startGhfakeProcess(t *testing.T, bin, addr, stateDir, token string) *ghfakeProcess {
	t.Helper()
	cmd := exec.Command(bin, "dev", "ghfake", "--addr", addr, "--state-dir", stateDir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start mc: %v", err)
	}
	if _, err := io.WriteString(stdin, token+"\n"); err != nil {
		t.Fatalf("write control token: %v", err)
	}
	_ = stdin.Close()
	reader := bufio.NewReader(stdout)
	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		line, err := reader.ReadString('\n')
		if err != nil {
			errCh <- err
			return
		}
		readyCh <- line
	}()
	select {
	case line := <-readyCh:
		var ready map[string]string
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &ready); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("ready line not JSON: %q (%v); stderr=%s", line, err, stderr.String())
		}
		return &ghfakeProcess{cmd: cmd, stdin: stdin, stdout: reader, stderr: stderr, ready: ready}
	case err := <-errCh:
		_ = cmd.Wait()
		t.Fatalf("reading ready line: %v; stderr=%s", err, stderr.String())
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("timed out waiting for ready line; stderr=%s", stderr.String())
	}
	return nil
}

func (p *ghfakeProcess) stop(t *testing.T, sig syscall.Signal) (int, string) {
	t.Helper()
	if err := p.cmd.Process.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("signal %v: %v", sig, err)
	}
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-time.After(10 * time.Second):
		_ = p.cmd.Process.Kill()
		t.Fatalf("process did not exit after %v", sig)
	}
	rest, _ := io.ReadAll(p.stdout)
	code := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("wait: %v", waitErr)
		}
	}
	return code, string(rest)
}

func runExpectExit(t *testing.T, bin string, args []string, stdin string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("mc %v timed out; stderr=%s", args, stderr.String())
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("run mc %v: %v", args, err)
		}
	}
	return code, stdout.String(), stderr.String()
}

func controlCall(t *testing.T, base, token, method, path string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base+"/_ghfake/v1"+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("control %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func driveProcess(t *testing.T, base, token string) {
	t.Helper()
	if status, body := controlCall(t, base, token, http.MethodPost, "/orgs", map[string]string{"login": "acme"}); status != http.StatusCreated {
		t.Fatalf("create org status %d body %s", status, body)
	}
	if status, body := controlCall(t, base, token, http.MethodPost, "/users", map[string]string{"login": "alice"}); status != http.StatusCreated {
		t.Fatalf("create user status %d body %s", status, body)
	}
	if status, body := controlCall(t, base, token, http.MethodPut, "/roles", map[string]string{"user": "alice", "org": "acme", "role": "owner"}); status != http.StatusOK {
		t.Fatalf("set role status %d body %s", status, body)
	}
	if status, body := controlCall(t, base, token, http.MethodPost, "/repos", map[string]any{"owner": "acme", "name": "r1", "private": true}); status != http.StatusCreated {
		t.Fatalf("create repo status %d body %s", status, body)
	}
	status, body := controlCall(t, base, token, http.MethodPost, "/users/alice/token", nil)
	if status != http.StatusCreated {
		t.Fatalf("issue user token status %d body %s", status, body)
	}
	var tokBody struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &tokBody); err != nil || tokBody.Token == "" {
		t.Fatalf("user token response: %v %s", err, body)
	}
	// Control requests without the token are refused.
	if status, _ := controlCall(t, base, "", http.MethodPost, "/orgs", map[string]string{"login": "nope"}); status != http.StatusUnauthorized {
		t.Fatalf("control without token status = %d, want 401", status)
	}
	// The control surface has no route to mint installation tokens or post checks.
	if status, _ := controlCall(t, base, token, http.MethodPost, "/check-runs", map[string]any{}); status != http.StatusNotFound {
		t.Fatalf("control check-runs route status = %d, want 404", status)
	}
	apiURL := base + "/api/v3/"
	client, err := github.NewClient(
		github.WithAuthToken(tokBody.Token),
		github.WithEnterpriseURLs(apiURL, apiURL),
	)
	if err != nil {
		t.Fatal(err)
	}
	repo, _, err := client.Repositories.Get(context.Background(), "acme", "r1")
	if err != nil {
		t.Fatalf("go-github Repositories.Get against process: %v", err)
	}
	if repo.GetFullName() != "acme/r1" {
		t.Errorf("repo full name = %q", repo.GetFullName())
	}
}

func TestS_12_5_GhfakeRunsAsProcess(t *testing.T) {
	bin := buildMC(t)
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	token1 := "ctl_process_token_one_7c1e"
	token2 := "ctl_process_token_two_4a9b"

	p1 := startGhfakeProcess(t, bin, "127.0.0.1:0", dir1, token1)
	p2 := startGhfakeProcess(t, bin, "127.0.0.1:0", dir2, token2)
	stopped1, stopped2 := false, false
	stopBoth := func() {
		if !stopped1 {
			stopped1 = true
			code, _ := p1.stop(t, syscall.SIGTERM)
			if code != 0 {
				t.Errorf("p1 exit code = %d, want 0", code)
			}
		}
		if !stopped2 {
			stopped2 = true
			code, _ := p2.stop(t, syscall.SIGTERM)
			if code != 0 {
				t.Errorf("p2 exit code = %d, want 0", code)
			}
		}
	}
	t.Cleanup(stopBoth)

	for i, p := range []*ghfakeProcess{p1, p2} {
		if p.ready["event"] != "ready" {
			t.Errorf("p%d ready event = %q, want ready", i+1, p.ready["event"])
		}
		if !strings.HasPrefix(p.ready["api_url"], "http://127.0.0.1:") || !strings.HasSuffix(p.ready["api_url"], "/api/v3/") {
			t.Errorf("p%d api_url = %q", i+1, p.ready["api_url"])
		}
		if !strings.HasPrefix(p.ready["git_url"], "http://127.0.0.1:") || !strings.HasSuffix(p.ready["git_url"], "/") {
			t.Errorf("p%d git_url = %q", i+1, p.ready["git_url"])
		}
	}
	if p1.ready["api_url"] == p2.ready["api_url"] {
		t.Errorf("two processes on :0 got the same api_url %q", p1.ready["api_url"])
	}
	base1 := strings.TrimSuffix(p1.ready["api_url"], "/api/v3/")
	base2 := strings.TrimSuffix(p2.ready["api_url"], "/api/v3/")
	driveProcess(t, base1, token1)
	driveProcess(t, base2, token2)

	// A third process on the first state directory is refused.
	code, stdout, stderr := runExpectExit(t, bin, []string{"dev", "ghfake", "--addr", "127.0.0.1:0", "--state-dir", dir1}, "ctl_third_token\n")
	if code == 0 {
		t.Errorf("third process on same dir exited 0, want refused")
	}
	if strings.Contains(stdout, `"ready"`) {
		t.Errorf("third process wrote a ready line: %q", stdout)
	}
	if !strings.Contains(stderr, "already in use") {
		t.Errorf("third process stderr = %q, want already in use", stderr)
	}

	// Non-loopback --addr and a missing control token are refused.
	code, stdout, stderr = runExpectExit(t, bin, []string{"dev", "ghfake", "--addr", "0.0.0.0:0", "--state-dir", t.TempDir()}, "ctl_token\n")
	if code == 0 || stdout != "" || !strings.Contains(stderr, "loopback") {
		t.Errorf("non-loopback: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runExpectExit(t, bin, []string{"dev", "ghfake", "--addr", "127.0.0.1:0", "--state-dir", t.TempDir()}, "")
	if code == 0 || stdout != "" || !strings.Contains(stderr, "control token") {
		t.Errorf("missing control token: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// SIGTERM shuts down gracefully, exits 0, releases the lock, and never
	// logs or writes the control token.
	code, rest := p1.stop(t, syscall.SIGTERM)
	stopped1 = true
	if code != 0 {
		t.Errorf("SIGTERM exit code = %d, want 0", code)
	}
	if strings.TrimSpace(rest) != "" {
		t.Errorf("extra stdout after ready line: %q", rest)
	}
	if strings.Contains(p1.stderr.String(), token1) {
		t.Errorf("stderr contains control token")
	}
	checkStateNoToken(t, dir1, token1)
	reopened, err := ghfake.Open(ghfake.Config{StateDir: dir1})
	if err != nil {
		t.Fatalf("state dir still locked after SIGTERM: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("close reopened: %v", err)
	}
	stopBoth()
}

func checkStateNoToken(t *testing.T, dir, token string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte(token)) {
			t.Errorf("control token found in state file %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
}
