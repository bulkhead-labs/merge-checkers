// Package devstacktest starts an `mc dev` stack in a test and returns its
// parsed stack.json. Tests find ports and URLs only through the returned
// StackFile, never by assuming a port. On test failure it saves an allowlisted
// set of logs and traces under <worktree>/.mc/e2e-artifacts/ after checking
// they contain no secret material.
package devstacktest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// Options configures a test stack.
type Options struct {
	// Bin is the mc binary; empty builds ./cmd/mc once per test process.
	Bin string
	// Root is the worktree root holding go.mod; empty finds this repo.
	Root string
	// Name is the stack name; empty generates a unique e2e-<pid>-<random>-<n>
	// name.
	Name string
	// Roles is passed to --roles. Nil uses mc dev's default roles; an empty
	// non-nil slice runs Postgres and ghfake only.
	Roles []string
	// Env, when non-nil, replaces the supervisor's environment.
	Env []string
	// AuditOrg, when set, makes failure artifact capture run
	// `mc audit verify --org AuditOrg --dsn <owner DSN>` and save its output.
	AuditOrg string
	// ModelScript, when set, is passed to `mc dev --model-script` for the dev
	// fake model.
	ModelScript string
}

var (
	buildOnce sync.Once
	builtBin  string
	buildErr  error
	seq       atomic.Uint64
	nameSalt  = randomHex(4)
	runID     = fmt.Sprintf("%s-%d-%s", time.Now().UTC().Format("20060102T150405"), os.Getpid(), randomHex(3))

	sweepMu   sync.Mutex
	sweptRoot = map[string]bool{}
)

func randomHex(n int) string {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(raw)
}

func nextStackName() string {
	return fmt.Sprintf("e2e-%d-%s-%d", os.Getpid(), nameSalt, seq.Add(1))
}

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

// Stack is a running `mc dev` stack handle. Its File changes across Restart
// because ports can change.
type Stack struct {
	t           testing.TB
	bin         string
	root        string
	name        string
	roles       []string
	env         []string
	auditOrg    string
	modelScript string

	mu        sync.Mutex
	sf        *devstack.StackFile
	inviteURL string
	setupCode string
	cmd       *exec.Cmd
	done      chan error
	stderr    *bytes.Buffer
	cleaned   bool

	artMu     sync.Mutex
	artifacts []registeredArtifact
	secrets   []string
}

type registeredArtifact struct {
	name string
	fn   func() []byte
}

// Start launches mc dev for one stack, waits for its ready line, returns the
// parsed stack.json, and registers cleanup that stops and removes the stack.
// It is kept compatible with tests that only need the StackFile.
func Start(t testing.TB, opts Options) *devstack.StackFile {
	t.Helper()
	return StartStack(t, opts).File()
}

// StartStack launches mc dev for one stack and returns a handle with kill,
// restart and stop operations.
func StartStack(t testing.TB, opts Options) *Stack {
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
		name = nextStackName()
	}
	sweepStale(root, bin)

	cmd, done, stderr, sf, inviteURL, err := startDev(bin, root, name, opts.Roles, opts.Env, opts.ModelScript)
	if err != nil {
		t.Fatal(err)
	}
	s := &Stack{
		t:           t,
		bin:         bin,
		root:        root,
		name:        name,
		roles:       append([]string(nil), opts.Roles...),
		env:         append([]string(nil), opts.Env...),
		auditOrg:    opts.AuditOrg,
		modelScript: opts.ModelScript,
		sf:          sf,
		inviteURL:   inviteURL,
		setupCode:   setupCodeFromURL(inviteURL),
		cmd:         cmd,
		done:        done,
		stderr:      stderr,
	}
	if inviteURL != "" {
		s.AddRedactSecret(inviteURL)
		s.addSetupCodeRedaction(s.setupCode)
	}
	// Registered first so the later artifact cleanup runs before it (LIFO).
	t.Cleanup(func() { s.stopAndRemove() })
	t.Cleanup(func() {
		if t.Failed() {
			s.captureArtifacts(t)
		}
	})
	return s
}

func startDev(bin, root, name string, roles, env []string, modelScript string) (*exec.Cmd, chan error, *bytes.Buffer, *devstack.StackFile, string, error) {
	args := []string{"dev", "--name", name}
	if modelScript != "" {
		args = append(args, "--model-script", modelScript)
	}
	if roles != nil {
		if len(roles) == 0 {
			args = append(args, "--roles", "none")
		} else {
			args = append(args, "--roles", strings.Join(roles, ","))
		}
	}
	cmd := exec.Command(bin, args...)
	cmd.Dir = root
	if env != nil {
		cmd.Env = env
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, nil, nil, "", err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, nil, nil, nil, "", fmt.Errorf("start mc dev: %v", err)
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
		return nil, nil, nil, nil, "", fmt.Errorf("mc dev exited before ready: %v\nstderr: %s", err, stderr.String())
	case <-time.After(120 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		return nil, nil, nil, nil, "", fmt.Errorf("timed out waiting for mc dev ready line\nstderr: %s", stderr.String())
	}
	var ready struct {
		Event     string `json:"event"`
		Stack     string `json:"stack"`
		InviteURL string `json:"invite_url"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &ready); err != nil || ready.Event != "ready" || ready.Stack == "" {
		_ = cmd.Process.Kill()
		<-done
		return nil, nil, nil, nil, "", fmt.Errorf("invalid mc dev ready line %q (err %v)\nstderr: %s", line, err, stderr.String())
	}
	sf, err := devstack.ReadStack(filepath.Dir(ready.Stack))
	if err != nil {
		_ = cmd.Process.Kill()
		<-done
		return nil, nil, nil, nil, "", fmt.Errorf("read stack.json: %v", err)
	}
	return cmd, done, &stderr, sf, ready.InviteURL, nil
}

// File returns the current stack.json contents. The pointer is replaced by
// Restart.
func (s *Stack) File() *devstack.StackFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sf
}

// InviteURL returns the first-start one-time enrollment invite URL from the
// supervisor's ready line, held in memory only. Restart on an initialized
// stack returns empty.
func (s *Stack) InviteURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inviteURL
}

// SetupCode returns the first-start one-time setup code from the invite URL
// fragment, held in memory only. Restart on an initialized stack returns
// empty.
func (s *Stack) SetupCode() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setupCode
}

func setupCodeFromURL(inviteURL string) string {
	const marker = "#code="
	idx := strings.Index(inviteURL, marker)
	if idx < 0 {
		return ""
	}
	return inviteURL[idx+len(marker):]
}

func (s *Stack) addSetupCodeRedaction(code string) {
	if code == "" {
		return
	}
	s.AddRedactSecret(code)
	s.AddRedactSecret(strings.ReplaceAll(code, "-", ""))
}

// Kill9 sends SIGKILL to the supervisor and waits for it to exit. Children
// stop through their Pdeathsig; inspect their pidfiles to assert that.
func (s *Stack) Kill9() {
	s.t.Helper()
	s.mu.Lock()
	cmd, done := s.cmd, s.done
	s.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		s.t.Fatal("Kill9: stack was never started")
	}
	select {
	case <-done:
		return
	default:
	}
	if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		s.t.Fatalf("kill -9 supervisor: %v", err)
	}
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		s.t.Fatal("timed out waiting for supervisor to exit after SIGKILL")
	}
}

// Restart starts `mc dev --name <same>` again and re-reads stack.json because
// ports can change.
func (s *Stack) Restart(t testing.TB) {
	t.Helper()
	s.mu.Lock()
	bin, root, name, roles, env, modelScript := s.bin, s.root, s.name, s.roles, s.env, s.modelScript
	s.mu.Unlock()
	cmd, done, stderr, sf, inviteURL, err := startDev(bin, root, name, roles, env, modelScript)
	if err != nil {
		t.Fatal(err)
	}
	if inviteURL != "" {
		s.AddRedactSecret(inviteURL)
		s.addSetupCodeRedaction(setupCodeFromURL(inviteURL))
	}
	s.mu.Lock()
	s.cmd, s.done, s.stderr, s.sf, s.inviteURL, s.setupCode = cmd, done, stderr, sf, inviteURL, setupCodeFromURL(inviteURL)
	s.mu.Unlock()
}

// Stop stops the stack through `mc dev stop --name <name> --remove`, waits
// for the supervisor to exit and deletes the stack directory. It is
// idempotent.
func (s *Stack) Stop() {
	s.t.Helper()
	s.stopAndRemove()
}

func (s *Stack) stopAndRemove() {
	s.mu.Lock()
	if s.cleaned {
		s.mu.Unlock()
		return
	}
	s.cleaned = true
	bin, root, name, cmd, done := s.bin, s.root, s.name, s.cmd, s.done
	s.inviteURL = ""
	s.setupCode = ""
	s.mu.Unlock()

	stop := exec.Command(bin, "dev", "stop", "--name", name, "--remove")
	stop.Dir = root
	if out, err := stop.CombinedOutput(); err != nil {
		s.t.Logf("mc dev stop %s: %v: %s", name, err, out)
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Signal(os.Interrupt)
		}
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			if cmd != nil && cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
		}
	}
}

// AddRedactSecret registers a secret value that failure artifact capture must
// never keep. It is used for the webhook secret and test-issued tokens.
func (s *Stack) AddRedactSecret(secret string) {
	if secret == "" {
		return
	}
	s.artMu.Lock()
	s.secrets = append(s.secrets, secret)
	s.artMu.Unlock()
}

// RegisterArtifact registers a lazily captured extra artifact for failure
// output (for example an SSE transcript or HTTP trace).
func (s *Stack) RegisterArtifact(name string, fn func() []byte) {
	if name == "" || fn == nil {
		return
	}
	name = filepath.ToSlash(filepath.Clean(name))
	s.artMu.Lock()
	for i := range s.artifacts {
		if s.artifacts[i].name == name {
			s.artifacts[i].fn = fn
			s.artMu.Unlock()
			return
		}
	}
	s.artifacts = append(s.artifacts, registeredArtifact{name: name, fn: fn})
	s.artMu.Unlock()
}

// RecordArtifact records a fixed extra artifact for failure output.
func (s *Stack) RecordArtifact(name string, data []byte) {
	cp := append([]byte(nil), data...)
	s.RegisterArtifact(name, func() []byte { return cp })
}

func (s *Stack) captureArtifacts(t testing.TB) {
	t.Helper()
	s.mu.Lock()
	sf := s.sf
	s.mu.Unlock()
	if sf == nil {
		return
	}

	s.artMu.Lock()
	regs := append([]registeredArtifact(nil), s.artifacts...)
	secrets := append([]string(nil), s.secrets...)
	s.artMu.Unlock()
	if control, err := os.ReadFile(filepath.Join(sf.StackDir, "ghfake", "control.token")); err == nil {
		if v := strings.TrimSpace(string(control)); v != "" {
			secrets = append(secrets, v)
		}
	}

	var extras []artifactFile
	for _, reg := range regs {
		data := reg.fn()
		extras = append(extras, artifactFile{name: reg.name, data: data})
	}
	if s.auditOrg != "" {
		if data, ok := runAuditVerify(s.bin, sf, s.auditOrg); ok {
			extras = append(extras, artifactFile{name: "audit-verify.txt", data: data})
		}
	}

	testName := sanitizeName(t.Name())
	dest := filepath.Join(s.root, ".mc", "e2e-artifacts", runID, testName)
	kept, withheld, err := saveArtifacts(sf.StackDir, dest, extras, secrets)
	if err != nil {
		t.Logf("e2e artifacts withheld: %v", err)
		return
	}
	if len(withheld) > 0 {
		t.Logf("e2e artifacts skipped %v", withheld)
	}
	t.Logf("e2e artifacts saved at %s (%v)", dest, kept)
}

func runAuditVerify(bin string, sf *devstack.StackFile, org string) ([]byte, bool) {
	ownerDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleOwner)
	if err != nil {
		return []byte(fmt.Sprintf("mc audit verify: derive owner DSN: %v\n", err)), true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "audit", "verify", "--org", org, "--dsn", ownerDSN)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.Getenv("TMPDIR"),
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		out = append(out, []byte(fmt.Sprintf("exit: %v\n", err))...)
	}
	return out, true
}

// ---- stale e2e- stack sweep ----

func sweepStale(root, bin string) {
	sweepMu.Lock()
	if sweptRoot[root] {
		sweepMu.Unlock()
		return
	}
	sweptRoot[root] = true
	sweepMu.Unlock()

	_ = sweepStaleWith(root, func(name string) error {
		cmd := exec.Command(bin, "dev", "stop", "--name", name, "--remove")
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("mc dev stop %s --remove: %v: %s", name, err, strings.TrimSpace(string(out)))
		}
		return nil
	})
}

// sweepStaleWith stops and removes each .mc/e2e-* stack whose stack.lock is
// free, so a live stack (including one from a concurrent test run) is never
// touched.
func sweepStaleWith(root string, stop func(name string) error) error {
	mcDir := filepath.Join(root, ".mc")
	entries, err := os.ReadDir(mcDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read .mc: %w", err)
	}
	var errs []error
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "e2e-") || entry.Name() == "e2e-artifacts" {
			continue
		}
		dir := filepath.Join(mcDir, entry.Name())
		free, err := stackLockFree(dir)
		if err != nil {
			errs = append(errs, fmt.Errorf("lock %s: %w", entry.Name(), err))
			continue
		}
		if !free {
			continue
		}
		if err := stop(entry.Name()); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func stackLockFree(stackDir string) (bool, error) {
	f, err := os.OpenFile(filepath.Join(stackDir, "stack.lock"), os.O_RDWR, 0)
	if os.IsNotExist(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return false, nil
		}
		return false, err
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return true, nil
}

// ---- failure artifacts ----

type artifactFile struct {
	name string
	data []byte
}

var (
	tokenPatterns = []*regexp.Regexp{
		regexp.MustCompile(`mct_[A-Za-z0-9_-]{20,}`),
		regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`),
		regexp.MustCompile(`ghs_[A-Za-z0-9_]{20,}`),
	}
	unsafeNameChars = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)
)

func sanitizeName(name string) string {
	name = unsafeNameChars.ReplaceAllString(name, "_")
	if name == "" || name == "." || name == ".." {
		return "test"
	}
	return name
}

// saveArtifacts copies only allowlisted stack files plus extras into dest,
// after scanning everything for token patterns and the supplied secrets. If
// any candidate contains secret material, nothing is written and an error
// naming the file is returned (never the secret itself).
func saveArtifacts(stackDir, dest string, extras []artifactFile, secrets []string) (kept, withheld []string, err error) {
	if control, cerr := os.ReadFile(filepath.Join(stackDir, "ghfake", "control.token")); cerr == nil {
		if v := strings.TrimSpace(string(control)); v != "" {
			secrets = append(secrets, v)
		}
	}
	candidates, withheld, err := collectArtifacts(stackDir, extras)
	if err != nil {
		return nil, withheld, err
	}
	for _, f := range candidates {
		if why, hit := containsSecret(f.data, secrets); hit {
			return nil, nil, fmt.Errorf("secret material (%s) in %s", why, f.name)
		}
	}
	for _, f := range candidates {
		path := filepath.Join(dest, filepath.FromSlash(f.name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return kept, withheld, err
		}
		if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
			return kept, withheld, err
		}
		if err := os.WriteFile(path, f.data, 0o600); err != nil {
			return kept, withheld, err
		}
		kept = append(kept, f.name)
	}
	if len(candidates) == 0 {
		return kept, withheld, nil
	}
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return kept, withheld, err
	}
	return kept, withheld, nil
}

func collectArtifacts(stackDir string, extras []artifactFile) (files []artifactFile, withheld []string, err error) {
	addFile := func(rel string) {
		rel = filepath.ToSlash(rel)
		if rel == "keys" || strings.HasPrefix(rel, "keys/") ||
			rel == "secrets" || strings.HasPrefix(rel, "secrets/") ||
			rel == "ghfake/control.token" ||
			rel == "pg/data" || strings.HasPrefix(rel, "pg/data/") {
			withheld = append(withheld, rel)
			return
		}
		data, err := os.ReadFile(filepath.Join(stackDir, filepath.FromSlash(rel)))
		if err != nil {
			return
		}
		files = append(files, artifactFile{name: rel, data: data})
	}

	addFile("stack.json")
	addFile("ghfake/state.json")
	if entries, err := os.ReadDir(filepath.Join(stackDir, "logs")); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".log") {
				continue
			}
			addFile(filepath.Join("logs", entry.Name()))
		}
	}
	if entries, err := os.ReadDir(filepath.Join(stackDir, "pg")); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".log") {
				continue
			}
			addFile(filepath.Join("pg", entry.Name()))
		}
	}
	for _, extra := range extras {
		rel := filepath.ToSlash(filepath.Clean(extra.name))
		if rel == "." || filepath.IsAbs(rel) || strings.HasPrefix(rel, "../") || rel == ".." {
			withheld = append(withheld, extra.name)
			continue
		}
		if rel == "ghfake/control.token" || strings.HasPrefix(rel, "keys/") || strings.HasPrefix(rel, "secrets/") || strings.HasPrefix(rel, "pg/data/") {
			withheld = append(withheld, rel)
			continue
		}
		files = append(files, artifactFile{name: rel, data: append([]byte(nil), extra.data...)})
	}
	return files, withheld, nil
}

func containsSecret(data []byte, secrets []string) (string, bool) {
	for _, secret := range secrets {
		if secret != "" && bytes.Contains(data, []byte(secret)) {
			return "registered secret", true
		}
	}
	for _, re := range tokenPatterns {
		if re.Match(data) {
			return re.String(), true
		}
	}
	return "", false
}
