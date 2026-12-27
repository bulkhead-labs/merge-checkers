//go:build e2e

package stack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/models/fakemodel"
	"github.com/bulkhead-labs/merge-checkers/internal/play"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/tokenadmin"
)

const (
	playOrg  = "acme"
	playRepo = "storefront"

	s123InviteRe   = `http://localhost:\d+/create-organization#code=[0-9A-Z]{4}(-[0-9A-Z]{4}){4}`
	s123ProposalRe = `http://localhost:\d+/proposals/prp_[0-9a-f]{32}`
	s123ReleaseRe  = `http://localhost:\d+/release-requests/rrq_[0-9a-f]{32}`
	s123AppRe      = `(?m)^App: (http://localhost:\d+)\s*$`
)

var (
	playInvitePattern   = regexp.MustCompile(s123InviteRe)
	playProposalPattern = regexp.MustCompile(s123ProposalRe)
	playReleasePattern  = regexp.MustCompile(s123ReleaseRe)
	playAppPattern      = regexp.MustCompile(s123AppRe)
	playTokenPattern    = regexp.MustCompile(`(mct_|ghp_|ghs_)[A-Za-z0-9_-]{20,}`)
)

type playSnap struct {
	appOrigin   string
	inviteURL   string
	inviteToken string
	proposalURL string
	releaseURL  string
	inviteCount int
	ready       bool
	stopped     bool
}

type playOutput struct {
	mu          sync.Mutex
	stdout      bytes.Buffer
	stderr      bytes.Buffer
	pending     []byte
	appOrigin   string
	inviteURL   string
	inviteToken string
	proposalURL string
	releaseURL  string
	inviteCount int
	ready       bool
	stopped     bool
}

func (o *playOutput) writeStdout(p []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stdout.Write(p)
	o.pending = append(o.pending, p...)
	for {
		idx := bytes.IndexByte(o.pending, '\n')
		if idx < 0 {
			break
		}
		line := string(o.pending[:idx])
		o.parseLine(line)
		o.pending = o.pending[idx+1:]
	}
	if o.stdout.Len() > 1<<20 {
		data := o.stdout.Bytes()
		o.stdout.Reset()
		o.stdout.Write(data[len(data)-(512<<10):])
	}
}

func (o *playOutput) writeStderr(p []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stderr.Write(p)
	if o.stderr.Len() > 1<<20 {
		data := o.stderr.Bytes()
		o.stderr.Reset()
		o.stderr.Write(data[len(data)-(512<<10):])
	}
}

func (o *playOutput) parseLine(line string) {
	if m := playAppPattern.FindStringSubmatch(line); len(m) == 2 {
		o.appOrigin = m[1]
	}
	for _, match := range playInvitePattern.FindAllString(line, -1) {
		o.inviteURL = match
		o.inviteCount++
		if idx := strings.Index(match, "#code="); idx >= 0 {
			o.inviteToken = match[idx+len("#code="):]
		}
	}
	if m := playProposalPattern.FindString(line); m != "" {
		o.proposalURL = m
	}
	if m := playReleasePattern.FindString(line); m != "" {
		o.releaseURL = m
	}
	if strings.Contains(line, "Playground ready:") {
		o.ready = true
	}
	if strings.Contains(line, "Stopped (state kept)") {
		o.stopped = true
	}
}

func (o *playOutput) snapshot() playSnap {
	o.mu.Lock()
	defer o.mu.Unlock()
	return playSnap{
		appOrigin: o.appOrigin, inviteURL: o.inviteURL, inviteToken: o.inviteToken,
		proposalURL: o.proposalURL, releaseURL: o.releaseURL,
		inviteCount: o.inviteCount, ready: o.ready, stopped: o.stopped,
	}
}

func (o *playOutput) text() (string, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.stdout.String(), o.stderr.String()
}

type playStdoutWriter struct{ o *playOutput }

func (w playStdoutWriter) Write(p []byte) (int, error) { w.o.writeStdout(p); return len(p), nil }

type playStderrWriter struct{ o *playOutput }

func (w playStderrWriter) Write(p []byte) (int, error) { w.o.writeStderr(p); return len(p), nil }

type playRun struct {
	t     *testing.T
	bin   string
	root  string
	name  string
	cmd   *exec.Cmd
	out   *playOutput
	exitC chan struct{}
	errMu sync.Mutex
	err   error
}

func startPlay(t *testing.T, name string, args ...string) *playRun {
	t.Helper()
	p, err := startPlayErr(t, name, args...)
	if err != nil {
		t.Fatalf("start mc play: %v", err)
	}
	return p
}

func startPlayErr(t *testing.T, name string, args ...string) (*playRun, error) {
	cmdArgs := append([]string{"play", "--name", name}, args...)
	cmd := exec.Command(mcBin, cmdArgs...)
	cmd.Dir = repoRootDir
	out := &playOutput{}
	cmd.Stdout = playStdoutWriter{o: out}
	cmd.Stderr = playStderrWriter{o: out}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &playRun{t: t, bin: mcBin, root: repoRootDir, name: name, cmd: cmd, out: out, exitC: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		p.errMu.Lock()
		p.err = err
		p.errMu.Unlock()
		close(p.exitC)
	}()
	return p, nil
}

func (p *playRun) waitExit(timeout time.Duration) error {
	select {
	case <-p.exitC:
		p.errMu.Lock()
		defer p.errMu.Unlock()
		return p.err
	case <-time.After(timeout):
		return fmt.Errorf("timed out waiting for mc play %s to exit", p.name)
	}
}

func (p *playRun) interrupt() int {
	p.t.Helper()
	code, err := p.interruptErr(45 * time.Second)
	if err != nil {
		p.t.Fatalf("mc play %s wait: %v", p.name, err)
	}
	return code
}

func (p *playRun) interruptErr(timeout time.Duration) (int, error) {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Signal(os.Interrupt)
	}
	err := p.waitExit(timeout)
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return -1, err
}

func (p *playRun) cleanup() {
	select {
	case <-p.exitC:
	default:
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Signal(os.Interrupt)
		}
		if err := p.waitExit(15 * time.Second); err != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
			_ = p.waitExit(5 * time.Second)
		}
	}
	stop := exec.Command(p.bin, "dev", "stop", "--name", p.name, "--remove")
	stop.Dir = p.root
	if out, err := stop.CombinedOutput(); err != nil {
		p.t.Logf("mc dev stop --name %s --remove: %v: %s", p.name, err, out)
	}
}

func (p *playRun) waitFor(desc string, timeout time.Duration, pred func(playSnap) bool) playSnap {
	p.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		snap := p.out.snapshot()
		if pred(snap) {
			return snap
		}
		if time.Now().After(deadline) {
			p.t.Fatalf("timed out waiting for %s; snap=%+v", desc, snap)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// s123Controller is the per-run loopback controller the browser spec uses to
// obtain the invite, proposal and release URLs that mc play prints and to wait
// for its ready line. It requires a per-run bearer token on every route.
type s123Controller struct {
	mu      sync.Mutex
	p       *playRun
	token   string
	url     string
	restart func() error
}

func newS123Controller(t *testing.T, p *playRun) *s123Controller {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	c := &s123Controller{p: p, token: base64.RawURLEncoding.EncodeToString(raw)}
	mux := http.NewServeMux()
	mux.HandleFunc("/wait", c.handleWait)
	mux.HandleFunc("/state", c.handleState)
	mux.HandleFunc("/play/restart", c.handleRestart)
	srv := httptest.NewServer(c.requireBearer(mux))
	t.Cleanup(srv.Close)
	c.url = srv.URL
	return c
}

func (c *s123Controller) current() *playRun {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.p
}

func (c *s123Controller) setPlay(p *playRun) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.p = p
}

func (c *s123Controller) setRestart(fn func() error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.restart = fn
}

func (c *s123Controller) requireBearer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		got := ""
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, prefix) {
			got = h[len(prefix):]
		}
		if c.token == "" || got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(c.token)) != 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (c *s123Controller) value(field string) string {
	snap := c.current().out.snapshot()
	switch field {
	case "invite_url":
		return snap.inviteURL
	case "proposal_url":
		return snap.proposalURL
	case "release_url":
		return snap.releaseURL
	case "done":
		if snap.ready {
			return "true"
		}
		return ""
	default:
		return ""
	}
}

func (c *s123Controller) handleState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	snap := c.current().out.snapshot()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"app_origin":   snap.appOrigin,
		"invite_url":   snap.inviteURL,
		"proposal_url": snap.proposalURL,
		"release_url":  snap.releaseURL,
		"ready":        snap.ready,
	})
}

// handleRestart stops mc play and restarts it on the same stack so the browser
// spec can prove resume at an intermediate stage while keeping its virtual
// authenticator credential.
func (c *s123Controller) handleRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	c.mu.Lock()
	restart := c.restart
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if restart == nil {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"restart is not configured"}`)
		return
	}
	if err := restart(); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": scrubS123Text(err.Error(), []string{c.token})})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

func (c *s123Controller) handleWait(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	field := r.URL.Query().Get("field")
	switch field {
	case "invite_url", "proposal_url", "release_url", "done":
	default:
		http.Error(w, "unknown field", http.StatusBadRequest)
		return
	}
	timeout := 120 * time.Second
	if raw := r.URL.Query().Get("timeout_ms"); raw != "" {
		var ms int
		if _, err := fmt.Sscanf(raw, "%d", &ms); err == nil && ms > 0 && ms <= 300000 {
			timeout = time.Duration(ms) * time.Millisecond
		}
	}
	deadline := time.Now().Add(timeout)
	for {
		if v := c.value(field); v != "" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"value": v})
			return
		}
		if r.Context().Err() != nil || time.Now().After(deadline) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusGatewayTimeout)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "timeout"})
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestS_123_1_PlayNoSeedLifecycleAndFresh(t *testing.T) {
	t.Helper()
	root := repoRootDir
	name := fmt.Sprintf("s123-ns-%d-%s", os.Getpid(), s123RandomHex(3))

	p1 := startPlay(t, name, "--no-seed")
	p1Done := false
	t.Cleanup(func() {
		if !p1Done {
			p1.cleanup()
		}
	})
	snap1 := p1.waitFor("no-seed app origin and invite", 120*time.Second, func(s playSnap) bool {
		return s.appOrigin != "" && s.inviteURL != "" && s.inviteToken != ""
	})
	stdout1, _ := p1.out.text()
	for _, want := range []string{
		"Personas: none seeded (--no-seed", "does not open a browser", "Stop and keep state",
	} {
		if !strings.Contains(stdout1, want) {
			t.Errorf("no-seed stdout missing %q", want)
		}
	}
	if snap1.inviteCount != 1 {
		t.Errorf("no-seed invite printed %d times, want 1", snap1.inviteCount)
	}
	stackDir := filepath.Join(root, ".mc", name)
	if _, err := os.Stat(filepath.Join(stackDir, "stack.json")); err != nil {
		t.Errorf("no-seed stack.json missing: %v", err)
	}
	if _, err := os.Stat(play.StatePath(stackDir)); !os.IsNotExist(err) {
		t.Errorf("no-seed wrote play-state.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stackDir, "play-work")); !os.IsNotExist(err) {
		t.Errorf("no-seed prepared a ghfake world work dir: %v", err)
	}
	rawStack, _ := os.ReadFile(filepath.Join(stackDir, "stack.json"))
	if bytes.Contains(rawStack, []byte(snap1.inviteToken)) || bytes.Contains(rawStack, []byte("#code=")) {
		t.Errorf("no-seed stack.json contains invite material")
	}
	if rawLogs, err := filepath.Glob(filepath.Join(stackDir, "logs", "*.log")); err == nil {
		for _, path := range rawLogs {
			data, _ := os.ReadFile(path)
			if bytes.Contains(data, []byte(snap1.inviteToken)) {
				t.Errorf("no-seed logs/%s contains invite token", filepath.Base(path))
			}
		}
	}

	if code := p1.interrupt(); code != 0 {
		t.Errorf("no-seed interrupt exit = %d, want 0", code)
	}
	p1Done = true
	if _, err := os.Stat(stackDir); err != nil {
		t.Errorf("no-seed state removed after Ctrl-C: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stackDir, "stack.json")); !os.IsNotExist(err) {
		t.Errorf("no-seed stack.json not removed after clean stop: %v", err)
	}

	// --fresh removes the stopped stack and prints a new invite URL.
	p2 := startPlay(t, name, "--fresh", "--no-seed")
	p2Done := false
	t.Cleanup(func() {
		if !p2Done {
			p2.cleanup()
		}
	})
	snap2 := p2.waitFor("fresh no-seed app origin and invite", 120*time.Second, func(s playSnap) bool {
		return s.appOrigin != "" && s.inviteURL != "" && s.inviteToken != ""
	})
	stdout2, _ := p2.out.text()
	if !strings.Contains(stdout2, "removing previous play stack .mc/"+name+"/") {
		t.Errorf("--fresh stdout missing removal line:\n%s", scrubS123(p2, snap2))
	}
	if snap2.inviteToken == snap1.inviteToken || snap2.inviteURL == snap1.inviteURL {
		t.Errorf("--fresh did not issue a new invite URL")
	}
	if _, err := os.Stat(play.StatePath(stackDir)); !os.IsNotExist(err) {
		t.Errorf("--fresh --no-seed wrote play-state.json")
	}
	if code := p2.interrupt(); code != 0 {
		t.Errorf("fresh no-seed interrupt exit = %d, want 0", code)
	}
	p2Done = true
	stop := exec.Command(mcBin, "dev", "stop", "--name", name, "--remove")
	stop.Dir = root
	if out, err := stop.CombinedOutput(); err != nil {
		t.Fatalf("mc dev stop --remove: %v: %s", err, out)
	}
	if _, err := os.Stat(stackDir); !os.IsNotExist(err) {
		t.Errorf("no-seed stack dir still exists after --remove: %v", err)
	}
}

// bounceS123Play proves mid-flow resume: once mc play has saved the
// proposal_created stage, stop it with Ctrl-C semantics, start it again on the
// same stack so internal/play attaches the ghfake world and replays events,
// and update the controller to the resumed run. It runs from the controller
// route handler, so it returns errors instead of calling t.Fatalf.
func bounceS123Play(t *testing.T, ctrl *s123Controller, name string) error {
	old := ctrl.current()
	stackDir := filepath.Join(repoRootDir, ".mc", name)
	st, err := play.LoadState(stackDir)
	if err != nil {
		return fmt.Errorf("load play state before mid-flow restart: %w", err)
	}
	if st.Stage != play.StageProposalCreated {
		return fmt.Errorf("play state stage before mid-flow restart = %q, want %q", st.Stage, play.StageProposalCreated)
	}
	code, err := old.interruptErr(45 * time.Second)
	if err != nil {
		return fmt.Errorf("interrupt mc play before mid-flow restart: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("mc play interrupt exit = %d before mid-flow restart, want 0", code)
	}
	t.Logf("mid-flow resume: stopped mc play at stage %s; restarting", st.Stage)
	resumed, err := startPlayErr(t, name)
	if err != nil {
		return fmt.Errorf("start resumed mc play: %w", err)
	}
	ctrl.setPlay(resumed)
	deadline := time.Now().Add(120 * time.Second)
	for {
		snap := resumed.out.snapshot()
		stdout, _ := resumed.out.text()
		if snap.proposalURL != "" && strings.Contains(stdout, "Resuming playground stack") {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for resumed mc play to print resume line and proposal URL")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestS_123_3_PlayClickThroughAndLifecycle(t *testing.T) {
	t.Helper()
	root := repoRootDir
	name := fmt.Sprintf("s123-%d-%s", os.Getpid(), s123RandomHex(3))
	evidenceDir := filepath.Join(root, ".mc", "e2e-artifacts", "s123-play")
	if err := os.RemoveAll(evidenceDir); err != nil {
		t.Fatalf("clear evidence dir: %v", err)
	}
	if err := os.MkdirAll(evidenceDir, 0o700); err != nil {
		t.Fatalf("create evidence dir: %v", err)
	}
	t.Logf("S-123-3 evidence dir: %s", evidenceDir)

	run := startPlay(t, name)
	initialRun := run
	ctrl := newS123Controller(t, run)
	ctrl.setRestart(func() error { return bounceS123Play(t, ctrl, name) })
	cleaned := false
	t.Cleanup(func() {
		if !cleaned {
			ctrl.current().cleanup()
		}
	})

	// mc play prints its header, App origin and one-time invite after preparing
	// the ghfake world; wait for both before starting the browser.
	snap := run.waitFor("mc play app origin and invite", 120*time.Second, func(s playSnap) bool {
		return s.appOrigin != "" && s.inviteURL != "" && s.inviteToken != ""
	})
	if snap.inviteCount != 1 {
		t.Fatalf("invite URL printed %d times before browser, want 1\nstdout:\n%s", snap.inviteCount, scrubS123(run, snap))
	}

	// Run the real browser click-through spec; it stops and resumes mc play at
	// an intermediate stage through the controller once the proposal exists.
	runS123Playwright(t, snap, snap.appOrigin, ctrl.url, ctrl.token)

	// Wait for mc play's ready line on the resumed run (release recorded,
	// decision flip and signer success observed).
	live := ctrl.current()
	if live == initialRun {
		t.Fatalf("mid-flow resume did not replace the mc play run")
	}
	midResumedStdout, midResumedStderr := live.out.text()
	for _, want := range []string{
		"Resuming playground stack", "stage proposal_created", "Playground status: stack already seeded",
	} {
		if !strings.Contains(midResumedStdout, want) {
			t.Errorf("mid-flow resumed stdout missing %q\n%s", want, scrubS123(live, snap))
		}
	}
	for _, banned := range []string{"Next steps:", "Open the App URL", "/create-organization#code="} {
		if strings.Contains(midResumedStdout, banned) {
			t.Errorf("mid-flow resumed stdout should not contain %q:\n%s", banned, scrubS123(live, snap))
		}
	}
	if snap.inviteToken != "" && (strings.Contains(midResumedStdout, snap.inviteToken) || strings.Contains(midResumedStderr, snap.inviteToken) ||
		strings.Contains(midResumedStdout, strings.ReplaceAll(snap.inviteToken, "-", "")) || strings.Contains(midResumedStderr, strings.ReplaceAll(snap.inviteToken, "-", ""))) {
		t.Errorf("mid-flow resumed output repeated the invite token")
	}
	run = live
	liveSnap := run.waitFor("mc play ready line", 120*time.Second, func(s playSnap) bool { return s.ready })
	if liveSnap.inviteCount != 0 {
		t.Fatalf("mid-flow resumed run printed an invite URL %d times, want 0", liveSnap.inviteCount)
	}
	if snap.inviteCount != 1 {
		t.Fatalf("invite URL printed %d times on the first run, want exactly 1", snap.inviteCount)
	}
	if liveSnap.appOrigin != "" && liveSnap.appOrigin != snap.appOrigin {
		t.Errorf("resumed app origin = %q, want %q", liveSnap.appOrigin, snap.appOrigin)
	}
	if liveSnap.proposalURL != "" {
		snap.proposalURL = liveSnap.proposalURL
	}
	if liveSnap.releaseURL != "" {
		snap.releaseURL = liveSnap.releaseURL
	}
	snap.ready = liveSnap.ready

	// ---- Live stack checks ----
	stackDir := filepath.Join(root, ".mc", name)
	sf, err := devstack.ReadStack(stackDir)
	if err != nil {
		t.Fatalf("read stack.json: %v", err)
	}
	rawStack, err := os.ReadFile(filepath.Join(stackDir, "stack.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawStack, []byte("invite_url")) || bytes.Contains(rawStack, []byte("setup_code")) || bytes.Contains(rawStack, []byte("#code=")) ||
		bytes.Contains(rawStack, []byte(snap.inviteToken)) || bytes.Contains(rawStack, []byte(strings.ReplaceAll(snap.inviteToken, "-", ""))) ||
		bytes.Contains(rawStack, []byte(ctrl.token)) {
		t.Errorf("stack.json contains invite or test-controller secret material")
	}
	if playTokenPattern.Match(rawStack) {
		t.Errorf("stack.json contains a token pattern")
	}

	// State file: mode 0600, non-secret fields only and matching event ids.
	statePath := play.StatePath(stackDir)
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat play-state.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("play-state.json mode = %o, want 0600", info.Mode().Perm())
	}
	rawState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{snap.inviteURL, snap.inviteToken, strings.ReplaceAll(snap.inviteToken, "-", ""), "#code=", ctrl.token, "mct_", "ghp_", "ghs_"} {
		if banned != "" && bytes.Contains(rawState, []byte(banned)) {
			t.Errorf("play-state.json contains secret %q", banned)
		}
	}
	state, err := play.LoadState(stackDir)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	if state.V != 2 || state.Stage != play.StageReady || !state.WorldReady || state.Org != playOrg || state.Repo != playRepo {
		t.Errorf("state = %+v, want ready version-2 non-secret %s/%s state", state, playOrg, playRepo)
	}
	if state.PR1 != 1 || state.PR2 != 2 || state.PR3 != 3 ||
		state.PR1DecisionID == "" || state.PR2DecisionID == "" || state.PR3DecisionID == "" ||
		state.PR1Head == "" || state.PR2Head == "" || state.PR3Head == "" || state.PR1MergeSHA == "" ||
		state.ProposalID == "" || state.ReleaseRequestID == "" || state.PolicyHash == "" ||
		state.PersonID == "" || state.BaseSHA == "" {
		t.Errorf("state missing seeded ids: %+v", state)
	}
	if state.ProposalApproveURL != snap.proposalURL || state.ReleaseApproveURL != snap.releaseURL {
		t.Errorf("state approve URLs = %q/%q, printed %q/%q", state.ProposalApproveURL, state.ReleaseApproveURL, snap.proposalURL, snap.releaseURL)
	}

	// Model script: non-secret, mode 0600, valid fakemodel pass script.
	scriptPath := play.ModelScriptPath(stackDir)
	scriptInfo, err := os.Stat(scriptPath)
	if err != nil {
		t.Fatalf("stat model script: %v", err)
	}
	if scriptInfo.Mode().Perm() != 0o600 {
		t.Errorf("model script mode = %o, want 0600", scriptInfo.Mode().Perm())
	}
	script, err := fakemodel.LoadScript(scriptPath)
	if err != nil {
		t.Fatalf("fakemodel.LoadScript: %v", err)
	}
	if script.Default == nil || script.Default.Verdict != "pass" || script.Default.Kind != "ok" {
		t.Errorf("model script default = %+v, want ok/pass", script.Default)
	}
	wantFinding := play.LoginFinding()
	if len(script.Match) != 1 || script.Match[0].Contains != play.LoginBypassLine ||
		script.Match[0].Response.Verdict != "deny" || len(script.Match[0].Response.Findings) != 1 ||
		script.Match[0].Response.Findings[0].Path != wantFinding.Path ||
		script.Match[0].Response.Findings[0].Line != wantFinding.Line ||
		script.Match[0].Response.Findings[0].Message != wantFinding.Message {
		t.Errorf("model script match = %+v, want the deny finding for %s line %d", script.Match, wantFinding.Path, wantFinding.Line)
	}

	// Invite token never appears in stack logs, state or model script.
	secrets := []string{snap.inviteURL, snap.inviteToken, strings.ReplaceAll(snap.inviteToken, "-", ""), ctrl.token}
	if rawLogs, err := filepath.Glob(filepath.Join(stackDir, "logs", "*.log")); err == nil {
		for _, path := range rawLogs {
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				continue
			}
			for _, secret := range secrets {
				if secret != "" && bytes.Contains(data, []byte(secret)) {
					t.Errorf("logs/%s contains a secret value", filepath.Base(path))
				}
			}
			if bytes.Contains(data, []byte("#token=")) || bytes.Contains(data, []byte("#code=")) {
				t.Errorf("logs/%s contains invite material", filepath.Base(path))
			}
			if playTokenPattern.Match(data) {
				t.Errorf("logs/%s contains a token pattern", filepath.Base(path))
			}
		}
	} else {
		t.Fatalf("glob logs: %v", err)
	}
	modelRaw, _ := os.ReadFile(scriptPath)
	for _, secret := range secrets {
		if secret != "" && bytes.Contains(modelRaw, []byte(secret)) {
			t.Errorf("model script contains secret")
		}
	}

	// mc audit verify passes on the live database.
	code, auditOut := runAuditVerifyOrgInTest(t, sf, playOrg)
	if code != 0 {
		t.Fatalf("mc audit verify exit = %d, want 0; output=%s", code, scrubS123(run, snap))
	}
	if !strings.Contains(auditOut, `ok org="`+playOrg+`"`) {
		t.Errorf("mc audit verify output = %q, want ok org=local", strings.TrimSpace(auditOut))
	}

	// ---- Event log verification ----
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	appDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	verifyPlayContentFinding(t, ctx, sf, pool)

	evs := loadPlayEvents(t, ctx, pool)
	verifyPlayEvents(t, evs, state, snap)

	// ---- Evidence files (redacted transcript, screenshots) ----
	initialStdout, initialStderr := initialRun.out.text()
	stdoutText, stderrText := run.out.text()
	wantLoginFinding := play.LoginFinding()
	for _, want := range []string{
		"Bob tries to merge PR #1. GitHub refuses (HTTP 405): Repository rule violations found.",
		"Bob merges PR #1 again. GitHub accepts (HTTP 200). main is now ",
		fmt.Sprintf("AI check on PR #3: %s line %d: %s", wantLoginFinding.Path, wantLoginFinding.Line, wantLoginFinding.Message),
	} {
		if !strings.Contains(stdoutText, want) {
			t.Errorf("resumed stdout missing %q\n%s", want, scrubS123(run, snap))
		}
	}
	for name, out := range map[string]string{"initial": initialStdout, "resumed": stdoutText} {
		for _, want := range []string{"ssh -N -L ", "carol"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s stdout missing %q", name, want)
			}
		}
	}
	transcript := scrubS123Text(
		initialStdout+"\n--- initial stderr ---\n"+initialStderr+
			"\n--- resumed stdout ---\n"+stdoutText+"\n--- resumed stderr ---\n"+stderrText,
		snapsecrets(snap, ctrl.token))
	for _, secret := range append(snapsecrets(snap, ctrl.token), ctrl.token) {
		if secret != "" && strings.Contains(transcript, secret) {
			t.Errorf("transcript leaked secret")
		}
	}
	if err := os.WriteFile(filepath.Join(evidenceDir, "transcript.txt"), []byte(transcript), 0o600); err != nil {
		t.Fatal(err)
	}
	summary := fmt.Sprintf("audit: %s\nevents: %v\nstate: %s\n", strings.TrimSpace(auditOut), eventTypes(evs), statePath)
	if err := os.WriteFile(filepath.Join(evidenceDir, "evidence.txt"), []byte(summary), 0o600); err != nil {
		t.Fatal(err)
	}
	screenshots, err := filepath.Glob(filepath.Join(evidenceDir, "*.png"))
	if err != nil {
		t.Fatal(err)
	}
	if len(screenshots) < 2 {
		t.Fatalf("screenshots = %v, want at least 2 2x screenshots", screenshots)
	}
	for _, path := range screenshots {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := png.DecodeConfig(f)
		_ = f.Close()
		if err != nil {
			t.Fatalf("decode screenshot %s: %v", path, err)
		}
		if cfg.Width < 2000 {
			t.Errorf("screenshot %s width = %d, want 2x (>= 2000)", filepath.Base(path), cfg.Width)
		}
	}

	// ---- Lifecycle: Ctrl-C keeps state, resume prints no invite, --fresh
	// refuses a running stack, --remove deletes the stack ----
	stateBefore := append([]byte(nil), rawState...)
	if code := run.interrupt(); code != 0 {
		t.Errorf("mc play interrupt exit = %d, want 0", code)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Errorf("play-state.json lost after Ctrl-C: %v", err)
	}
	if rawAfter, err := os.ReadFile(statePath); err != nil || !bytes.Equal(rawAfter, stateBefore) {
		t.Errorf("play-state.json changed after Ctrl-C: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stackDir, "stack.json")); !os.IsNotExist(err) {
		t.Errorf("stack.json should be removed after a clean stop, stat err=%v", err)
	}

	resumed := startPlay(t, name)
	resumedCleaned := false
	t.Cleanup(func() {
		if !resumedCleaned {
			resumed.cleanup()
		}
	})
	resumed.waitFor("resumed mc play ready", 120*time.Second, func(s playSnap) bool { return s.ready })
	resumedStdout, _ := resumed.out.text()
	if !strings.Contains(resumedStdout, "Resuming playground stack") {
		t.Errorf("resumed mc play did not print resume line:\n%s", scrubS123(resumed, resumed.out.snapshot()))
	}
	if !strings.Contains(resumedStdout, "Playground status: stack already seeded") {
		t.Errorf("released resume did not print concise status:\n%s", scrubS123(resumed, resumed.out.snapshot()))
	}
	if strings.Contains(resumedStdout, "Next steps:") || strings.Contains(resumedStdout, "Open the App URL") {
		t.Errorf("released resume printed the fresh next steps block")
	}
	if strings.Contains(resumedStdout, "/create-organization#code=") {
		t.Errorf("resumed mc play printed a setup link")
	}
	if rawAfter, err := os.ReadFile(statePath); err != nil || !bytes.Equal(rawAfter, stateBefore) {
		t.Errorf("play-state.json changed after resume: %v", err)
	}

	// --fresh refuses a running stack and leaves its state alone.
	freshCtx, freshCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer freshCancel()
	fresh := exec.CommandContext(freshCtx, mcBin, "play", "--name", name, "--fresh")
	fresh.Dir = root
	var freshOut, freshErr bytes.Buffer
	fresh.Stdout = &freshOut
	fresh.Stderr = &freshErr
	if err := fresh.Run(); err == nil {
		t.Errorf("mc play --fresh succeeded against a running stack")
	} else {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			t.Errorf("mc play --fresh exit err = %v, want exit 1", err)
		}
	}
	if !strings.Contains(freshErr.String(), "already running") || !strings.Contains(freshErr.String(), "mc dev stop --name "+name) {
		t.Errorf("--fresh running refusal stderr = %q, want already running and stop hint", freshErr.String())
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Errorf("--fresh removed running stack state: %v", err)
	}

	if code := resumed.interrupt(); code != 0 {
		t.Errorf("resumed mc play interrupt exit = %d, want 0", code)
	}
	resumedCleaned = true
	stop := exec.Command(mcBin, "dev", "stop", "--name", name, "--remove")
	stop.Dir = root
	if out, err := stop.CombinedOutput(); err != nil {
		t.Fatalf("mc dev stop --remove: %v: %s", err, out)
	}
	if _, err := os.Stat(stackDir); !os.IsNotExist(err) {
		t.Errorf("stack dir still exists after --remove: %v", err)
	}
	cleaned = true
}

func s123RandomHex(n int) string {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return fmt.Sprintf("%x", raw)
}

func snapsecrets(s playSnap, controllerToken string) []string {
	return []string{s.inviteURL, s.inviteToken, strings.ReplaceAll(s.inviteToken, "-", ""), controllerToken}
}

func scrubS123Text(text string, secrets []string) string {
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[REDACTED]")
		}
	}
	text = playTokenPattern.ReplaceAllString(text, "[REDACTED]")
	return text
}

func scrubS123(p *playRun, s playSnap) string {
	stdout, stderr := p.out.text()
	return scrubS123Text(tailString(stdout, 4096)+"\n--- stderr ---\n"+tailString(stderr, 4096), snapsecrets(s, ""))
}

func runS123Playwright(t *testing.T, snap playSnap, appOrigin, ctrlURL, ctrlToken string) {
	t.Helper()
	webDir := filepath.Join(repoRootDir, "e2e", "web")
	if _, err := os.Stat(filepath.Join(webDir, "node_modules", "playwright")); err != nil {
		t.Fatalf("e2e/web dependencies missing (run make web-e2e-deps): %v", err)
	}
	// Scrub every fixture secret (controller token, invite URL and invite
	// fragment token), matching the M2 harness scrub hygiene.
	secrets := snapsecrets(snap, ctrlToken)
	stdout := newBoundedBuffer(playwrightStdoutLimit)
	stderr := newBoundedBuffer(playwrightStderrLimit)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "npx", "--no-install", "playwright", "test",
		"tests/s123_play.spec.ts", "--reporter=json")
	cmd.Dir = webDir
	env := playwrightSubprocessEnv(appOrigin)
	env = append(env,
		"MC_E2E_CONTROL_URL="+ctrlURL,
		"MC_E2E_CONTROL_TOKEN="+ctrlToken,
	)
	cmd.Env = env
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := validateS123PlaywrightCmd(cmd, ctrlToken, snap.inviteURL, snap.inviteToken); err != nil {
		t.Fatalf("S-123 Playwright boundary: %v", err)
	}
	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("S-123 Playwright timed out\nstderr:\n%s", scrubS123Text(tailString(stderr.String(), playwrightFailureBytes), secrets))
	}
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run S-123 Playwright: %v\nstderr:\n%s", err, scrubS123Text(tailString(stderr.String(), playwrightFailureBytes), secrets))
		}
		exitCode = exitErr.ExitCode()
	}
	if exitCode != 0 {
		t.Fatalf("S-123 Playwright exit = %d\nstdout:\n%s\nstderr:\n%s",
			exitCode, scrubS123Text(tailString(stdout.String(), playwrightFailureBytes), secrets),
			scrubS123Text(tailString(stderr.String(), playwrightFailureBytes), secrets))
	}
	if stdout.Truncated() {
		t.Fatalf("S-123 Playwright JSON report exceeded %d bytes", playwrightStdoutLimit)
	}
	for name, secret := range map[string]string{
		"controller token":   ctrlToken,
		"invite URL":         snap.inviteURL,
		"setup code":         snap.inviteToken,
		"setup code compact": strings.ReplaceAll(snap.inviteToken, "-", ""),
	} {
		if secret != "" && (strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret)) {
			t.Errorf("S-123 Playwright output contains the %s", name)
		}
	}
	if strings.Contains(stdout.String(), "/create-organization#code=") || strings.Contains(stderr.String(), "/create-organization#code=") ||
		strings.Contains(stdout.String(), "#code=") || strings.Contains(stderr.String(), "#code=") {
		t.Error("S-123 Playwright output contains setup material")
	}
	if playTokenPattern.Match(stdout.Bytes()) || playTokenPattern.Match(stderr.Bytes()) {
		t.Error("S-123 Playwright output contains a token pattern")
	}
	var report playwrightReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("parse S-123 Playwright report: %v\nstdout:\n%s", err, scrubS123Text(tailString(stdout.String(), playwrightFailureBytes), secrets))
	}
	if len(report.Errors) != 0 || report.Stats.Skipped != 0 || report.Stats.Unexpected != 0 || report.Stats.Flaky != 0 || report.Stats.Expected != 1 {
		t.Fatalf("S-123 Playwright stats = %+v errors=%d, want expected=1 skipped=0 unexpected=0 flaky=0", report.Stats, len(report.Errors))
	}
	var specs []playwrightSpec
	collectPlaywrightSpecs(report.Suites, &specs)
	found := false
	for _, spec := range specs {
		if !strings.Contains(spec.Title, "S-123-3") {
			t.Errorf("unexpected S-123 Playwright test %q", spec.Title)
			continue
		}
		found = true
		if !spec.Ok {
			t.Error("S-123-3 Playwright test is not ok")
		}
		for _, test := range spec.Tests {
			if test.Status != "expected" || test.ExpectedStatus != "passed" {
				t.Errorf("S-123-3 test status=%q expected=%q", test.Status, test.ExpectedStatus)
			}
		}
	}
	if !found {
		t.Error("S-123 Playwright report has no S-123-3 test")
	}
}

func validateS123PlaywrightCmd(cmd *exec.Cmd, token, inviteURL, inviteToken string) error {
	if token == "" {
		return errors.New("controller token is empty")
	}
	for _, arg := range cmd.Args {
		if strings.Contains(arg, token) {
			return errors.New("Playwright argv contains the controller token")
		}
		if strings.Contains(arg, "/create-organization#code=") || (inviteURL != "" && strings.Contains(arg, inviteURL)) ||
			(inviteToken != "" && (strings.Contains(arg, inviteToken) || strings.Contains(arg, strings.ReplaceAll(inviteToken, "-", "")))) {
			return errors.New("Playwright argv contains invite material")
		}
	}
	seen := 0
	for _, entry := range cmd.Env {
		if entry == "MC_E2E_CONTROL_TOKEN="+token {
			seen++
			continue
		}
		if strings.Contains(entry, token) {
			return errors.New("Playwright env contains the controller token outside MC_E2E_CONTROL_TOKEN")
		}
		if strings.Contains(entry, "/create-organization#code=") || strings.HasPrefix(entry, "MC_INVITE_URL=") ||
			(inviteURL != "" && strings.Contains(entry, inviteURL)) ||
			(inviteToken != "" && (strings.Contains(entry, inviteToken) || strings.Contains(entry, strings.ReplaceAll(inviteToken, "-", "")))) {
			return errors.New("Playwright env contains invite material")
		}
	}
	if seen != 1 {
		return fmt.Errorf("Playwright env has %d MC_E2E_CONTROL_TOKEN entries, want 1", seen)
	}
	return nil
}

func loadPlayEvents(t *testing.T, ctx context.Context, pool *pgxpool.Pool) []apigen.EventRecord {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT seq, type, subject, body FROM public.events WHERE org_id=$1 ORDER BY seq`, playOrg)
	if err != nil {
		t.Fatalf("query events: %v", err)
	}
	defer rows.Close()
	var out []apigen.EventRecord
	for rows.Next() {
		var seq int64
		var typ, subject string
		var body []byte
		if err := rows.Scan(&seq, &typ, &subject, &body); err != nil {
			t.Fatalf("scan event: %v", err)
		}
		var ev apigen.EventRecord
		if err := json.Unmarshal(body, &ev); err != nil {
			t.Fatalf("decode event body seq %d: %v", seq, err)
		}
		ev.Seq = seq
		if ev.Type == "" {
			ev.Type = typ
		}
		if ev.Subject == "" {
			ev.Subject = subject
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate events: %v", err)
	}
	if len(out) < 15 {
		t.Fatalf("events = %d, want a full seeded sequence", len(out))
	}
	return out
}

// verifyPlayContentFinding issues a read token for the test org and reads
// PR #3's content through the API, checking the first-check finding the gate
// recorded points at the login change line.
func verifyPlayContentFinding(t *testing.T, ctx context.Context, sf *devstack.StackFile, pool *pgxpool.Pool) {
	t.Helper()
	if sf.App == nil || sf.App.URL == "" {
		t.Fatal("stack.json has no app url")
	}
	admin, err := tokenadmin.New(pool, tokenadmin.ActorHostCLI)
	if err != nil {
		t.Fatalf("tokenadmin.New: %v", err)
	}
	issued, err := admin.Issue(ctx, playOrg, api.ScopeRead, "s123-content", time.Hour)
	if err != nil {
		t.Fatalf("issue read token: %v", err)
	}
	u := strings.TrimRight(sf.App.URL, "/") + "/v1/prs/" + playOrg + "/" + playRepo + "/3/content"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+issued.Token)
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET PR #3 content: %v", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET PR #3 content status = %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var content apigen.PRContent
	if err := json.Unmarshal(data, &content); err != nil {
		t.Fatalf("decode PR #3 content: %v", err)
	}
	want := play.LoginFinding()
	found := false
	for _, run := range content.Runs {
		if run.Check != "first-check" {
			continue
		}
		var record struct {
			Verdict *struct {
				Verdict  string `json:"verdict"`
				Findings []struct {
					Path    string `json:"path"`
					Line    int64  `json:"line"`
					Message string `json:"message"`
				} `json:"findings"`
			} `json:"verdict"`
		}
		if err := json.Unmarshal([]byte(run.Output), &record); err != nil || record.Verdict == nil {
			t.Fatalf("decode first-check output: %v (%s)", err, run.Output)
		}
		if record.Verdict.Verdict != "deny" {
			t.Errorf("PR #3 first-check verdict = %q, want deny", record.Verdict.Verdict)
		}
		for _, f := range record.Verdict.Findings {
			if f.Path == want.Path && f.Line == want.Line && f.Message == want.Message {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("PR #3 content first-check output has no finding %+v: runs=%+v", want, content.Runs)
	}
	if !strings.Contains(content.Diff.Text, play.LoginBypassLine) {
		t.Errorf("PR #3 content diff does not contain the login change line")
	}
}

func verifyPlayEvents(t *testing.T, evs []apigen.EventRecord, state *play.State, snap playSnap) {
	t.Helper()
	countType := func(typ string) int { return len(eventsOfType(evs, typ)) }
	for typ, want := range map[string]int{
		facts.TypeGateRPConfigured:   1,
		facts.TypePersonGitHubLinked: 1,
		facts.TypeCredentialEnrolled: 1,
		facts.TypePolicyVersion:      2,
		facts.TypeProposalCreated:    1,
		facts.TypeProposalApproved:   1,
		facts.TypeProposalApplied:    1,
		"decision.opened":            5,
		facts.TypeReleaseRequested:   1,
		facts.TypeReleaseRecorded:    1,
	} {
		if got := countType(typ); got != want {
			t.Errorf("event %s count = %d, want %d; events=%v", typ, got, want, eventTypes(evs))
		}
	}

	enrolled := credentialEnrolledByID(t, evs)
	if len(enrolled) != 1 {
		t.Fatalf("credential.enrolled = %d, want 1", len(enrolled))
	}
	var aliceID string
	for _, cred := range enrolled {
		aliceID = cred.PersonID
		if cred.BackupEligible {
			t.Errorf("playground key backup_eligible = true, want a hardware/device-bound key")
		}
	}
	if aliceID == "" || aliceID != state.PersonID {
		t.Errorf("alice person id = %q, state %q", aliceID, state.PersonID)
	}

	policies := eventsOfType(evs, facts.TypePolicyVersion)
	if len(policies) != 2 {
		t.Fatalf("policy.version = %d, want 2", len(policies))
	}
	first := decodeEventPayload[facts.PolicyVersion](t, policies[0])
	if got := first.Policy.Release.Approvers; len(got) != 1 || got[0] != aliceID {
		t.Errorf("bootstrap policy approvers = %v, want [%s]", got, aliceID)
	}
	if first.Policy.Governance == nil || len(first.Policy.Governance.Admins) != 1 || first.Policy.Governance.Admins[0] != aliceID {
		t.Errorf("bootstrap policy governance = %+v, want admin %s", first.Policy.Governance, aliceID)
	}
	second := decodeEventPayload[facts.PolicyVersion](t, policies[1])
	if policies[1].Subject != state.PolicyHash || engine.HashPolicy(second.Policy) != state.PolicyHash {
		t.Errorf("second policy.version subject=%q hash=%q state=%q", policies[1].Subject, engine.HashPolicy(second.Policy), state.PolicyHash)
	}
	if err := engine.ValidatePolicy(second.Policy); err != nil {
		t.Errorf("applied setup policy invalid: %v", err)
	}
	if len(second.Policy.Checks) != 2 {
		t.Fatalf("setup policy checks = %d, want 2", len(second.Policy.Checks))
	}
	if second.Policy.Checks[0].ID != "ci-workflow-edits" || second.Policy.Checks[1].ID != "first-check" ||
		second.Policy.Checks[1].Kind != engine.CheckKindLLM || second.Policy.Checks[1].LLM == nil ||
		second.Policy.Checks[1].LLM.Prompt != firstcheck.PromptText() {
		t.Errorf("setup policy checks = %+v, want ci-workflow-edits + production-prompt first-check", second.Policy.Checks)
	}
	for _, class := range []engine.ChangeClass{engine.ClassOrdinary, engine.ClassSensitive, engine.ClassPrivileged} {
		if th := second.Policy.Thresholds[class]; th.Hold != 1 || th.Pass != 2 {
			t.Errorf("%s thresholds = %+v, want hold 1 pass 2", class, th)
		}
	}
	if got := second.Policy.Repos; len(got) != 1 || got[0] != playOrg+"/"+playRepo {
		t.Errorf("setup policy repos = %v, want [%s/%s]", got, playOrg, playRepo)
	}
	if got := second.Policy.ClassPaths[engine.ClassPrivileged]; len(got) != 1 || got[0] != ".github/workflows" {
		t.Errorf("setup policy privileged paths = %v, want [.github/workflows]", got)
	}
	rel := second.Policy.Release
	if rel.Required != 1 || len(rel.Approvers) != 1 || rel.Approvers[0] != aliceID ||
		rel.AllowInitiators || !rel.AllowSyncedPasskeys || len(rel.AAGUIDs) != 0 {
		t.Errorf("setup policy release = %+v, want 1 approver alice, initiators off, synced on, empty aaguids", rel)
	}
	gov := second.Policy.Governance
	if gov == nil || len(gov.Admins) != 1 || gov.Admins[0] != aliceID || gov.AdminQuorum == nil || *gov.AdminQuorum != 1 ||
		gov.EnrollmentDelaySeconds == nil || *gov.EnrollmentDelaySeconds != 0 || gov.ChangeDelaySeconds == nil || *gov.ChangeDelaySeconds != 0 {
		t.Errorf("setup policy governance = %+v, want admin alice quorum 1 delays 0", gov)
	}
	ep, ok := second.Policy.Models[play.ModelRef]
	if !ok {
		t.Fatalf("setup policy models missing %q", play.ModelRef)
	}
	if ep.Provider != engine.ProviderOpenAICompatible || ep.Model != play.ModelName || ep.KeyName != "model_api_key" ||
		!strings.HasPrefix(ep.BaseURL, "http://127.0.0.1:") || !strings.HasSuffix(ep.BaseURL, "/v1") ||
		ep.Price.InputMicrosPerMTok != 0 || ep.Price.OutputMicrosPerMTok != 0 ||
		ep.Limits.ContextTokens != 128000 || ep.Limits.MaxOutputTokens != 4096 ||
		ep.Capability.V != 1 || ep.Capability.StructuredOutputTier != 1 || ep.Capability.Refusals != "error" {
		t.Errorf("setup policy model = %+v, want loopback openai-compatible fake-model config", ep)
	}

	created := decodeEventPayload[facts.ProposalCreated](t, eventsOfType(evs, facts.TypeProposalCreated)[0])
	if created.Action.Action != "policy.change" || created.Action.BasePolicyHash != policies[0].Subject ||
		created.Action.PolicyHash != state.PolicyHash || created.ProposerPersonID != "" {
		t.Errorf("proposal.created action = %+v proposer=%q", created.Action, created.ProposerPersonID)
	}
	approved := decodeEventPayload[facts.ProposalApproved](t, eventsOfType(evs, facts.TypeProposalApproved)[0])
	if approved.PersonID != aliceID {
		t.Errorf("proposal.approved person = %q, want alice %s", approved.PersonID, aliceID)
	}
	applied := decodeEventPayload[facts.ProposalApplied](t, eventsOfType(evs, facts.TypeProposalApplied)[0])
	if applied.PolicyHash != state.PolicyHash {
		t.Errorf("proposal.applied policy hash = %q, want %q", applied.PolicyHash, state.PolicyHash)
	}
	proposalEvents := eventsOfType(evs, facts.TypeProposalCreated)
	if proposalEvents[0].Subject != state.ProposalID || snap.proposalURL == "" || !strings.HasSuffix(snap.proposalURL, state.ProposalID) {
		t.Errorf("proposal id = %q state %q printed url %q", proposalEvents[0].Subject, state.ProposalID, snap.proposalURL)
	}

	opens := eventsOfType(evs, "decision.opened")
	if len(opens) != 5 {
		t.Fatalf("decision.opened = %d, want 5 (three PRs, then #2 and #3 on the merge base)", len(opens))
	}
	type openInfo struct{ id, head, base string }
	byPRBase := map[string]openInfo{}
	for _, open := range opens {
		id := open.Subject
		if id == "" {
			id = payloadString(open, "decision_id")
		}
		repo, head, base, policyHash := openedKey(open)
		if repo != playRepo || policyHash != state.PolicyHash {
			t.Errorf("decision.opened %s repo=%q base=%q policy=%q, want %s/policy", id, repo, base, policyHash, playRepo)
		}
		if base != state.BaseSHA && base != state.PR1MergeSHA {
			t.Errorf("decision.opened %s base=%q, want %s or merge %s", id, base, state.BaseSHA, state.PR1MergeSHA)
		}
		pr := payloadInt64(open, "pr")
		key := fmt.Sprintf("%d/%s", pr, base)
		if _, dup := byPRBase[key]; dup {
			t.Errorf("duplicate decision.opened for PR #%d base %s", pr, base)
		}
		byPRBase[key] = openInfo{id: id, head: head, base: base}
	}
	pr1Decision := state.PR1DecisionID
	pr1Head := state.PR1Head
	initialPR1, ok := byPRBase["1/"+state.BaseSHA]
	if !ok || initialPR1.id != pr1Decision || initialPR1.head != pr1Head {
		t.Errorf("initial PR #1 decision = %+v, state %s/%s", initialPR1, pr1Decision, pr1Head)
	}
	initialPR2, ok := byPRBase["2/"+state.BaseSHA]
	if !ok || initialPR2.head != state.PR2Head {
		t.Errorf("initial PR #2 decision = %+v, want head %s", initialPR2, state.PR2Head)
	}
	initialPR3, ok := byPRBase["3/"+state.BaseSHA]
	if !ok || initialPR3.head != state.PR3Head {
		t.Errorf("initial PR #3 decision = %+v, want head %s", initialPR3, state.PR3Head)
	}
	recheck2, ok := byPRBase["2/"+state.PR1MergeSHA]
	if !ok || recheck2.id != state.PR2DecisionID || recheck2.head != state.PR2Head {
		t.Errorf("rechecked PR #2 decision = %+v, state %s/%s", recheck2, state.PR2DecisionID, state.PR2Head)
	}
	recheck3, ok := byPRBase["3/"+state.PR1MergeSHA]
	if !ok || recheck3.id != state.PR3DecisionID || recheck3.head != state.PR3Head {
		t.Errorf("rechecked PR #3 decision = %+v, state %s/%s", recheck3, state.PR3DecisionID, state.PR3Head)
	}

	// PR #1: held then released; ci-workflow-edits deny, first-check pass on
	// the scripted loopback fake model.
	pr1Recs := decisionsRecordedForID(evs, pr1Decision)
	if len(pr1Recs) != 2 {
		t.Errorf("PR #1 decision.recorded count = %d, want 2 (held, released)", len(pr1Recs))
	} else {
		if payloadString(pr1Recs[0], "outcome") != "held" || payloadBoolValue(pr1Recs[0], "passes") {
			t.Errorf("PR #1 initial decision.recorded = outcome %q passes %v, want held/false", payloadString(pr1Recs[0], "outcome"), payloadBoolValue(pr1Recs[0], "passes"))
		}
		if payloadString(pr1Recs[1], "outcome") != "held" || !payloadBoolValue(pr1Recs[1], "passes") {
			t.Errorf("PR #1 released decision.recorded = outcome %q passes %v, want held/true", payloadString(pr1Recs[1], "outcome"), payloadBoolValue(pr1Recs[1], "passes"))
		}
	}
	pr1Settles := signerSettledForID(evs, pr1Decision)
	if len(pr1Settles) != 2 || payloadString(pr1Settles[0], "conclusion") != "failure" || payloadString(pr1Settles[1], "conclusion") != "success" {
		t.Errorf("PR #1 signer.settled = %d, want failure then success", len(pr1Settles))
	}
	pr1Verdicts := map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"}
	for check, want := range pr1Verdicts {
		verdict := verdictForCheck(evs, pr1Decision, check)
		if verdict == nil || payloadString(*verdict, "kind") != want {
			t.Errorf("PR #1 verdict %s = %v, want %s", check, verdict, want)
		}
		run := runForCheck(evs, pr1Decision, check)
		if run == nil || payloadString(*run, "outcome") != want || payloadString(*run, "error") != "" {
			t.Errorf("PR #1 run %s = %v, want outcome %s no error", check, run, want)
		}
		if check == "first-check" {
			if payloadString(*run, "provider") != "openai-compatible" || payloadString(*run, "model") != "fake-model" {
				t.Errorf("first-check run provider/model = %q/%q, want openai-compatible/fake-model", payloadString(*run, "provider"), payloadString(*run, "model"))
			}
			if run.Writer != "mc_worker" || verdict.Writer != "mc_worker" {
				t.Errorf("first-check run/verdict writers = %q/%q, want mc_worker", run.Writer, verdict.Writer)
			}
		}
	}

	// PR #2 and PR #3: each has an initial decision on the base commit and a
	// rechecked decision on the merge commit; PR #2 is approved both times,
	// PR #3 is held by first-check both times.
	verifyDecision := func(label, decisionID, outcome string, passes bool, conclusion string, checks map[string]string) {
		t.Helper()
		recs := decisionsRecordedForID(evs, decisionID)
		if len(recs) != 1 || payloadString(recs[0], "outcome") != outcome || payloadBoolValue(recs[0], "passes") != passes {
			t.Errorf("%s decision.recorded = %d, want %s/%v", label, len(recs), outcome, passes)
		}
		settles := signerSettledForID(evs, decisionID)
		if len(settles) != 1 || payloadString(settles[0], "conclusion") != conclusion {
			t.Errorf("%s signer.settled = %d, want %s", label, len(settles), conclusion)
		}
		for check, want := range checks {
			verdict := verdictForCheck(evs, decisionID, check)
			if verdict == nil || payloadString(*verdict, "kind") != want {
				t.Errorf("%s verdict %s = %v, want %s", label, check, verdict, want)
			}
			run := runForCheck(evs, decisionID, check)
			if run == nil || payloadString(*run, "outcome") != want || payloadString(*run, "error") != "" {
				t.Errorf("%s run %s = %v, want outcome %s no error", label, check, run, want)
			}
		}
	}
	pr2Checks := map[string]string{"ci-workflow-edits": "pass", "first-check": "pass"}
	pr3Checks := map[string]string{"ci-workflow-edits": "pass", "first-check": "deny"}
	verifyDecision("initial PR #2", initialPR2.id, "approved", true, "success", pr2Checks)
	verifyDecision("rechecked PR #2", recheck2.id, "approved", true, "success", pr2Checks)
	verifyDecision("initial PR #3", initialPR3.id, "held", false, "failure", pr3Checks)
	verifyDecision("rechecked PR #3", recheck3.id, "held", false, "failure", pr3Checks)

	req := decodeEventPayload[facts.ReleaseRequested](t, eventsOfType(evs, facts.TypeReleaseRequested)[0])
	if req.ReleaseRequestID != state.ReleaseRequestID || req.Action.Decision != pr1Decision || req.Action.PR != 1 ||
		req.Action.Head != pr1Head || req.Action.Base != state.BaseSHA || req.Action.PolicyHash != state.PolicyHash {
		t.Errorf("release.requested = %+v state=%q pr1=%s", req, state.ReleaseRequestID, pr1Decision)
	}
	if snap.releaseURL == "" || !strings.HasSuffix(snap.releaseURL, state.ReleaseRequestID) {
		t.Errorf("printed release URL = %q, want suffix %s", snap.releaseURL, state.ReleaseRequestID)
	}
	rec := decodeEventPayload[facts.ReleaseRecorded](t, eventsOfType(evs, facts.TypeReleaseRecorded)[0])
	if rec.Action != req.Action || len(rec.Assertions) != 1 {
		t.Errorf("release.recorded action=%+v assertions=%d, want matching action and one assertion", rec.Action, len(rec.Assertions))
	}
	purposeProposal, purposeRelease := 0, 0
	for _, ev := range eventsOfType(evs, facts.TypeCredentialAsserted) {
		switch payloadString(ev, "purpose") {
		case facts.PurposeProposal:
			purposeProposal++
		case facts.PurposeRelease:
			purposeRelease++
		}
	}
	if purposeProposal != 1 || purposeRelease != 1 {
		t.Errorf("credential.asserted purposes proposal=%d release=%d, want 1 each", purposeProposal, purposeRelease)
	}
}

func payloadBoolValue(ev apigen.EventRecord, key string) bool {
	v, _ := ev.Payload[key].(bool)
	return v
}

func payloadInt64(ev apigen.EventRecord, key string) int64 {
	switch v := ev.Payload[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}

func verdictForCheck(evs []apigen.EventRecord, decisionID, check string) *apigen.EventRecord {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type == "verdict.recorded" && (ev.Subject == decisionID || payloadString(ev, "decision_id") == decisionID) && payloadString(ev, "check") == check {
			return &ev
		}
	}
	return nil
}

func runForCheck(evs []apigen.EventRecord, decisionID, check string) *apigen.EventRecord {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type == "run.recorded" && (ev.Subject == decisionID || payloadString(ev, "decision") == decisionID) && payloadString(ev, "check") == check {
			return &ev
		}
	}
	return nil
}
