//go:build e2e

package stack

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

var (
	demoTokenRe = regexp.MustCompile(`mct_[A-Za-z0-9_-]{20,}`)
	demoURLRe   = regexp.MustCompile(`http://127\.0\.0\.1:\d+`)
)

func demoStackName(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 3)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("e2e-demo-%d-%s", os.Getpid(), hex.EncodeToString(raw))
	if len(name) > 32 {
		name = name[:32]
	}
	return name
}

func demoEnv() []string {
	var env []string
	for _, name := range []string{"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"} {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}
	return env
}

type lineProcess struct {
	cmd    *exec.Cmd
	lines  chan string
	stderr bytes.Buffer
	mu     sync.Mutex
	all    strings.Builder
}

func startDemoProcess(t *testing.T, name string, keep bool) *lineProcess {
	t.Helper()
	args := []string{"demo", "--name", name}
	if keep {
		args = append(args, "--keep")
	}
	cmd := exec.Command(mcBin, args...)
	cmd.Dir = repoRootDir
	cmd.Env = demoEnv()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	lp := &lineProcess{cmd: cmd, lines: make(chan string, 128)}
	cmd.Stderr = &lp.stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start mc demo: %v", err)
	}
	go func() {
		defer close(lp.lines)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			lp.mu.Lock()
			lp.all.WriteString(line)
			lp.all.WriteByte('\n')
			lp.mu.Unlock()
			lp.lines <- line
		}
	}()
	return lp
}

func (lp *lineProcess) output() string {
	lp.mu.Lock()
	defer lp.mu.Unlock()
	return lp.all.String()
}

func (lp *lineProcess) wait(timeout time.Duration) (int, error) {
	done := make(chan error, 1)
	go func() { done <- lp.cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			return 0, nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return -1, err
	case <-time.After(timeout):
		_ = lp.cmd.Process.Kill()
		return -1, fmt.Errorf("timed out waiting for mc demo to exit")
	}
}

type demoEventTail struct {
	mu     sync.Mutex
	events []apigen.EventRecord
	cursor int64
	err    error
	closed bool
	cancel context.CancelFunc
	done   chan struct{}
}

func startDemoEventTail(t *testing.T, appURL, token string) *demoEventTail {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(appURL, "/")+"/v1/events?after=0", nil)
	if err != nil {
		cancel()
		t.Fatalf("build SSE request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("open SSE with printed token: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		t.Fatalf("SSE status = %d, want 200: %s", resp.StatusCode, data)
	}
	tail := &demoEventTail{cancel: cancel, done: make(chan struct{})}
	go tail.read(ctx, resp.Body)
	return tail
}

func (d *demoEventTail) read(ctx context.Context, body io.ReadCloser) {
	defer close(d.done)
	defer body.Close()
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var eventName, idStr string
	var dataLines []string
	dispatch := func() bool {
		if len(dataLines) == 0 && eventName == "" {
			return true
		}
		if eventName == "error" {
			d.mu.Lock()
			if d.err == nil {
				d.err = fmt.Errorf("event stream error: %s", strings.Join(dataLines, " "))
			}
			d.mu.Unlock()
			return false
		}
		data := strings.Join(dataLines, "\n")
		if data == "" {
			return true
		}
		var ev apigen.EventRecord
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			d.mu.Lock()
			if d.err == nil {
				d.err = fmt.Errorf("decode SSE record: %w", err)
			}
			d.mu.Unlock()
			return false
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if idStr != "" && idStr != strconv.FormatInt(ev.Seq, 10) {
			if d.err == nil {
				d.err = fmt.Errorf("SSE id %q != seq %d", idStr, ev.Seq)
			}
			return false
		}
		if ev.Seq != d.cursor+1 {
			if d.err == nil {
				d.err = fmt.Errorf("SSE gap: got %d after %d", ev.Seq, d.cursor)
			}
			return false
		}
		d.cursor = ev.Seq
		d.events = append(d.events, ev)
		return true
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if !dispatch() {
				return
			}
			eventName, idStr, dataLines = "", "", nil
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimPrefix(val, " ")
		switch field {
		case "event":
			eventName = val
		case "id":
			idStr = val
		case "data":
			dataLines = append(dataLines, val)
		}
	}
	if ctx.Err() != nil {
		return
	}
	// The stack shuts down when the demo finishes; a connection reset or EOF
	// at that point is a closed stream, not a protocol failure. The events
	// already delivered still have to satisfy the wait predicate.
	dispatch()
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
}

func (d *demoEventTail) close() {
	d.cancel()
	select {
	case <-d.done:
	case <-time.After(5 * time.Second):
	}
}

func (d *demoEventTail) wait(t *testing.T, desc string, timeout time.Duration, pred func([]apigen.EventRecord) bool) []apigen.EventRecord {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		d.mu.Lock()
		evs := append([]apigen.EventRecord(nil), d.events...)
		err := d.err
		closed := d.closed
		d.mu.Unlock()
		if err != nil {
			t.Fatalf("event tail error waiting for %s: %v", desc, err)
		}
		if pred(evs) {
			return evs
		}
		if closed {
			t.Fatalf("event tail closed before %s; events=%v", desc, eventTypes(evs))
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; events=%v", desc, eventTypes(evs))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func demoOutcomes(evs []apigen.EventRecord) (held, approved, failure, success bool) {
	for _, ev := range evs {
		switch ev.Type {
		case "decision.recorded":
			switch payloadString(ev, "outcome") {
			case "held":
				held = true
			case "approved":
				approved = true
			}
		case "signer.settled":
			switch payloadString(ev, "conclusion") {
			case "failure":
				failure = true
			case "success":
				success = true
			}
		}
	}
	return
}

type pidTracker struct {
	mu   sync.Mutex
	pids map[int]bool
}

func (p *pidTracker) snapshot(stackDir string) {
	read := func(path string) {
		data, err := os.ReadFile(path)
		if err != nil {
			return
		}
		var rec struct {
			PID int `json:"pid"`
		}
		if err := json.Unmarshal(data, &rec); err == nil && rec.PID > 0 {
			p.mu.Lock()
			p.pids[rec.PID] = true
			p.mu.Unlock()
		}
	}
	read(filepath.Join(stackDir, "supervisor.pid"))
	if entries, err := os.ReadDir(filepath.Join(stackDir, "run")); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".pid") {
				read(filepath.Join(stackDir, "run", entry.Name()))
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(stackDir, "pg", "data", "postmaster.pid")); err == nil {
		line := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
		if pid, err := strconv.Atoi(line); err == nil && pid > 0 {
			p.mu.Lock()
			p.pids[pid] = true
			p.mu.Unlock()
		}
	}
}

func (p *pidTracker) list() []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]int, 0, len(p.pids))
	for pid := range p.pids {
		out = append(out, pid)
	}
	return out
}

func startPIDWatcher(stackDir string) (*pidTracker, func()) {
	tracker := &pidTracker{pids: map[int]bool{}}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		tracker.snapshot(stackDir)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				tracker.snapshot(stackDir)
				return
			case <-ticker.C:
				tracker.snapshot(stackDir)
			}
		}
	}()
	var once sync.Once
	return tracker, func() {
		once.Do(func() { close(stop) })
		<-done
	}
}

func TestS_45_2_McDemoTailAndCleanup(t *testing.T) {
	name := demoStackName(t)
	stackDir := filepath.Join(repoRootDir, ".mc", name)
	t.Cleanup(func() {
		_ = exec.Command(mcBin, "dev", "stop", "--name", name, "--remove").Run()
	})
	lp := startDemoProcess(t, name, false)
	pids, stopWatch := startPIDWatcher(stackDir)

	var tail *demoEventTail
	var token, appURL string
	linesDone := false
	deadline := time.After(180 * time.Second)
	for !linesDone {
		select {
		case line, ok := <-lp.lines:
			if !ok {
				linesDone = true
				continue
			}
			if token == "" && strings.Contains(line, "mct_") {
				token = demoTokenRe.FindString(line)
				appURL = demoURLRe.FindString(line)
				if token == "" || appURL == "" {
					t.Errorf("invalid token line: %q", line)
					continue
				}
				tail = startDemoEventTail(t, appURL, token)
			}
		case <-deadline:
			_ = lp.cmd.Process.Kill()
			t.Fatalf("timed out waiting for mc demo\nstdout:\n%s\nstderr:\n%s", lp.output(), lp.stderr.String())
		}
	}
	exitCode, err := lp.wait(30 * time.Second)
	stopWatch()
	if err != nil {
		t.Fatalf("wait mc demo: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("mc demo exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", exitCode, lp.output(), lp.stderr.String())
	}
	if token == "" || tail == nil {
		t.Fatalf("mc demo never printed a token line\nstdout:\n%s", lp.output())
	}
	tail.wait(t, "held/failure and approved/success events on the printed token", 30*time.Second, func(evs []apigen.EventRecord) bool {
		held, approved, failure, success := demoOutcomes(evs)
		return held && approved && failure && success
	})
	tail.close()
	if count := strings.Count(lp.output(), token); count != 1 {
		t.Errorf("printed token appears %d times in output, want 1", count)
	}
	if !strings.Contains(lp.output(), "Stack removed. Run mc demo --keep to explore it.") {
		t.Errorf("output missing stack removed line\n%s", lp.output())
	}
	if _, err := os.Stat(stackDir); !os.IsNotExist(err) {
		t.Errorf("stack dir still exists after default demo: %v", err)
	}
	tracked := pids.list()
	if len(tracked) == 0 {
		t.Errorf("watcher recorded no stack PIDs")
	}
	for _, pid := range tracked {
		waitPIDGone(t, pid, 15*time.Second)
	}
}

func TestS_45_4_McDemoKeep(t *testing.T) {
	name := demoStackName(t)
	stackDir := filepath.Join(repoRootDir, ".mc", name)
	lp := startDemoProcess(t, name, true)
	t.Cleanup(func() {
		_ = exec.Command(mcBin, "dev", "stop", "--name", name, "--remove").Run()
		if lp.cmd.Process != nil {
			_ = lp.cmd.Process.Kill()
		}
	})

	var out bytes.Buffer
	var token, appURL string
	kept := false
	deadline := time.After(180 * time.Second)
	lineCh := lp.lines
	for !kept {
		select {
		case line, ok := <-lineCh:
			if !ok {
				t.Fatalf("mc demo --keep exited before kept running\nstdout:\n%s\nstderr:\n%s", out.String(), lp.stderr.String())
			}
			out.WriteString(line)
			out.WriteByte('\n')
			if token == "" && strings.Contains(line, "mct_") {
				token = demoTokenRe.FindString(line)
				appURL = demoURLRe.FindString(line)
			}
			if strings.Contains(line, "kept running") {
				kept = true
			}
		case <-deadline:
			_ = lp.cmd.Process.Kill()
			t.Fatalf("timed out waiting for kept running line\nstdout:\n%s\nstderr:\n%s", out.String(), lp.stderr.String())
		}
	}
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for range lp.lines {
		}
	}()
	if token == "" || appURL == "" {
		t.Fatalf("no token line in --keep output\n%s", out.String())
	}

	sf, err := devstack.ReadStack(stackDir)
	if err != nil {
		t.Fatalf("read stack.json while kept: %v", err)
	}
	reqCtx, cancelReq := context.WithTimeout(context.Background(), 10*time.Second)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, strings.TrimRight(sf.App.URL, "/")+"/v1/events?after=0&limit=1", nil)
	if err != nil {
		cancelReq()
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancelReq()
		t.Fatalf("GET app while kept: %v", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	cancelReq()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET app while kept status = %d, want 200: %s", resp.StatusCode, body)
	}
	var page apigen.EventsPage
	if err := json.Unmarshal(body, &page); err != nil || page.Head == 0 {
		t.Fatalf("decode events page: %v body=%s", err, body)
	}

	ownerDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleOwner)
	if err != nil {
		t.Fatalf("owner DSN: %v", err)
	}
	auditCtx, cancelAudit := context.WithTimeout(context.Background(), 20*time.Second)
	auditCmd := exec.CommandContext(auditCtx, mcBin, "audit", "verify", "--org", "acme", "--dsn", ownerDSN)
	auditCmd.Env = demoEnv()
	auditOut, auditErr := auditCmd.CombinedOutput()
	cancelAudit()
	if auditErr != nil {
		t.Fatalf("mc audit verify while kept: %v\n%s", auditErr, auditOut)
	}
	if !strings.Contains(string(auditOut), `ok org="acme"`) {
		t.Errorf("audit verify output = %q, want ok org=acme", auditOut)
	}
	for _, want := range []string{
		"kept running",
		"mc dev stop --name " + name,
		"mc dev stop --name " + name + " --remove",
		"mc audit verify --org acme",
		stackDir,
		sf.Ghfake.APIURL,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("--keep output missing %q\n%s", want, out.String())
		}
	}

	pids, stopWatch := startPIDWatcher(stackDir)
	pids.snapshot(stackDir)
	trackerPids := pids.list()
	stopWatch()
	if len(trackerPids) == 0 {
		t.Errorf("no PIDs captured before SIGINT")
	}
	if err := lp.cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatalf("SIGINT mc demo --keep: %v", err)
	}
	code, err := lp.wait(30 * time.Second)
	if err != nil {
		t.Fatalf("wait mc demo --keep after SIGINT: %v", err)
	}
	if code != 0 {
		t.Fatalf("mc demo --keep exit after SIGINT = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), lp.stderr.String())
	}
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
	}
	for _, pid := range trackerPids {
		waitPIDGone(t, pid, 15*time.Second)
	}
	if info, err := os.Stat(stackDir); err != nil || !info.IsDir() {
		t.Errorf("state dir not kept after SIGINT: %v", err)
	}

	stopCtx, cancelStop := context.WithTimeout(context.Background(), 30*time.Second)
	stopCmd := exec.CommandContext(stopCtx, mcBin, "dev", "stop", "--name", name, "--remove")
	stopCmd.Dir = repoRootDir
	stopCmd.Env = demoEnv()
	stopOut, stopErr := stopCmd.CombinedOutput()
	cancelStop()
	if stopErr != nil {
		t.Fatalf("mc dev stop --remove: %v\n%s", stopErr, stopOut)
	}
	if _, err := os.Stat(stackDir); !os.IsNotExist(err) {
		t.Errorf("stack dir still exists after mc dev stop --remove: %v", err)
	}
}
