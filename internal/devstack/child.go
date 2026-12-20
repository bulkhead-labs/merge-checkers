package devstack

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const maxBindAttempts = 4 // initial try plus three re-probes

type readyLine struct {
	Event  string `json:"event"`
	URL    string `json:"url"`
	APIURL string `json:"api_url"`
	GitURL string `json:"git_url"`
}

type childExit struct {
	name     string
	code     int
	err      error
	postgres bool
}

// ChildError explains a process that failed before printing its ready line.
type ChildError struct {
	Child     string
	ExitCode  int
	LastLine  string
	BindError bool
	TimedOut  bool
	Timeout   time.Duration
}

func (e *ChildError) Error() string {
	if e.TimedOut {
		return fmt.Sprintf("%s did not become ready within %s", e.Child, e.Timeout)
	}
	if e.LastLine != "" {
		return fmt.Sprintf("%s exited before ready (exit %d): %s", e.Child, e.ExitCode, e.LastLine)
	}
	return fmt.Sprintf("%s exited before ready (exit %d)", e.Child, e.ExitCode)
}

type childSpec struct {
	name        string
	service     string // port allocation service; empty when the child listens nowhere
	exe         string
	args        []string
	env         []string
	needsPort   bool
	port        int
	argsForPort func(int) []string
	envForPort  func(int) []string
	stdin       []byte
	timeout     time.Duration
	listen      bool // role listener that must print url
	ghfake      bool
}

type child struct {
	name       string
	cmd        *exec.Cmd
	pid        int
	pgid       int
	logPath    string
	logFile    *os.File
	stdoutPipe io.ReadCloser
	exitCh     chan childExit
	waitDone   chan struct{}
	copyDone   chan struct{}
	pidPath    string
	ready      readyLine
}

func generateControlToken() ([]byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate control token: %w", err)
	}
	out := make([]byte, hex.EncodedLen(len(raw)))
	hex.Encode(out, raw)
	clear(raw)
	return out, nil
}

func logsDir(stackDir string) string { return filepath.Join(stackDir, logsDirName) }
func runDir(stackDir string) string  { return filepath.Join(stackDir, runDirName) }
func childLogPath(stackDir, name string) string {
	return filepath.Join(logsDir(stackDir), name+".log")
}
func childPIDPath(stackDir, name string) string {
	return filepath.Join(runDir(stackDir), name+".pid")
}

// startChild launches one child with its final port, retrying on a bind error
// before ready by moving to the next free loopback port.
func startChild(ctx context.Context, stackDir string, spec childSpec, alloc *portAllocator, grace time.Duration) (*child, error) {
	attempts := 1
	if spec.needsPort {
		attempts = maxBindAttempts
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c, err := startChildAttempt(ctx, stackDir, spec, grace)
		if err == nil {
			return c, nil
		}
		lastErr = err
		var ce *ChildError
		if spec.needsPort && errors.As(err, &ce) && ce.BindError && attempt+1 < attempts {
			next, allocErr := alloc.retry(spec.service, spec.port)
			if allocErr != nil {
				return nil, allocErr
			}
			spec.port = next
			continue
		}
		break
	}
	return nil, lastErr
}

func startChildAttempt(ctx context.Context, stackDir string, spec childSpec, grace time.Duration) (*child, error) {
	if spec.timeout <= 0 {
		spec.timeout = defaultStartTimeout
	}
	if spec.needsPort && spec.argsForPort != nil {
		spec.args = spec.argsForPort(spec.port)
	}
	if spec.needsPort && spec.envForPort != nil {
		spec.env = spec.envForPort(spec.port)
	}
	if err := os.MkdirAll(logsDir(stackDir), 0o700); err != nil {
		return nil, fmt.Errorf("create logs directory: %w", err)
	}
	if err := os.MkdirAll(runDir(stackDir), 0o700); err != nil {
		return nil, fmt.Errorf("create run directory: %w", err)
	}
	logPath := childLogPath(stackDir, spec.name)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open %s log: %w", spec.name, err)
	}
	closeLog := true
	defer func() {
		if closeLog {
			_ = logFile.Close()
		}
	}()

	args := append([]string(nil), spec.args...)
	cmd := exec.Command(spec.exe, args...)
	cmd.Env = spec.env
	cmd.Stderr = logFile
	configureSysProcAttr(cmd)
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe for %s: %w", spec.name, err)
	}
	var stdin io.WriteCloser
	if spec.stdin != nil {
		stdin, err = cmd.StdinPipe()
		if err != nil {
			_ = stdoutPipe.Close()
			return nil, fmt.Errorf("stdin pipe for %s: %w", spec.name, err)
		}
	}

	type startResult struct {
		pid int
		err error
	}
	started := make(chan startResult, 1)
	exitCh := make(chan childExit, 1)
	waitDone := make(chan struct{})
	go func() {
		// Pdeathsig follows the thread that forked the child, so keep this
		// goroutine on one OS thread until the child exits.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(waitDone)
		if err := cmd.Start(); err != nil {
			started <- startResult{err: err}
			return
		}
		started <- startResult{pid: cmd.Process.Pid}
		err := cmd.Wait()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			}
			if code < 0 {
				code = 1
			}
		}
		exitCh <- childExit{name: spec.name, code: code, err: err}
	}()
	res := <-started
	if res.err != nil {
		if stdin != nil {
			_ = stdin.Close()
		}
		_ = stdoutPipe.Close()
		return nil, fmt.Errorf("start %s: %w", spec.name, res.err)
	}
	pid := res.pid
	pgid := pid
	cleanupFailed := func() {
		_ = stopProcessGroup(pgid, grace)
		select {
		case <-waitDone:
		case <-time.After(5 * time.Second):
		}
		_ = stdoutPipe.Close()
		_ = os.Remove(childPIDPath(stackDir, spec.name))
	}
	if stdin != nil {
		if _, err := stdin.Write(spec.stdin); err != nil {
			_ = stdin.Close()
			cleanupFailed()
			return nil, &ChildError{Child: spec.name, ExitCode: 1, LastLine: lastLogLine(logPath)}
		}
		clear(spec.stdin)
		_ = stdin.Close()
	}

	rec, err := waitExecRecord(pid, cmd.Path, cmd.Args, 5*time.Second)
	if err != nil {
		if !processAlive(pid) {
			// The child exited before its exec record settled. Report it like
			// the exited-before-ready path so bind-error reprobe still runs.
			code := 1
			select {
			case ex := <-exitCh:
				code = ex.code
			case <-time.After(2 * time.Second):
			}
			cleanupFailed()
			last := lastLogLine(logPath)
			return nil, &ChildError{
				Child:     spec.name,
				ExitCode:  code,
				LastLine:  last,
				BindError: isBindError(last),
			}
		}
		cleanupFailed()
		return nil, fmt.Errorf("inspect %s process: %w", spec.name, err)
	}
	if rec.PGID != pid {
		cleanupFailed()
		return nil, fmt.Errorf("inspect %s process: pgid %d != pid %d", spec.name, rec.PGID, pid)
	}
	pidPath := childPIDPath(stackDir, spec.name)
	if err := writeProcessRecord(pidPath, rec); err != nil {
		cleanupFailed()
		return nil, fmt.Errorf("write %s pidfile: %w", spec.name, err)
	}

	type readyResult struct {
		line   string
		err    error
		reader *bufio.Reader
	}
	readyCh := make(chan readyResult, 1)
	go func() {
		r := bufio.NewReader(stdoutPipe)
		line, err := r.ReadString('\n')
		readyCh <- readyResult{line: line, err: err, reader: r}
	}()

	timer := time.NewTimer(spec.timeout)
	defer timer.Stop()
	var readyRes readyResult
	select {
	case readyRes = <-readyCh:
		if readyRes.err != nil && strings.TrimSpace(readyRes.line) == "" {
			// The child exited without a ready line.
			code := 1
			select {
			case ex := <-exitCh:
				code = ex.code
			case <-time.After(2 * time.Second):
			}
			cleanupFailed()
			last := lastLogLine(logPath)
			return nil, &ChildError{
				Child:     spec.name,
				ExitCode:  code,
				LastLine:  last,
				BindError: isBindError(last),
			}
		}
	case ex := <-exitCh:
		// Put the exit back for cleanup/wait paths and report failure.
		cleanupFailed()
		last := lastLogLine(logPath)
		return nil, &ChildError{
			Child:     spec.name,
			ExitCode:  ex.code,
			LastLine:  last,
			BindError: isBindError(last),
		}
	case <-timer.C:
		cleanupFailed()
		return nil, &ChildError{Child: spec.name, TimedOut: true, Timeout: spec.timeout}
	}

	line := strings.TrimSpace(readyRes.line)
	var ready readyLine
	if err := json.Unmarshal([]byte(line), &ready); err != nil {
		cleanupFailed()
		return nil, fmt.Errorf("%s printed an invalid ready line: %w", spec.name, err)
	}
	if ready.Event != "ready" {
		cleanupFailed()
		return nil, fmt.Errorf("%s ready line has event %q, want ready", spec.name, ready.Event)
	}
	if spec.ghfake && (ready.APIURL == "" || ready.GitURL == "") {
		cleanupFailed()
		return nil, fmt.Errorf("%s ready line is missing api_url or git_url", spec.name)
	}
	if spec.listen {
		if ready.URL == "" {
			cleanupFailed()
			return nil, fmt.Errorf("%s ready line is missing url", spec.name)
		}
		if err := requireLoopbackURL(ready.URL); err != nil {
			cleanupFailed()
			return nil, fmt.Errorf("%s ready url: %w", spec.name, err)
		}
	}

	copyDone := make(chan struct{})
	go func() {
		defer close(copyDone)
		_, _ = io.Copy(logFile, readyRes.reader)
		_ = stdoutPipe.Close()
	}()
	closeLog = false
	return &child{
		name:       spec.name,
		cmd:        cmd,
		pid:        pid,
		pgid:       pgid,
		logPath:    logPath,
		logFile:    logFile,
		stdoutPipe: stdoutPipe,
		exitCh:     exitCh,
		waitDone:   waitDone,
		copyDone:   copyDone,
		pidPath:    pidPath,
		ready:      ready,
	}, nil
}

func requireLoopbackURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return fmt.Errorf("want an http URL, got %q", raw)
	}
	host := u.Hostname()
	if host != "127.0.0.1" {
		return fmt.Errorf("want 127.0.0.1, got %q", host)
	}
	return nil
}

func isBindError(lastLine string) bool {
	lower := strings.ToLower(lastLine)
	return strings.Contains(lower, "address already in use") || strings.Contains(lower, "cannot assign requested address")
}

func lastLogLine(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(string(data), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line != "" {
			if len(line) > 400 {
				line = line[len(line)-400:]
			}
			return line
		}
	}
	return ""
}

// stopChild stops the child's process group, escalating from SIGTERM to
// SIGKILL after grace, waits for the process and log copier, and removes its
// pidfile.
func stopChild(c *child, grace time.Duration) error {
	if c == nil {
		return nil
	}
	var errs []error
	if err := stopProcessGroup(c.pgid, grace); err != nil {
		errs = append(errs, err)
	}
	select {
	case <-c.waitDone:
	case <-time.After(5 * time.Second):
		errs = append(errs, fmt.Errorf("%s (pid %d) did not exit", c.name, c.pid))
	}
	if c.copyDone != nil {
		select {
		case <-c.copyDone:
		case <-time.After(2 * time.Second):
			_ = c.stdoutPipe.Close()
		}
	}
	if c.logFile != nil {
		_ = c.logFile.Close()
	}
	if err := os.Remove(c.pidPath); err != nil && !os.IsNotExist(err) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// waitChildGroupGone is used by tests to wait for a process group to vanish.
func processGroupGone(pgid int, timeout time.Duration) bool {
	return waitGroupGone(pgid, timeout)
}
