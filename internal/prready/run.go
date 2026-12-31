package prready

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Options configures Run. Zero values use the current process's directory,
// stdio and environment.
type Options struct {
	PR     int
	Dir    string
	Stdout io.Writer
	Stderr io.Writer
	Env    []string
}

type prView struct {
	HeadRefOid  string `json:"headRefOid"`
	HeadRefName string `json:"headRefName"`
	BaseRefName string `json:"baseRefName"`
	Title       string `json:"title"`
	Body        string `json:"body"`
	State       string `json:"state"`
	IsDraft     bool   `json:"isDraft"`
}

type runner struct {
	ctx            context.Context
	dir            string
	env            []string
	stdout, stderr io.Writer
}

// Run checks that PR is ready for review and, only on full success, prints the
// paste block to stdout. It reads GitHub only through `gh pr view`; it never
// marks a PR ready, edits it or merges it.
func Run(ctx context.Context, opts Options) error {
	if opts.PR <= 0 {
		return errors.New("PR number must be a positive integer")
	}
	dir := opts.Dir
	if dir == "" {
		dir = "."
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	env := opts.Env
	if env == nil {
		env = os.Environ()
	}
	r := &runner{ctx: ctx, dir: dir, env: env, stdout: opts.Stdout, stderr: opts.Stderr}

	pr, err := r.viewPR(opts.PR, "headRefOid,headRefName,baseRefName,title,body,state,isDraft")
	if err != nil {
		return r.fail("%v", err)
	}
	if pr.State != "OPEN" {
		return r.fail("PR #%d state is %s, want OPEN", opts.PR, pr.State)
	}

	status, err := r.gitStatus()
	if err != nil {
		return r.fail("%v", err)
	}
	if len(status) > 0 {
		fmt.Fprintf(r.stderr, "pr-ready: uncommitted changes:\n")
		for _, line := range status {
			fmt.Fprintf(r.stderr, "  %s\n", line)
		}
		return r.fail("working tree is not clean; commit, stash or remove the changes and rerun")
	}

	head, err := r.headSHA()
	if err != nil {
		return r.fail("%v", err)
	}
	if head != pr.HeadRefOid {
		return r.fail("local HEAD %s (branch %s) is not PR #%d head %s (branch %s); commit, push or check out the PR head and rerun",
			head, r.localBranch(), opts.PR, pr.HeadRefOid, pr.HeadRefName)
	}

	base, err := r.fetchBase(pr.BaseRefName)
	if err != nil {
		return r.fail("%v", err)
	}

	var hits []ClosingHit
	hits = append(hits, NegatedClosingKeywords("title", pr.Title)...)
	hits = append(hits, NegatedClosingKeywords("body", pr.Body)...)
	commits, err := r.commitMessages(base)
	if err != nil {
		return r.fail("%v", err)
	}
	for _, c := range commits {
		hits = append(hits, NegatedClosingKeywords("commit "+c.SHA, c.Message)...)
	}
	if len(hits) > 0 {
		for _, h := range hits {
			fmt.Fprintf(r.stderr, "pr-ready: negated closing keyword in %s line %d: %q; GitHub ignores the negation and would close %s; write %q instead\n",
				h.Source, h.Line, h.Phrase, h.Reference, h.Suggestion)
		}
		return r.fail("found %d negated closing keyword(s); replace the keyword with Refs and keep the issue reference", len(hits))
	}

	if err := r.checkGitVersion(); err != nil {
		return r.fail("%v", err)
	}
	conflicts, err := r.mergeTreeConflicts()
	if err != nil {
		return r.fail("%v", err)
	}
	if len(conflicts) > 0 {
		fmt.Fprintf(r.stderr, "pr-ready: branch conflicts with origin/%s in:\n", pr.BaseRefName)
		for _, path := range conflicts {
			fmt.Fprintf(r.stderr, "  %s\n", path)
		}
		return r.fail("resolve the conflict with origin/%s and rerun", pr.BaseRefName)
	}

	changed, err := r.changedFiles(base)
	if err != nil {
		return r.fail("%v", err)
	}
	filterFile := filepath.Join(dir, filepath.FromSlash(E2EWorkflowPath))
	data, err := os.ReadFile(filterFile)
	if err != nil {
		return r.fail("read %s: %v", E2EWorkflowPath, err)
	}
	patterns, err := ParsePathFilter(data)
	if err != nil {
		return r.fail("%s: %v", E2EWorkflowPath, err)
	}
	matches := MatchPaths(patterns, changed)
	e2eNeeded := len(matches) > 0

	startHead := head
	startStatus, err := r.gitStatus()
	if err != nil {
		return r.fail("%v", err)
	}

	// Child make runs as if the user had invoked it directly: strip the outer
	// make's recursive-make variables while keeping the inherited environment
	// (TMPDIR, GOFLAGS, PATH and so on).
	makeEnv := sanitizedMakeEnv(env)
	runMake := func(target string) (string, error) {
		fmt.Fprintf(r.stderr, "pr-ready: running make %s\n", target)
		combined, code, err := r.stream("make", []string{target}, makeEnv)
		if err != nil {
			return combined, fmt.Errorf("run make %s: %w", target, err)
		}
		if code != 0 {
			return combined, fmt.Errorf("make %s failed (exit %d)", target, code)
		}
		return combined, nil
	}

	checkOut, err := runMake("check")
	if err != nil {
		return r.fail("%v", err)
	}
	goCounts, err := ParseNoskipSummary(checkOut)
	if err != nil {
		return r.fail("make check: %v", err)
	}
	webCounts, err := ParseVitestSummary(checkOut)
	if err != nil {
		return r.fail("make check: %v", err)
	}
	checkCounts := goCounts.Add(webCounts)

	var walks WalkSummary
	webChanged := false
	for _, path := range changed {
		if strings.HasPrefix(path, "web/") {
			webChanged = true
			break
		}
	}
	if webChanged {
		walkTests, err := DiscoverWalkTests(dir)
		if err != nil {
			return r.fail("random steps: %v", err)
		}
		for _, wt := range walkTests {
			start, end, err := WalkSeeds(startHead, wt.Path, wt.Count)
			if err != nil {
				return r.fail("random steps %s: %v", wt.Path, err)
			}
			if err := r.runWalk(wt, start, end); err != nil {
				return r.fail("%v", err)
			}
			walks.Ranges = append(walks.Ranges, WalkRange{Path: wt.Path, Start: start, End: end})
		}
	} else {
		fmt.Fprintf(r.stderr, "pr-ready: skipping random steps: %s\n", WalkSkipReason)
		walks.Skipped = true
	}

	if _, err := runMake("build"); err != nil {
		return r.fail("%v", err)
	}
	buildCounts := Counts{}

	var e2eCounts Counts
	if e2eNeeded {
		for _, m := range matches {
			fmt.Fprintf(r.stderr, "pr-ready: make e2e: changed path %s matches %s in %s\n", m.Path, m.Pattern, E2EWorkflowPath)
		}
		e2eOut, err := runMake("e2e")
		if err != nil {
			return r.fail("%v", err)
		}
		e2eCounts, err = ParseNoskipSummary(e2eOut)
		if err != nil {
			return r.fail("make e2e: %v", err)
		}
	} else {
		fmt.Fprintf(r.stderr, "pr-ready: skipping make e2e: %s\n", E2ESkipReason)
	}

	postHead, err := r.headSHA()
	if err != nil {
		return r.fail("%v", err)
	}
	if postHead != startHead {
		return r.fail("HEAD changed during checks: started at %s, now %s; commit and rerun", startHead, postHead)
	}
	postStatus, err := r.gitStatus()
	if err != nil {
		return r.fail("%v", err)
	}
	if diff := statusDiff(startStatus, postStatus); len(diff) > 0 {
		fmt.Fprintf(r.stderr, "pr-ready: working tree changed during checks:\n")
		for _, line := range diff {
			fmt.Fprintf(r.stderr, "  %s\n", line)
		}
		return r.fail("clean up or commit the new changes and rerun")
	}
	postPR, err := r.viewPR(opts.PR, "headRefOid")
	if err != nil {
		return r.fail("%v", err)
	}
	if postPR.HeadRefOid != startHead {
		return r.fail("PR #%d head moved during checks: started at %s, now %s; push and rerun", opts.PR, startHead, postPR.HeadRefOid)
	}

	block := FormatBlock(opts.PR, startHead, checkCounts, buildCounts, e2eCounts, !e2eNeeded, walks)
	if _, err := io.WriteString(r.stdout, block); err != nil {
		return r.fail("write block: %v", err)
	}
	return nil
}

func (r *runner) fail(format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(r.stderr, "pr-ready: %s\n", msg)
	return errors.New(msg)
}

func (r *runner) viewPR(pr int, fields string) (prView, error) {
	out, errOut, code, err := r.run("gh", "pr", "view", strconv.Itoa(pr), "--json", fields)
	if err != nil {
		return prView{}, fmt.Errorf("run gh: %w", err)
	}
	if code != 0 {
		return prView{}, fmt.Errorf("gh pr view #%d failed (exit %d): %s", pr, code, strings.TrimSpace(errOut))
	}
	var v prView
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		return prView{}, fmt.Errorf("parse gh pr view #%d output: %w", pr, err)
	}
	return v, nil
}

func (r *runner) run(name string, args ...string) (string, string, int, error) {
	resolved, err := lookupEnv(name, r.env)
	if err != nil {
		return "", "", -1, err
	}
	cmd := exec.CommandContext(r.ctx, resolved, args...)
	cmd.Dir = r.dir
	cmd.Env = r.env
	var out, errOut syncBuffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	err = cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return out.String(), errOut.String(), exitErr.ExitCode(), nil
		}
		return out.String(), errOut.String(), -1, err
	}
	return out.String(), errOut.String(), 0, nil
}

// stream runs a child process with its output streamed live to the user's
// stdout and stderr, and returns the combined output for count parsing.
func (r *runner) stream(name string, args []string, env []string) (string, int, error) {
	resolved, err := lookupEnv(name, env)
	if err != nil {
		return "", -1, err
	}
	cmd := exec.CommandContext(r.ctx, resolved, args...)
	cmd.Dir = r.dir
	cmd.Env = env
	var outBuf, errBuf syncBuffer
	cmd.Stdout = io.MultiWriter(r.stdout, &outBuf)
	cmd.Stderr = io.MultiWriter(r.stderr, &errBuf)
	err = cmd.Run()
	combined := outBuf.String() + errBuf.String()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return combined, exitErr.ExitCode(), nil
		}
		return combined, -1, err
	}
	return combined, 0, nil
}

// lookupEnv resolves an executable name against the PATH in env, so explicit
// Options.Env (used by tests and callers) controls which gh and make run.
func lookupEnv(name string, env []string) (string, error) {
	if strings.ContainsRune(name, os.PathSeparator) {
		return name, nil
	}
	pathValue := os.Getenv("PATH")
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == "PATH" {
			pathValue = v
			break
		}
	}
	for _, dir := range filepath.SplitList(pathValue) {
		if dir == "" {
			dir = "."
		}
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			continue
		}
		return candidate, nil
	}
	return "", fmt.Errorf("%s: executable file not found in PATH", name)
}

// syncBuffer is a bytes.Buffer safe for concurrent writes.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// sanitizedMakeEnv removes the outer make's recursive-make variables so the
// child make behaves as if run directly, while keeping the inherited
// environment (TMPDIR, GOFLAGS, PATH and so on).
func sanitizedMakeEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "GNUMAKEFLAGS", "MAKEFILES":
			continue
		}
		out = append(out, kv)
	}
	return out
}

func statusDiff(before, after []string) []string {
	seen := make(map[string]bool, len(before))
	for _, line := range before {
		seen[line] = true
	}
	afterSet := make(map[string]bool, len(after))
	var diff []string
	for _, line := range after {
		afterSet[line] = true
		if !seen[line] {
			diff = append(diff, line)
		}
	}
	for _, line := range before {
		if !afterSet[line] {
			diff = append(diff, "removed: "+line)
		}
	}
	return diff
}
