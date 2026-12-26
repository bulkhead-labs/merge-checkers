package demo_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	github "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/demo"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
)

func loadGoldenEvents(t *testing.T) []apigen.EventRecord {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "walkthrough_events.json"))
	if err != nil {
		t.Fatalf("read recorded events: %v", err)
	}
	var file struct {
		Events []apigen.EventRecord `json:"events"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatalf("decode recorded events: %v", err)
	}
	if len(file.Events) != 16 {
		t.Fatalf("recorded event sequence has %d events, want 16", len(file.Events))
	}
	for i, ev := range file.Events {
		if ev.Seq != int64(i+1) {
			t.Fatalf("recorded event %d has seq %d", i, ev.Seq)
		}
	}
	return file.Events
}

func TestS_45_1_WalkthroughGolden(t *testing.T) {
	events := loadGoldenEvents(t)
	const (
		stackDir  = "/work/.mc/demo"
		stackFile = "/work/.mc/demo/stack.json"
		appURL    = "http://127.0.0.1:20001"
		ghfakeAPI = "http://127.0.0.1:20002/api/v3/"
		ghfakeGit = "http://127.0.0.1:20002/"
		token     = "mct_golden_token_000000000000000000000000000000000"
	)
	ciHead := events[2].Payload["head"].(string)
	docsHead := events[9].Payload["head"].(string)
	base := events[2].Payload["base"].(string)
	ciDecision := events[4].Subject
	docsDecision := events[11].Subject
	mergeSHA := "3333333333333333333333333333333333333333"

	var buf bytes.Buffer
	n := demo.NewNarrator(&buf)
	n.Header(demo.Header{
		StackDir:     stackDir,
		StackFile:    stackFile,
		AppURL:       appURL,
		GhfakeAPIURL: ghfakeAPI,
		GhfakeGitURL: ghfakeGit,
	})
	n.Step(1, "Prepare the ghfake world (control API: org acme, user alice, repo acme/app, dev App install, checks observer)")
	n.Detail("Created org %q, user %q (owner), private repo %s/%s, installed dev App %s and a checks:read observer.", "acme", "alice", "acme", "app", "1")
	n.Step(2, "Seed the M1 policy through policystore.SeedFirst (what mc init does in M5)")
	n.Detail("policy.version %s (actor demo): required rule ci-workflow-edits, privileged path .github/workflows, gated repo acme/app, approver alice.", strings.Repeat("f", 64))
	n.Step(3, "Issue a read-only API token through the mc token path and tail GET /v1/events?after=0")
	n.TokenCurl(appURL, token)
	n.Detail("Tailing the event log with that token; a late curl with after=0 replays everything from seq 1.")
	n.Step(4, "Push the base commit and create the required-check ruleset as alice (stands in for mc enforce in M5)")
	n.Detail("main starts at %s", base)
	n.Detail("Created ruleset #%d: merge-checkers/main required and pinned to App %s on refs/heads/main, empty bypass list.", 1, "1")
	n.Step(5, "Workflow PR: alice adds .github/workflows/ci.yml on branch ci-edit")
	n.Detail("Pushed %s and opened PR #%d %q.", ciHead, 1, "workflow change")
	n.Detail("Decision %s is held; the signer posted failure.", ciDecision)
	n.Trail(events, ciHead)
	n.CheckRun(ciHead, "completed", "failure", ciDecision)
	n.MergeRefused(1, 405, base)
	n.Step(6, "Clean PR: alice edits README.md only on branch docs-edit")
	n.Detail("Pushed %s and opened PR #%d %q.", docsHead, 2, "docs change")
	n.Detail("Decision %s is approved; the signer posted success.", docsDecision)
	n.Trail(events, docsHead)
	n.CheckRun(docsHead, "completed", "success", docsDecision)
	n.MergeMerged(2, 200, mergeSHA)
	n.Step(7, "Verify the event log with mc audit verify and summarize")
	n.Audit(`ok org="acme" events=16 head=` + strings.Repeat("9", 64))
	n.EventCounts(events)
	n.Footer(3400 * time.Millisecond)

	got := buf.String()
	goldenPath := filepath.Join("testdata", "walkthrough.golden")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(goldenPath, []byte(got), 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
	}
	wantBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden: %v\n--- got ---\n%s", err, got)
	}
	if got != string(wantBytes) {
		t.Fatalf("walkthrough output differs from golden\n--- got ---\n%s\n--- want ---\n%s", got, wantBytes)
	}

	// Assertions over the narrated walkthrough and recorded sequence.
	if count := strings.Count(got, token); count != 1 {
		t.Errorf("token appears %d times, want exactly 1", count)
	}
	if strings.Contains(got, "neutral") {
		t.Errorf("walkthrough output mentions neutral")
	}
	for _, want := range []string{
		stackDir,
		stackFile,
		appURL,
		ghfakeAPI,
		"held",
		"failure",
		"HTTP 405",
		"approved",
		"success",
		"HTTP 200",
		"main is now " + mergeSHA,
		`ok org="acme"`,
		"pr.input",
		"decision.opened",
		"run.recorded",
		"verdict.recorded",
		"decision.recorded",
		"signer.settled",
		"ci-workflow-edits",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("walkthrough output missing %q", want)
		}
	}
	last := -1
	for i := 1; i <= 7; i++ {
		marker := "\n" + string(rune('0'+i)) + ". "
		if i == 1 {
			marker = "1. "
		}
		idx := strings.Index(got, marker)
		if idx < 0 {
			t.Fatalf("walkthrough missing step %d heading", i)
		}
		if idx <= last {
			t.Errorf("step %d out of order", i)
		}
		last = idx
	}
}

func TestS_45_3_FailureDiagnosticsRedacted(t *testing.T) {
	stackDir := filepath.Join(t.TempDir(), ".mc", "demo")
	logsDir := filepath.Join(stackDir, "logs")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	apiToken := "mct_" + strings.Repeat("Z", 43)
	controlToken := strings.Repeat("ab", 32)
	userToken := "ghp_" + strings.Repeat("W", 36)
	checkToken := "ghs_" + strings.Repeat("Q", 36)
	plainSecret := "planted-plain-secret-42"
	secrets := []string{apiToken, controlToken, userToken, checkToken, plainSecret}

	lines := make([]string, 0, 25)
	lines = append(lines, "oldest-line-drop-me")
	for i := 1; i <= 23; i++ {
		if i == 23 {
			lines = append(lines, "line-24 api="+apiToken+" control="+controlToken+" user="+userToken+" checks="+checkToken+" plain="+plainSecret)
			continue
		}
		lines = append(lines, "child-log-line-"+string(rune('a'+(i%26))))
	}
	lines = append(lines, "last-serve-line-marker")
	if err := os.WriteFile(filepath.Join(logsDir, "serve.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	supervisor := "ready line\n" + "supervisor line with " + apiToken + " and " + userToken + "\nlast-supervisor-line-marker\n"

	failure := &demo.Failure{
		Step:          "workflow PR: verify merge refused",
		Err:           os.ErrPermission,
		StackDir:      stackDir,
		SupervisorLog: supervisor,
		Secrets:       secrets,
	}
	if failure.ExitCode() != 1 {
		t.Errorf("Failure.ExitCode = %d, want 1", failure.ExitCode())
	}
	if !strings.Contains(failure.Error(), "workflow PR: verify merge refused") || !strings.Contains(failure.Error(), os.ErrPermission.Error()) {
		t.Errorf("Failure.Error = %q, want step and cause", failure.Error())
	}
	out := failure.Format()
	for _, want := range []string{
		"mc demo failed at step: workflow PR: verify merge refused",
		os.ErrPermission.Error(),
		"logs/serve.log",
		"last-serve-line-marker",
		"last-supervisor-line-marker",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("failure diagnostics missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "oldest-line-drop-me") {
		t.Errorf("failure diagnostics did not tail the log\n%s", out)
	}
	for _, secret := range append(secrets, apiToken, userToken, checkToken) {
		if strings.Contains(out, secret) {
			t.Errorf("failure diagnostics leaked secret %q\n%s", secret, out)
		}
	}
	if strings.Contains(out, "mct_") || strings.Contains(out, "ghp_") || strings.Contains(out, "ghs_") {
		t.Errorf("failure diagnostics leaked token pattern\n%s", out)
	}
	var buf bytes.Buffer
	failure.Print(&buf)
	if buf.String() != out {
		t.Errorf("Print differs from Format")
	}
}

func TestS_45_3_BusyAndStaleStack(t *testing.T) {
	root := t.TempDir()
	stackDir := filepath.Join(root, ".mc", "demo")
	if err := os.MkdirAll(stackDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(stackDir, "stack.lock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lockFile.Close()
		t.Fatalf("hold stack lock: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stackDir, "supervisor.pid"), []byte(`{"pid":424242}`+"\n"), 0o600); err != nil {
		_ = lockFile.Close()
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = demo.PrepareStack(context.Background(), root, "demo", &out, devstack.Stop)
	_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	_ = lockFile.Close()
	if err == nil {
		t.Fatalf("PrepareStack with busy lock succeeded")
	}
	for _, want := range []string{"already running", "424242", "mc dev stop --name demo"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("busy error = %q, want %q", err.Error(), want)
		}
	}
	if _, statErr := os.Stat(stackDir); statErr != nil {
		t.Fatalf("busy stack dir removed: %v", statErr)
	}

	if err := os.WriteFile(filepath.Join(stackDir, "old-state.txt"), []byte("leftover\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := demo.PrepareStack(context.Background(), root, "demo", &out, devstack.Stop); err != nil {
		t.Fatalf("PrepareStack stale: %v", err)
	}
	if !strings.Contains(out.String(), "removing previous demo stack .mc/demo/") {
		t.Errorf("stale cleanup output = %q, want removal line", out.String())
	}
	if _, err := os.Stat(stackDir); !os.IsNotExist(err) {
		t.Errorf("stale stack dir still exists: %v", err)
	}
}

func TestS_45_3_PreflightGit(t *testing.T) {
	binDir := t.TempDir()
	script := filepath.Join(binDir, "git")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho 'git version 2.39.1'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	err := demo.CheckGit(context.Background())
	if err == nil {
		t.Fatal("CheckGit accepted git 2.39")
	}
	if !strings.Contains(err.Error(), "2.40") || !strings.Contains(err.Error(), "2.39") {
		t.Errorf("CheckGit error = %q, want old git and 2.40 requirement", err.Error())
	}
}

func TestS_45_2_PersonSideAgainstGhfake(t *testing.T) {
	const controlToken = "s45-test-control-token"
	env := ghfaketest.StartWithConfig(t, ghfake.Config{ControlToken: controlToken})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	app := env.NewApp(t, ghfaketest.DesignPermissions())
	secrets := demo.NewSecretSet()
	world, err := demo.SetupWorld(ctx, demo.WorldConfig{
		GhfakeAPIURL: env.APIURL,
		GhfakeGitURL: env.GitURL,
		ControlToken: controlToken,
		AppID:        strconv.FormatInt(app.ID, 10),
		WorkRoot:     filepath.Join(t.TempDir(), "demo-work"),
		Secrets:      secrets,
	})
	if err != nil {
		t.Fatalf("SetupWorld: %v", err)
	}
	if world.Git == nil {
		t.Fatal("World.Git is nil")
	}
	baseSHA, err := world.Git.Push(ctx, demo.Org, demo.Repo, "main", map[string]string{
		"README.md": "base\n",
	}, "base")
	if err != nil {
		t.Fatalf("push base: %v", err)
	}
	rulesetID, err := world.Person.CreateRuleset(ctx, demo.Org, demo.Repo, app.ID)
	if err != nil {
		t.Fatalf("CreateRuleset: %v", err)
	}
	if rulesetID <= 0 {
		t.Fatalf("ruleset id = %d, want positive", rulesetID)
	}
	ciHead, err := world.Git.Push(ctx, demo.Org, demo.Repo, "ci-edit", map[string]string{
		".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n",
	}, "edit workflow")
	if err != nil {
		t.Fatalf("push ci-edit: %v", err)
	}
	docsHead, err := world.Git.Push(ctx, demo.Org, demo.Repo, "docs-edit", map[string]string{
		"README.md": "docs edit\n",
	}, "edit docs")
	if err != nil {
		t.Fatalf("push docs-edit: %v", err)
	}
	pr1, err := world.Person.CreatePR(ctx, demo.Org, demo.Repo, "workflow change", "ci-edit", "main")
	if err != nil {
		t.Fatalf("CreatePR workflow: %v", err)
	}
	if pr1 != 1 {
		t.Errorf("workflow PR number = %d, want 1", pr1)
	}
	pr2, err := world.Person.CreatePR(ctx, demo.Org, demo.Repo, "docs change", "docs-edit", "main")
	if err != nil {
		t.Fatalf("CreatePR docs: %v", err)
	}
	if pr2 != 2 {
		t.Errorf("docs PR number = %d, want 2", pr2)
	}

	// Merging either PR without a passing merge-checkers run is refused with
	// 405 and main stays put.
	for _, pr := range []int{pr1, pr2} {
		status, sha, body, err := world.Person.MergePR(ctx, demo.Org, demo.Repo, pr)
		if err != nil {
			t.Fatalf("MergePR #%d: %v", pr, err)
		}
		if status != 405 {
			t.Errorf("MergePR #%d status = %d, want 405: %s", pr, status, body)
		}
		if sha != "" {
			t.Errorf("MergePR #%d returned sha %q on refusal", pr, sha)
		}
		mainSHA, err := world.Person.GetBranchSHA(ctx, demo.Org, demo.Repo, "main")
		if err != nil {
			t.Fatalf("GetBranchSHA: %v", err)
		}
		if mainSHA != baseSHA {
			t.Errorf("main = %s, want unchanged base %s", mainSHA, baseSHA)
		}
	}

	// A checks:write App creates a check run; the checks:read observer token
	// lists it.
	writer := env.NewApp(t, map[string]string{"checks": "write"})
	inst := env.InstallApp(t, writer, demo.Org, []string{demo.Org + "/" + demo.Repo}, nil)
	writeTok := env.InstallationToken(t, writer, inst.ID, &github.InstallationTokenOptions{
		Permissions: &github.InstallationPermissions{Checks: github.String("write")},
	})
	checkClient := env.Client(t, writeTok.GetToken())
	status := "completed"
	conclusion := "success"
	if _, _, err := checkClient.Checks.CreateCheckRun(ctx, demo.Org, demo.Repo, github.CreateCheckRunOptions{
		Name:       "smoke",
		HeadSHA:    ciHead,
		Status:     &status,
		Conclusion: &conclusion,
		Output:     &github.CheckRunOutput{Title: github.String("Smoke"), Summary: github.String("ok")},
	}); err != nil {
		t.Fatalf("create smoke check run: %v", err)
	}
	runs, err := world.Checks.ListCheckRuns(ctx, demo.Org, demo.Repo, ciHead)
	if err != nil {
		t.Fatalf("ListCheckRuns as observer: %v", err)
	}
	found := false
	for _, run := range runs {
		if run.Name == "smoke" && run.Status == "completed" && run.ConclusionValue() == "success" && run.HeadSHA == ciHead {
			found = true
		}
	}
	if !found {
		t.Errorf("observer check runs = %+v, want smoke completed/success", runs)
	}
	if docsHead == ciHead {
		t.Fatal("test setup produced identical heads")
	}
}
