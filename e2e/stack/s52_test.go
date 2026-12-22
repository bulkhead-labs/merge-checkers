//go:build e2e

package stack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

const (
	playwrightTimeout      = 120 * time.Second
	playwrightStdoutLimit  = 4 << 20
	playwrightStderrLimit  = 1 << 20
	playwrightFailureBytes = 4096
)

// boundedBuffer keeps at most limit bytes and silently discards the rest, so a
// noisy browser run cannot make a failure artifact unbounded.
type boundedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newBoundedBuffer(limit int) *boundedBuffer {
	return &boundedBuffer{limit: limit}
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remaining := b.limit - b.buf.Len()
	if remaining > 0 {
		take := len(p)
		if take > remaining {
			take = remaining
		}
		b.buf.Write(p[:take])
	}
	if len(p) > remaining {
		b.truncated = true
	}
	return len(p), nil
}

func (b *boundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func (b *boundedBuffer) String() string {
	return string(b.Bytes())
}

func (b *boundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// playwrightSubprocessEnv passes only non-secret environment variables and the
// loopback app URL. M2 adds its loopback controller URL and per-run controller
// token through the allowlisted child env; API tokens, invite URLs/tokens, the
// ghfake control token, DSNs, key paths and sealed secrets never reach the
// browser process.
func playwrightSubprocessEnv(appURL string) []string {
	env := []string{"MC_APP_URL=" + appURL}
	for _, name := range []string{
		"PATH",
		"HOME",
		"TMPDIR",
		"LANG",
		"LC_ALL",
		"XDG_CACHE_HOME",
		"XDG_RUNTIME_DIR",
	} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return env
}

type playwrightReport struct {
	Suites []playwrightSuite `json:"suites"`
	Errors []json.RawMessage `json:"errors"`
	Stats  struct {
		Expected   int `json:"expected"`
		Skipped    int `json:"skipped"`
		Unexpected int `json:"unexpected"`
		Flaky      int `json:"flaky"`
	} `json:"stats"`
}

type playwrightSuite struct {
	Title  string            `json:"title"`
	File   string            `json:"file"`
	Specs  []playwrightSpec  `json:"specs"`
	Suites []playwrightSuite `json:"suites"`
}

type playwrightSpec struct {
	Title string           `json:"title"`
	Ok    bool             `json:"ok"`
	Tests []playwrightTest `json:"tests"`
}

type playwrightTest struct {
	Status         string             `json:"status"`
	ExpectedStatus string             `json:"expectedStatus"`
	Results        []playwrightResult `json:"results"`
}

type playwrightResult struct {
	Status string `json:"status"`
	Stdout []struct {
		Text string `json:"text"`
	} `json:"stdout"`
}

func collectPlaywrightSpecs(suites []playwrightSuite, out *[]playwrightSpec) {
	for _, suite := range suites {
		*out = append(*out, suite.Specs...)
		collectPlaywrightSpecs(suite.Suites, out)
	}
}

func tailString(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return "..." + s[len(s)-limit:]
}

func parsePlaywrightFindings(specs []playwrightSpec) map[string]any {
	for _, spec := range specs {
		if !strings.Contains(spec.Title, "S-52-2") {
			continue
		}
		for _, test := range spec.Tests {
			for _, result := range test.Results {
				for _, out := range result.Stdout {
					for _, line := range strings.Split(out.Text, "\n") {
						line = strings.TrimSpace(line)
						if !strings.HasPrefix(line, "S52_2_FINDINGS ") {
							continue
						}
						var findings map[string]any
						if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "S52_2_FINDINGS ")), &findings); err == nil {
							return findings
						}
					}
				}
			}
		}
	}
	return nil
}

func runPlaywrightTests(t *testing.T, fx *fixture) map[string]any {
	t.Helper()
	webDir := filepath.Join(repoRootDir, "e2e", "web")
	if _, err := os.Stat(filepath.Join(webDir, "node_modules", "playwright")); err != nil {
		t.Fatalf("e2e/web dependencies missing (run make web-e2e-deps): %v", err)
	}

	stdout := newBoundedBuffer(playwrightStdoutLimit)
	stderr := newBoundedBuffer(playwrightStderrLimit)
	// Only these bounded allowlisted outputs are registered as failure
	// artifacts; devstacktest scans them for registered secrets and token
	// patterns. Raw Playwright test-results/, reports, profiles and traces are
	// never copied.
	fx.stack.RegisterArtifact("playwright-report.json", stdout.Bytes)
	fx.stack.RegisterArtifact("playwright-stderr.txt", stderr.Bytes)

	ctx, cancel := context.WithTimeout(context.Background(), playwrightTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "npx", "--no-install", "playwright", "test",
		"tests/s52_1_harness.spec.ts", "tests/s52_2_virtual_authenticator.spec.ts", "--reporter=json")
	cmd.Dir = webDir
	cmd.Env = playwrightSubprocessEnv(fx.sf.App.URL)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("playwright test timed out after %s\nstderr:\n%s", playwrightTimeout, scrubTrace(tailString(stderr.String(), playwrightFailureBytes)))
	}
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run playwright: %v\nstderr:\n%s", err, scrubTrace(tailString(stderr.String(), playwrightFailureBytes)))
		}
		exitCode = exitErr.ExitCode()
	}
	if exitCode != 0 {
		t.Fatalf("playwright test exit = %d (stdout truncated=%v stderr truncated=%v)\nstdout:\n%s\nstderr:\n%s",
			exitCode, stdout.Truncated(), stderr.Truncated(),
			scrubTrace(tailString(stdout.String(), playwrightFailureBytes)),
			scrubTrace(tailString(stderr.String(), playwrightFailureBytes)))
	}
	if stdout.Truncated() {
		t.Fatalf("playwright JSON report exceeded %d bytes and was truncated", playwrightStdoutLimit)
	}

	var report playwrightReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("parse Playwright JSON report: %v\nstdout:\n%s\nstderr:\n%s",
			err, scrubTrace(tailString(stdout.String(), playwrightFailureBytes)),
			scrubTrace(tailString(stderr.String(), playwrightFailureBytes)))
	}
	if len(report.Errors) != 0 {
		t.Errorf("Playwright report has %d top-level errors", len(report.Errors))
	}
	if report.Stats.Expected != 2 || report.Stats.Skipped != 0 || report.Stats.Unexpected != 0 || report.Stats.Flaky != 0 {
		t.Errorf("Playwright stats = %+v, want expected=2 skipped=0 unexpected=0 flaky=0", report.Stats)
	}
	var specs []playwrightSpec
	collectPlaywrightSpecs(report.Suites, &specs)
	found := map[string]bool{}
	for _, spec := range specs {
		if !strings.Contains(spec.Title, "S-52-1") && !strings.Contains(spec.Title, "S-52-2") {
			t.Errorf("unexpected Playwright test %q", spec.Title)
			continue
		}
		if !spec.Ok {
			t.Errorf("Playwright test %q is not ok", spec.Title)
		}
		if strings.Contains(spec.Title, "S-52-1") {
			found["S-52-1"] = true
		}
		if strings.Contains(spec.Title, "S-52-2") {
			found["S-52-2"] = true
		}
		if len(spec.Tests) == 0 {
			t.Errorf("Playwright test %q has no test results", spec.Title)
		}
		for _, test := range spec.Tests {
			if test.Status != "expected" || test.ExpectedStatus != "passed" {
				t.Errorf("Playwright test %q status = %q expectedStatus = %q", spec.Title, test.Status, test.ExpectedStatus)
			}
			if len(test.Results) == 0 {
				t.Errorf("Playwright test %q has no results", spec.Title)
			}
			for _, result := range test.Results {
				if result.Status != "passed" {
					t.Errorf("Playwright test %q result status = %q, want passed", spec.Title, result.Status)
				}
			}
		}
	}
	for _, id := range []string{"S-52-1", "S-52-2"} {
		if !found[id] {
			t.Errorf("Playwright report has no passing test carrying %s", id)
		}
	}

	findings := parsePlaywrightFindings(specs)
	if findings == nil {
		t.Fatalf("Playwright report has no S52_2_FINDINGS JSON output")
	}
	aaguid, _ := findings["aaguid"].(map[string]any)
	value, _ := aaguid["value"].(string)
	if value == "" || value == "00000000-0000-0000-0000-000000000000" {
		t.Errorf("S-52-2 findings AAGUID = %q, want nonzero", value)
	}
	ctap2, _ := findings["ctap2"].(map[string]any)
	if ctap2["pinnedVersion"] != "ctap2_1" {
		t.Errorf("S-52-2 findings pinned CTAP2 version = %v, want ctap2_1", ctap2["pinnedVersion"])
	}
	assertion, _ := findings["assertion"].(map[string]any)
	if assertion["authenticatorDataBytes"] != float64(37) || assertion["extensionData"] != false {
		t.Errorf("S-52-2 findings assertion = %v, want 37-byte authData with no extension data", assertion)
	}
	uv, _ := findings["userVerification"].(map[string]any)
	if uv["requiredWithUnverifiedFailure"] != "NotAllowedError" {
		t.Errorf("S-52-2 findings UV failure = %v, want NotAllowedError", uv["requiredWithUnverifiedFailure"])
	}
	return findings
}

func firstEventIndex(evs []apigen.EventRecord, typ string, match func(apigen.EventRecord) bool) int {
	for i, ev := range evs {
		if ev.Type == typ && match(ev) {
			return i
		}
	}
	return -1
}

func TestS_52_1_PlaywrightHarnessRealStack(t *testing.T) {
	fx := newFixture(t, startM1Stack(t))

	// The browser subprocess runs against this real stack with only the
	// non-secret loopback app URL in its environment.
	_ = runPlaywrightTests(t, fx)

	// Drive the same real stack through a held workflow PR: events on
	// /v1/events and the check run in ghfake must agree.
	sse := fx.startSSE()
	head := fx.git.push("s52-ci-edit", map[string]string{
		".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n",
	}, "edit workflow for s52")
	pr := fx.openPR(t, "s52-ci-edit", "workflow change for s52")
	evs := sse.Wait(t, "held workflow PR settled", 90*time.Second, func(evs []apigen.EventRecord) bool {
		return waitHeldSettled(evs, head)
	})
	opened := decisionOpenedForHead(evs, head)
	if opened == nil {
		t.Fatalf("no decision.opened for head %s; events=%v", head, eventTypes(evs))
	}
	decisionID := opened.Subject
	requireSettledRecorded(t, evs, decisionID, "held", "failure")

	ordered := []struct {
		name  string
		typ   string
		match func(apigen.EventRecord) bool
	}{
		{"pr.input", "pr.input", func(ev apigen.EventRecord) bool {
			return payloadString(ev, "head") == head
		}},
		{"decision.opened", "decision.opened", func(ev apigen.EventRecord) bool {
			return ev.Subject == decisionID
		}},
		{"verdict.recorded", "verdict.recorded", func(ev apigen.EventRecord) bool {
			return ev.Subject == decisionID
		}},
		{"decision.recorded", "decision.recorded", func(ev apigen.EventRecord) bool {
			return ev.Subject == decisionID || payloadString(ev, "decision_id") == decisionID
		}},
		{"signer.settled", "signer.settled", func(ev apigen.EventRecord) bool {
			return ev.Subject == decisionID || payloadString(ev, "decision_id") == decisionID
		}},
	}
	lastIdx := -1
	for _, item := range ordered {
		idx := firstEventIndex(evs, item.typ, item.match)
		if idx < 0 {
			t.Errorf("missing %s event for head %s decision %s; events=%v", item.name, head, decisionID, eventTypes(evs))
			continue
		}
		if idx <= lastIdx {
			t.Errorf("%s at index %d is not after previous event at index %d", item.name, idx, lastIdx)
		}
		lastIdx = idx
	}
	foundDeny := false
	for _, ev := range evs {
		if ev.Type == "verdict.recorded" && ev.Subject == decisionID &&
			payloadString(ev, "check") == "ci-workflow-edits" &&
			payloadString(ev, "kind") == "deny" {
			foundDeny = true
		}
	}
	if !foundDeny {
		t.Errorf("no ci-workflow-edits deny verdict for decision %s; events=%v", decisionID, eventTypes(evs))
	}

	runs := fx.waitCheckRun(t, head, func(runs []*github.CheckRun) bool {
		for _, run := range runs {
			if run.GetExternalID() == decisionID && run.GetStatus() == "completed" && run.GetConclusion() == "failure" {
				return true
			}
		}
		return false
	}, 20*time.Second)
	foundRun := false
	for _, run := range runs {
		if run.GetExternalID() != decisionID {
			continue
		}
		foundRun = true
		if run.GetConclusion() == "neutral" {
			t.Errorf("held check run posted neutral")
		}
		if run.GetStatus() != "completed" || run.GetConclusion() != "failure" {
			t.Errorf("held check run status=%q conclusion=%q, want completed/failure", run.GetStatus(), run.GetConclusion())
		}
		if run.GetHeadSHA() != head {
			t.Errorf("held check run head=%q, want %q", run.GetHeadSHA(), head)
		}
	}
	if !foundRun {
		t.Fatalf("ghfake has no merge-checkers check run with external_id %s", decisionID)
	}

	mainBefore := fx.mainSHA(t)
	assertMergeRefused(t, fx, pr, mainBefore)
}
