//go:build e2e

package stack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func runMCTokenCmd(t *testing.T, fx *fixture, args ...string) (int, string, string) {
	t.Helper()
	appDSN, err := store.DSNAs(fx.sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatalf("DSNAs mc_app: %v", err)
	}
	fullArgs := append([]string{"token"}, args...)
	fullArgs = append(fullArgs, "--dsn", appDSN)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, mcBin, fullArgs...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.Getenv("TMPDIR"),
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("mc token %v: %v", args, err)
		}
	}
	return code, stdout.String(), stderr.String()
}

func TestS_36_2_RealStackTokenCreateAndReadHeldPR(t *testing.T) {
	fx := newFixture(t, startM1Stack(t))

	// Create a read token through the real built binary as mc_app.
	code, stdout, stderr := runMCTokenCmd(t, fx, "create", "--org", testOrg, "--scope", "read", "--owner", "e2e")
	if code != 0 {
		t.Fatalf("mc token create exit = %d stderr=%q", code, stderr)
	}
	if strings.Count(stdout, "\n") != 1 || !strings.HasSuffix(stdout, "\n") {
		t.Fatalf("mc token create stdout = %q, want exactly one token line", stdout)
	}
	token := strings.TrimSuffix(stdout, "\n")
	if !strings.HasPrefix(token, "mct_") {
		t.Fatalf("created token = %q, want mct_ prefix", token)
	}
	if strings.Contains(stderr, token) {
		t.Errorf("mc token create stderr leaked plaintext token")
	}
	if !strings.Contains(stderr, "issued token_id=tok_") || !strings.Contains(stderr, `org="acme"`) ||
		!strings.Contains(stderr, "scope=read") || !strings.Contains(stderr, `owner="e2e"`) {
		t.Errorf("mc token create stderr = %q", stderr)
	}
	fx.stack.AddRedactSecret(token)

	// The list command shows the token without plaintext or hash.
	code, listOut, listErr := runMCTokenCmd(t, fx, "list", "--org", testOrg, "--json")
	if code != 0 {
		t.Fatalf("mc token list exit = %d stderr=%q", code, listErr)
	}
	if strings.Contains(listOut, token) || strings.Contains(strings.ToLower(listOut), "hash") {
		t.Errorf("mc token list leaked token or hash")
	}
	var listed []struct {
		Status string `json:"status"`
		Owner  string `json:"owner"`
	}
	if err := json.Unmarshal([]byte(listOut), &listed); err != nil {
		t.Fatalf("decode mc token list JSON: %v\n%s", err, listOut)
	}
	foundActive := false
	for _, row := range listed {
		if row.Owner == "e2e" && row.Status == "active" {
			foundActive = true
		}
	}
	if !foundActive {
		t.Errorf("mc token list = %s, want active e2e token", listOut)
	}

	// Open a ghfake PR touching a workflow path; it must be held.
	head := fx.git.push("s36-ci-edit", map[string]string{
		".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n",
	}, "edit workflow for s36")
	pr := fx.openPR(t, "s36-ci-edit", "workflow change for s36")
	_ = head

	apiGet := func(path string, out any) int {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(fx.sf.App.URL, "/")+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		resp, err := fx.httpClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		if out != nil && resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
				t.Fatalf("decode GET %s: %v", path, err)
			}
		}
		return resp.StatusCode
	}

	deadline := time.Now().Add(90 * time.Second)
	var heldID string
	for {
		var list apigen.PRList
		status := apiGet("/v1/prs?repo=app", &list)
		if status != http.StatusOK {
			t.Fatalf("GET /v1/prs status = %d", status)
		}
		for _, item := range list.Items {
			if item.Repo == testRepo && item.Number == int64(pr) && item.Decision.Status == apigen.DecisionSummaryStatusHeld {
				heldID = item.Decision.DecisionId
				break
			}
		}
		if heldID != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for PR %d to be held in GET /v1/prs; last list=%+v", pr, list)
		}
		time.Sleep(300 * time.Millisecond)
	}

	var detail apigen.PRDetail
	detailDeadline := time.Now().Add(30 * time.Second)
	for {
		if status := apiGet("/v1/prs/"+testOrg+"/"+testRepo+"/"+strconv.Itoa(pr), &detail); status != http.StatusOK {
			t.Fatalf("GET /v1/prs detail status = %d", status)
		}
		if detail.Decision != nil && detail.Decision.Settlement != nil {
			break
		}
		if time.Now().After(detailDeadline) {
			t.Fatalf("timed out waiting for PR detail settlement: %+v", detail)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if detail.Owner != testOrg || detail.Repo != testRepo || detail.Number != int64(pr) || !detail.Current {
		t.Errorf("PR detail = %+v", detail)
	}
	if detail.Snapshot == nil || detail.Input == nil || detail.Decision == nil || len(detail.History) == 0 {
		t.Errorf("PR detail missing parts: snapshot=%v input=%v decision=%v history=%d", detail.Snapshot, detail.Input, detail.Decision, len(detail.History))
	}
	if detail.Decision != nil && (detail.Decision.DecisionId != heldID || detail.Decision.Status != apigen.DecisionStatusHeld) {
		t.Errorf("PR detail decision = %+v", detail.Decision)
	}

	var decision apigen.Decision
	if status := apiGet("/v1/decisions/"+heldID, &decision); status != http.StatusOK {
		t.Fatalf("GET /v1/decisions status = %d", status)
	}
	foundDeny := false
	for _, v := range decision.Verdicts {
		if v.Check == "ci-workflow-edits" && v.Kind == apigen.DecisionVerdictKindDeny {
			foundDeny = true
		}
	}
	if !foundDeny {
		t.Errorf("decision verdicts = %+v, want ci-workflow-edits deny", decision.Verdicts)
	}
	if decision.Settlement == nil || decision.Settlement.Conclusion != apigen.Failure || decision.Settlement.CheckRunId <= 0 {
		t.Errorf("decision settlement = %+v, want failure with check_run_id", decision.Settlement)
	}
}
