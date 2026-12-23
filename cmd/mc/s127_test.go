package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
)

type s127Signer struct {
	mu     sync.Mutex
	tokens []string
	reqs   []string
}

func s127AppSigner(t *testing.T, app *ghfaketest.App) appkey.JWTSigner {
	t.Helper()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(app.PrivateKey)})
	s, err := appkey.FromPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func s127FakeSigner(t *testing.T, env *ghfaketest.Env, app *ghfaketest.App, rec *s127Signer) *httptest.Server {
	t.Helper()
	perms := map[string]string{
		"contents":                    "read",
		"pull_requests":               "read",
		"members":                     "read",
		"administration":              "read",
		"organization_administration": "read",
	}
	workspace, err := gh.New(env.APIURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	appClient, err := workspace.NewAppClient(s127AppSigner(t, app), strconv.FormatInt(app.ID, 10))
	if err != nil {
		t.Fatal(err)
	}
	writeProblem := func(w http.ResponseWriter, status int, code string) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": http.StatusText(status), "status": status, "code": code})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/internal/v1/mint-read-token", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeProblem(w, http.StatusMethodNotAllowed, "invalid_request")
			return
		}
		var req signer.MintRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || req.Purpose != "doctor" || !strings.Contains(req.Repo, "/") {
			writeProblem(w, http.StatusBadRequest, "invalid_request")
			return
		}
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, req.Repo)
		rec.mu.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		owner, name, _ := strings.Cut(req.Repo, "/")
		inst, err := appClient.RepoInstallation(ctx, owner, name)
		if err != nil {
			if gh.IsNotFound(err) {
				writeProblem(w, http.StatusNotFound, "not_found")
				return
			}
			writeProblem(w, http.StatusBadGateway, "github_error")
			return
		}
		tok, err := appClient.CreateInstallationToken(ctx, inst.GetID(), perms, []string{name})
		if err != nil {
			if gh.IsNotFound(err) {
				writeProblem(w, http.StatusNotFound, "not_found")
				return
			}
			writeProblem(w, http.StatusBadGateway, "github_error")
			return
		}
		rec.mu.Lock()
		rec.tokens = append(rec.tokens, tok.GetToken())
		rec.mu.Unlock()
		expires := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
		if !tok.GetExpiresAt().Time.IsZero() {
			expires = tok.GetExpiresAt().UTC().Format(time.RFC3339)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(signer.MintResponse{
			Token:       tok.GetToken(),
			ExpiresAt:   expires,
			Permissions: gh.PermissionMap(tok.GetPermissions()),
			Repository:  req.Repo,
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func s127SetupCLI(t *testing.T, plan string, private bool) (*ghfaketest.Env, *ghfaketest.App, *s127Signer, string) {
	t.Helper()
	env := ghfaketest.Start(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "app", private)
	env.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	env.InstallApp(t, app, "acme", nil, nil)
	if plan != "" && plan != "team" {
		if err := env.Fake.SetOrgPlan("acme", plan); err != nil {
			t.Fatal(err)
		}
	}
	rec := &s127Signer{}
	srv := s127FakeSigner(t, env, app, rec)
	t.Setenv("MC_GITHUB_API_URL", env.APIURL)
	t.Setenv("MC_SIGNER_URL", srv.URL)
	t.Setenv("MC_GITHUB_APP_ID", strconv.FormatInt(app.ID, 10))
	return env, app, rec, env.Token(t, "alice")
}

func s127CreateRepoRuleset(t *testing.T, env *ghfaketest.Env, token string, appID int64, pinned bool, bypass []any) int64 {
	t.Helper()
	check := map[string]any{"context": "merge-checkers"}
	if pinned {
		check["integration_id"] = appID
	}
	body := map[string]any{
		"name": "merge-checkers", "target": "branch", "enforcement": "active",
		"bypass_actors": bypass,
		"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"~DEFAULT_BRANCH"}}},
		"rules": []any{
			map[string]any{"type": "deletion"},
			map[string]any{"type": "non_fast_forward"},
			map[string]any{"type": "required_status_checks", "parameters": map[string]any{
				"required_status_checks":               []any{check},
				"strict_required_status_checks_policy": false,
			}},
		},
	}
	data, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", env.APIURL+"repos/acme/app/rulesets", bytes.NewReader(data))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create ruleset: %d %s", resp.StatusCode, out)
	}
	var parsed struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil || parsed.ID <= 0 {
		t.Fatalf("ruleset id: %v %s", err, out)
	}
	return parsed.ID
}

func s127UpdateRepoRuleset(t *testing.T, env *ghfaketest.Env, token string, appID, id int64, pinned bool, bypass []any) {
	t.Helper()
	check := map[string]any{"context": "merge-checkers"}
	if pinned {
		check["integration_id"] = appID
	}
	body := map[string]any{
		"name": "merge-checkers", "target": "branch", "enforcement": "active",
		"bypass_actors": bypass,
		"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"~DEFAULT_BRANCH"}}},
		"rules": []any{
			map[string]any{"type": "deletion"},
			map[string]any{"type": "non_fast_forward"},
			map[string]any{"type": "required_status_checks", "parameters": map[string]any{
				"required_status_checks":               []any{check},
				"strict_required_status_checks_policy": false,
			}},
		},
	}
	data, _ := json.Marshal(body)
	req, _ := http.NewRequest("PUT", env.APIURL+"repos/acme/app/rulesets/"+strconv.FormatInt(id, 10), bytes.NewReader(data))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update ruleset: %d %s", resp.StatusCode, out)
	}
}

func s127AssertNoTokenLeak(t *testing.T, rec *s127Signer, outputs ...string) {
	t.Helper()
	rec.mu.Lock()
	tokens := append([]string(nil), rec.tokens...)
	rec.mu.Unlock()
	for _, tok := range tokens {
		for _, out := range outputs {
			if strings.Contains(out, tok) {
				t.Errorf("output leaked doctor token: %s", out)
			}
		}
	}
}

func TestS_127_1_MainDoctorCLIReport(t *testing.T) {
	env, app, rec, token := s127SetupCLI(t, "team", true)
	s127CreateRepoRuleset(t, env, token, app.ID, true, []any{})

	var stdout, stderr bytes.Buffer
	code := run([]string{"doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main", "--format", "json"}, &stdout, &stderr)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("healthy json doctor = code %d stderr %q stdout %s", code, stderr.String(), stdout.String())
	}
	firstJSON := stdout.String()
	var report struct {
		Schema   string `json:"schema"`
		Findings []struct {
			ID         string `json:"id"`
			Scope      string `json:"scope"`
			Target     string `json:"target"`
			Severity   string `json:"severity"`
			Status     string `json:"status"`
			Evidence   string `json:"evidence"`
			Expected   string `json:"expected"`
			Fix        string `json:"fix"`
			PersonOnly bool   `json:"person_only"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("doctor JSON: %v\n%s", err, stdout.String())
	}
	if report.Schema != "mc-doctor-report-v1" || len(report.Findings) == 0 {
		t.Fatalf("report = %+v", report)
	}
	for _, f := range report.Findings {
		if f.ID == "" || f.Scope == "" || f.Target == "" || f.Severity == "" || f.Status != "ok" || f.Evidence == "" || f.Expected == "" {
			t.Errorf("unexpected healthy finding: %+v", f)
		}
	}
	// Determinism.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main", "--format", "json"}, &stdout, &stderr)
	if code != 0 || stdout.String() != firstJSON {
		t.Errorf("second JSON run differs: code=%d\n%s\n%s", code, firstJSON, stdout.String())
	}
	// Markdown default format and explicit markdown.
	for _, args := range [][]string{
		{"doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main"},
		{"doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main", "--format", "markdown"},
	} {
		stdout.Reset()
		stderr.Reset()
		code = run(args, &stdout, &stderr)
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("markdown doctor = code %d stderr %q", code, stderr.String())
		}
		md := stdout.String()
		if !strings.HasPrefix(md, "# Merge Checkers doctor report") || !strings.Contains(md, "MC-D-001") || !strings.Contains(md, "MC-D-010") {
			t.Errorf("markdown report = %s", md)
		}
		s127AssertNoTokenLeak(t, rec, md, stderr.String())
	}
	s127AssertNoTokenLeak(t, rec, firstJSON)

	// Unpinned check and bypass actor produce findings and exit 1.
	s127UpdateRepoRuleset(t, env, token, app.ID, 1, false, []any{map[string]any{"actor_type": "OrganizationAdmin", "bypass_mode": "always"}})
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main", "--format", "json"}, &stdout, &stderr)
	if code != 1 || stderr.Len() != 0 {
		t.Fatalf("finding doctor = code %d stderr %q stdout %s", code, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), `"id":"MC-D-003"`) || !strings.Contains(stdout.String(), `"status":"finding"`) || !strings.Contains(stdout.String(), `"person_only":true`) {
		t.Errorf("finding report = %s", stdout.String())
	}
	s127AssertNoTokenLeak(t, rec, stdout.String(), stderr.String())

	// Usage errors: wrong/ambiguous flags exit 2 with empty stdout.
	usageCases := [][]string{
		{"doctor"},
		{"doctor", "--repo", "acme/app", "--branch", "main"},
		{"doctor", "--org", "acme", "--org", "acme2"},
		{"doctor", "--org", "acme", "--repo", "other/app"},
		{"doctor", "--org", "acme", "--repo", "acme/app", "--format", "xml"},
		{"doctor", "--org", "acme", "--repo", "acme/app", "--format", "agent"},
		{"doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main", "--branch", "main"},
		{"doctor", "--org", "acme", "--repo", "acme/app", "--bogus"},
		{"doctor", "--org", "acme", "--repo", "acme/app", "extra"},
		{"doctor", "--org", "../bad"},
	}
	for _, args := range usageCases {
		stdout.Reset()
		stderr.Reset()
		code = run(args, &stdout, &stderr)
		if code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("usage %v = code %d stdout %q stderr %q", args, code, stdout.String(), stderr.String())
		}
		s127AssertNoTokenLeak(t, rec, stdout.String(), stderr.String())
	}

	// Org-only invocation produces a report with an unknown, never false OK.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"doctor", "--org", "acme", "--format", "json"}, &stdout, &stderr)
	if code != 1 || stderr.Len() != 0 || !strings.Contains(stdout.String(), `"status":"unknown"`) {
		t.Errorf("org-only doctor = code %d stderr %q stdout %s", code, stderr.String(), stdout.String())
	}

	// Missing GitHub API URL is a runtime error (exit 1), not a panic or usage.
	t.Setenv("MC_GITHUB_API_URL", "")
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"doctor", "--org", "acme", "--repo", "acme/app"}, &stdout, &stderr)
	if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "MC_GITHUB_API_URL") {
		t.Errorf("missing API URL = code %d stdout %q stderr %q", code, stdout.String(), stderr.String())
	}
}

func TestS_127_2_MainDoctorCLIPlanRepoFilterAndSuspension(t *testing.T) {
	env, app, rec, token := s127SetupCLI(t, "team", true)
	s127CreateRepoRuleset(t, env, token, app.ID, true, []any{})

	// --repo filter selects only acme/other and passes that exact repo to signer.
	env.CreateRepo(t, "acme", "other", true)
	env.Push(t, "alice", "acme", "other", "main", map[string]any{"README.md": "other\n"}, "base")
	var stdout, stderr bytes.Buffer
	code := run([]string{"doctor", "--org", "acme", "--repo", "acme/other", "--branch", "main", "--format", "json"}, &stdout, &stderr)
	if code != 1 || stderr.Len() != 0 {
		t.Fatalf("filtered doctor = code %d stderr %q stdout %s", code, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), `"target":"acme/other`) || strings.Contains(stdout.String(), `"target":"acme/app`) {
		t.Errorf("repo filter report targets wrong repo: %s", stdout.String())
	}
	rec.mu.Lock()
	reqs := append([]string(nil), rec.reqs...)
	rec.mu.Unlock()
	sawOther := false
	for _, r := range reqs {
		if r == "acme/other" {
			sawOther = true
		}
		if r == "acme/app" {
			t.Errorf("repo filter minted token for acme/app")
		}
	}
	if !sawOther {
		t.Errorf("repo filter never minted token for acme/other: %v", reqs)
	}

	// Free + private repo: person-only finding and exit 1.
	if err := env.Fake.SetOrgPlan("acme", "free"); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"doctor", "--org", "acme", "--repo", "acme/other", "--branch", "main", "--format", "json"}, &stdout, &stderr)
	if code != 1 || stderr.Len() != 0 {
		t.Fatalf("free private doctor = code %d stderr %q stdout %s", code, stderr.String(), stdout.String())
	}
	var rep struct {
		Findings []struct {
			ID         string `json:"id"`
			Status     string `json:"status"`
			PersonOnly bool   `json:"person_only"`
			Evidence   string `json:"evidence"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("free JSON: %v %s", err, stdout.String())
	}
	foundFree := false
	for _, f := range rep.Findings {
		if f.ID == "MC-D-011" {
			foundFree = true
			if f.Status != "finding" || !f.PersonOnly || !strings.Contains(f.Evidence, "org plan free") {
				t.Errorf("MC-D-011 = %+v", f)
			}
		}
	}
	if !foundFree {
		t.Errorf("missing MC-D-011 in %s", stdout.String())
	}
	s127AssertNoTokenLeak(t, rec, stdout.String(), stderr.String())

	// Suspended installation: MC-D-010 finding via the signer refusal, no false OK.
	if err := env.Fake.SetOrgPlan("acme", "team"); err != nil {
		t.Fatal(err)
	}
	app2 := env.NewApp(t, ghfaketest.DesignPermissions())
	inst2 := env.InstallApp(t, app2, "acme", nil, nil)
	srv2 := s127FakeSigner(t, env, app2, rec)
	t.Setenv("MC_SIGNER_URL", srv2.URL)
	t.Setenv("MC_GITHUB_APP_ID", strconv.FormatInt(app2.ID, 10))
	env.CreateRepo(t, "acme", "susp", true)
	if err := env.Fake.SuspendInstallation(inst2.ID); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"doctor", "--org", "acme", "--repo", "acme/susp", "--branch", "main", "--format", "json"}, &stdout, &stderr)
	if code != 1 || stderr.Len() != 0 {
		t.Fatalf("suspended doctor = code %d stderr %q stdout %s", code, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), `"id":"MC-D-010"`) || !strings.Contains(stdout.String(), `"status":"finding"`) || strings.Contains(stdout.String(), `"status":"ok"`) {
		t.Errorf("suspended report should be finding/unknown only: %s", stdout.String())
	}
	s127AssertNoTokenLeak(t, rec, stdout.String(), stderr.String())
}
