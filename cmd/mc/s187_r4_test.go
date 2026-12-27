package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
)

func s187HealthyRepoRulesetBody(appID int64) map[string]any {
	return map[string]any{
		"name": "merge-checkers/main", "target": "branch", "enforcement": "active",
		"bypass_actors": []any{},
		"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"refs/heads/main"}, "exclude": []string{}}},
		"rules": []any{
			map[string]any{"type": "deletion"},
			map[string]any{"type": "non_fast_forward"},
			map[string]any{"type": "required_status_checks", "parameters": map[string]any{
				"required_status_checks":               []any{map[string]any{"context": "merge-checkers/main", "integration_id": appID}},
				"strict_required_status_checks_policy": false,
				"do_not_enforce_on_create":             false,
			}},
		},
	}
}

func s187SeedHealthyMainRuleset(t *testing.T, env *ghfaketest.Env, token string, appID int64) {
	t.Helper()
	body, err := json.Marshal(s187HealthyRepoRulesetBody(appID))
	if err != nil {
		t.Fatal(err)
	}
	status, resp := s129HTTP(t, env, "POST", "/repos/acme/app/rulesets", token, body)
	if status != http.StatusCreated {
		t.Fatalf("seed healthy repo ruleset = %d %s", status, resp)
	}
}

func TestS18712_ExistingAppWithoutOrgRulesetsPermissionDegradesDoctorAndEnforce(t *testing.T) {
	env := ghfaketest.Start(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "app", true)
	env.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")

	// An App installed before organization_rulesets: read was added.
	legacyPerms := ghfaketest.DesignPermissions()
	delete(legacyPerms, "organization_rulesets")
	app := env.NewApp(t, legacyPerms)
	env.InstallApp(t, app, "acme", nil, nil)
	token := env.Token(t, "alice")
	s187SeedHealthyMainRuleset(t, env, token, app.ID)

	rec := &s127Signer{}
	srv := s127FakeSigner(t, env, app, rec)
	t.Setenv("MC_GITHUB_API_URL", env.APIURL)
	t.Setenv("MC_SIGNER_URL", srv.URL)
	t.Setenv("MC_GITHUB_APP_ID", strconv.FormatInt(app.ID, 10))

	// mc doctor: 1 finding (MC-D-010 naming the missing permission/runbook) and
	// 9 unknown probes, never a false ok.
	var stdout, stderr bytes.Buffer
	code := run([]string{"doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main", "--format", "json"}, &stdout, &stderr)
	if code != 1 || stderr.Len() != 0 {
		t.Fatalf("doctor with old App = code %d stderr %q stdout %s", code, stderr.String(), stdout.String())
	}
	var report struct {
		Findings []struct {
			ID       string `json:"id"`
			Status   string `json:"status"`
			Evidence string `json:"evidence"`
			Fix      string `json:"fix"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("doctor JSON: %v\n%s", err, stdout.String())
	}
	statusCounts := map[string]int{}
	var mcd010 []string
	for _, f := range report.Findings {
		statusCounts[f.Status]++
		if f.Status == "ok" {
			t.Errorf("old App must not report ok: %+v", f)
		}
		if f.ID == "MC-D-010" {
			mcd010 = append(mcd010, f.Evidence+" | "+f.Fix)
		}
	}
	if len(report.Findings) != 10 || statusCounts["finding"] != 1 || statusCounts["unknown"] != 9 {
		t.Errorf("doctor findings = %d statuses=%v, want 1 finding and 9 unknown: %+v", len(report.Findings), statusCounts, report.Findings)
	}
	if len(mcd010) != 1 {
		t.Fatalf("MC-D-010 finding count = %d, want 1", len(mcd010))
	}
	for _, want := range []string{"organization_rulesets: read", "Rulesets", "docs/runbooks/github-app-permissions.md"} {
		if !strings.Contains(mcd010[0], want) {
			t.Errorf("MC-D-010 text missing %q: %s", want, mcd010[0])
		}
	}

	// mc enforce prints no plan commands in repo or org scope and reports the
	// same MC-D-010 finding.
	for _, scopeArgs := range [][]string{
		{"--org", "acme", "--ruleset-scope", "repo", "acme/app"},
		{"--org", "acme", "acme/app"},
	} {
		code, out, errOut := s129Run(t, scopeArgs...)
		if code != 1 || errOut != "" {
			t.Fatalf("enforce %v with old App = code %d stderr %q stdout %s", scopeArgs, code, errOut, out)
		}
		if strings.Contains(out, "gh api --method") || len(s129ParseCommands(t, out)) != 0 {
			t.Errorf("enforce %v printed plan commands before permission approval:\n%s", scopeArgs, out)
		}
		var sawFinding bool
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "[MC-D-010]") {
				sawFinding = true
				for _, want := range []string{"organization_rulesets: read", "docs/runbooks/github-app-permissions.md"} {
					if !strings.Contains(line, want) {
						t.Errorf("enforce MC-D-010 line missing %q: %s", want, line)
					}
				}
			}
		}
		if !sawFinding {
			t.Errorf("enforce %v missing MC-D-010 finding:\n%s", scopeArgs, out)
		}
		if !strings.Contains(out, "- acme/app: unknown (doctor read token unavailable)") {
			t.Errorf("enforce %v target line wrong:\n%s", scopeArgs, out)
		}
	}
	s127AssertNoTokenLeak(t, rec, stdout.String(), stderr.String())
}

type s187WrapCounts struct {
	mu          sync.Mutex
	orgRoute    int
	detailHits  map[string]int
	listSummary int
}

func (c *s187WrapCounts) hitDetail(id string) {
	c.mu.Lock()
	c.detailHits[id]++
	c.mu.Unlock()
}

func (c *s187WrapCounts) detailCount(id string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.detailHits[id]
}

func (c *s187WrapCounts) orgRouteCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.orgRoute
}

func s187WrapRulesets(t *testing.T, env *ghfaketest.Env, injected []map[string]any, details map[string]string) (*httptest.Server, *s187WrapCounts) {
	t.Helper()
	inner := env.Fake.Handler()
	counts := &s187WrapCounts{detailHits: map[string]int{}}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v3/orgs/acme/rulesets") {
			counts.mu.Lock()
			counts.orgRoute++
			counts.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/app/rulesets" {
			rec := httptest.NewRecorder()
			inner.ServeHTTP(rec, r)
			var list []map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
				t.Errorf("decode repo ruleset list: %v", err)
			}
			list = append(list, injected...)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(list)
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v3/repos/acme/app/rulesets/") {
			id := strings.TrimPrefix(r.URL.Path, "/api/v3/repos/acme/app/rulesets/")
			injectedIDs := map[string]bool{}
			for _, rs := range injected {
				if raw, ok := rs["id"]; ok {
					injectedIDs[fmt.Sprint(raw)] = true
				}
			}
			if !injectedIDs[id] {
				inner.ServeHTTP(w, r)
				return
			}
			counts.hitDetail(id)
			if body, ok := details[id]; ok {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, body)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
			return
		}
		inner.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv, counts
}

func TestS18713_EnforceRepoScopeReadsOrgRulesetsThroughRepoRouteAndSkipsNonBranchTargets(t *testing.T) {
	env, app, rec, token := s127SetupCLI(t, "team", true)
	s187SeedHealthyMainRuleset(t, env, token, app.ID)

	code, out, errOut := s129Run(t, "--org", "acme", "--ruleset-scope", "repo", "acme/app")
	if code != 0 || errOut != "" || strings.Contains(out, "gh api --method") {
		t.Fatalf("baseline repo enforce = code %d stderr %q stdout %s", code, errOut, out)
	}

	orgBranchDetail := func(id int, name, sourceType, source string) string {
		return `{"id":` + strconv.Itoa(id) + `,"name":"` + name + `","target":"branch","source_type":"` + sourceType + `","source":"` + source + `","enforcement":"active","conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},"rules":[{"type":"deletion"}]}`
	}
	injected := []map[string]any{
		{"id": 901, "name": "org-selected", "target": "branch", "source_type": "Organization", "source": "acme", "enforcement": "active"},
		{"id": 902, "name": "org-prop", "target": "branch", "source_type": "Organization", "source": "acme", "enforcement": "active"},
		{"id": 903, "name": "org-repo-target", "target": "repository", "source_type": "Organization", "source": "acme", "enforcement": "active"},
		{"id": 904, "name": "push-null", "target": "push", "source_type": "Repository", "source": "acme/app", "enforcement": "active"},
		{"id": 905, "name": "enterprise-branch", "target": "branch", "source_type": "Enterprise", "source": "acme-ent", "enforcement": "active"},
	}
	details := map[string]string{
		"901": orgBranchDetail(901, "org-selected", "Organization", "acme"),
		"902": orgBranchDetail(902, "org-prop", "Organization", "acme"),
		"905": orgBranchDetail(905, "enterprise-branch", "Enterprise", "acme-ent"),
	}
	srv, counts := s187WrapRulesets(t, env, injected, details)
	t.Setenv("MC_GITHUB_API_URL", srv.URL+"/api/v3/")

	code, out, errOut = s129Run(t, "--org", "acme", "--ruleset-scope", "repo", "acme/app")
	if code != 0 || errOut != "" {
		t.Fatalf("repo enforce with unrelated rulesets = code %d stderr %q stdout %s", code, errOut, out)
	}
	if len(s129ParseCommands(t, out)) != 0 || strings.Contains(out, "gh api --method") {
		t.Errorf("unexpected commands:\n%s", out)
	}
	for _, finding := range []string{"[MC-D-012]", "[MC-E-", "[MC-D-010]"} {
		if strings.Contains(out, finding) {
			t.Errorf("unexpected finding %s:\n%s", finding, out)
		}
	}
	if !strings.Contains(out, "up to date") {
		t.Errorf("repo target not up to date:\n%s", out)
	}
	if counts.orgRouteCount() != 0 {
		t.Errorf("repo-scope enforce called the org ruleset route %d times, want 0", counts.orgRouteCount())
	}
	for _, id := range []string{"901", "902", "905"} {
		if counts.detailCount(id) == 0 {
			t.Errorf("repo route detail for org/enterprise ruleset %s was not read", id)
		}
	}
	for _, id := range []string{"903", "904"} {
		if counts.detailCount(id) != 0 {
			t.Errorf("non-branch target ruleset %s detail was fetched %d times, want 0", id, counts.detailCount(id))
		}
	}
	s127AssertNoTokenLeak(t, rec, out, errOut)

	// A branch-target org ruleset whose repo-route detail really cannot be
	// read still raises MC-D-012 and keeps the target unknown.
	readGapInjected := []map[string]any{
		{"id": 906, "name": "org-readgap", "target": "branch", "source_type": "Organization", "source": "acme", "enforcement": "active"},
	}
	gapSrv, gapCounts := s187WrapRulesets(t, env, readGapInjected, map[string]string{})
	t.Setenv("MC_GITHUB_API_URL", gapSrv.URL+"/api/v3/")
	code, out, errOut = s129Run(t, "--org", "acme", "--ruleset-scope", "repo", "acme/app")
	if code != 1 || errOut != "" {
		t.Fatalf("repo enforce with branch read gap = code %d stderr %q stdout %s", code, errOut, out)
	}
	if !strings.Contains(out, "[MC-D-012]") || !strings.Contains(out, "org-readgap") {
		t.Errorf("missing MC-D-012 naming unreadable branch ruleset:\n%s", out)
	}
	if gapCounts.detailCount("906") == 0 || gapCounts.orgRouteCount() != 0 {
		t.Errorf("read gap used wrong route: orgRoute=%d detail906=%d", gapCounts.orgRouteCount(), gapCounts.detailCount("906"))
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "- acme/app") && strings.Contains(line, "up to date") {
			t.Errorf("unknown target line also says up to date: %s", line)
		}
		if strings.HasPrefix(line, "gh api --method DELETE") {
			t.Errorf("unexpected injected command line:\n%s", out)
		}
	}
	s127AssertNoTokenLeak(t, rec, out, errOut)
}
