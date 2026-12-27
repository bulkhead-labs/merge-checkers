package doctor_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

func TestS18710_DoctorReportsOldPlainCheckAndMultiBranchRuleset(t *testing.T) {
	t.Run("old plain merge-checkers still required", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		body := map[string]any{
			"name": "merge-checkers", "target": "branch", "enforcement": "active",
			"bypass_actors": []any{},
			"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"refs/heads/main"}}},
			"rules": []any{
				map[string]any{"type": "deletion"},
				map[string]any{"type": "non_fast_forward"},
				map[string]any{"type": "required_status_checks", "parameters": map[string]any{
					"required_status_checks":               []any{map[string]any{"context": "merge-checkers", "integration_id": e.app.ID}},
					"strict_required_status_checks_policy": false,
				}},
			},
		}
		e.createRepoRuleset(t, body)
		rep, _, _ := runDoc(t, e.client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		if f := reportFinding(t, rep, "MC-D-013"); f.Status != doctor.StatusFinding || !strings.Contains(f.Evidence, "legacy plain") {
			t.Errorf("MC-D-013 = %+v, want finding for old plain check", f)
		}
		if f := reportFinding(t, rep, "MC-D-002"); f.Status != doctor.StatusFinding || !strings.Contains(f.Evidence, "merge-checkers/main") {
			t.Errorf("MC-D-002 = %+v, want finding for missing merge-checkers/main", f)
		}
		if f := reportFinding(t, rep, "MC-D-014"); f.Status != doctor.StatusOK {
			t.Errorf("MC-D-014 = %+v, want ok for exact single-branch plain ruleset", f)
		}
	})

	t.Run("ruleset covering multiple branches requiring one branch check", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		// dev and main both exist.
		e.env.Push(t, "alice", "acme", "app", "dev", map[string]any{"dev.txt": "dev\n"}, "dev")
		body := map[string]any{
			"name": "release-gate", "target": "branch", "enforcement": "active",
			"bypass_actors": []any{},
			"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"refs/heads/*"}}},
			"rules": []any{
				map[string]any{"type": "deletion"},
				map[string]any{"type": "non_fast_forward"},
				map[string]any{"type": "required_status_checks", "parameters": map[string]any{
					"required_status_checks":               []any{map[string]any{"context": "merge-checkers/main", "integration_id": e.app.ID}},
					"strict_required_status_checks_policy": false,
				}},
			},
		}
		e.createRepoRuleset(t, body)
		rep, _, _ := runDoc(t, e.client, e.tokens, e.repo, []string{"main", "dev"}, e.app.ID)
		saw := 0
		for _, f := range rep.Findings {
			if f.ID == "MC-D-014" && f.Status == doctor.StatusFinding {
				saw++
				if !strings.Contains(f.Evidence, "release-gate") || !strings.Contains(f.Evidence, "merge-checkers/main") {
					t.Errorf("MC-D-014 evidence = %q", f.Evidence)
				}
			}
		}
		if saw != 2 {
			t.Errorf("MC-D-014 findings = %d, want 2 (main and dev): %+v", saw, rep.Findings)
		}
		// dev's own check is missing and reported.
		var sawDevMissing bool
		for _, f := range rep.Findings {
			if f.ID == "MC-D-002" && f.Target == "acme/app@dev" && f.Status == doctor.StatusFinding && strings.Contains(f.Evidence, "merge-checkers/dev") {
				sawDevMissing = true
			}
		}
		if !sawDevMissing {
			t.Errorf("MC-D-002 missing for dev: %+v", rep.Findings)
		}
	})
}

func TestS18710_DoctorReadsRulesetDetailAndUnknownOnDetailFailure(t *testing.T) {
	e := newDoctorTestEnv(t, "team", true)
	e.createRepoRuleset(t, repoRulesetBody(e.app.ID, true, []any{}))
	rep, _, _ := runDoc(t, e.client, e.tokens, e.repo, []string{"main"}, e.app.ID)
	if f := reportFinding(t, rep, "MC-D-014"); f.Status != doctor.StatusOK {
		t.Fatalf("healthy detail MC-D-014 = %+v, want ok", f)
	}

	// List succeeds with summaries (ghfake list shape) but detail reads fail:
	// doctor must report unknown, never OK, for ruleset-derived probes.
	inner := e.env.Fake.Handler()
	wrapped := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v3/repos/acme/app/rulesets/") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
			return
		}
		inner.ServeHTTP(w, r)
	}))
	defer wrapped.Close()
	client, err := gh.New(wrapped.URL+"/api/v3/", nil)
	if err != nil {
		t.Fatal(err)
	}
	repUnknown, _, _ := runDoc(t, client, e.tokens, e.repo, []string{"main"}, e.app.ID)
	// Branch rules are still readable, so branch-rule-backed probes stay ok;
	// only probes that need the ruleset detail degrade to unknown.
	for _, id := range []string{"MC-D-001", "MC-D-002", "MC-D-003", "MC-D-005", "MC-D-013"} {
		if f := reportFinding(t, repUnknown, id); f.Status != doctor.StatusOK {
			t.Errorf("%s on detail failure = %+v, want ok from branch rules", id, f)
		}
	}
	for _, id := range []string{"MC-D-004", "MC-D-012", "MC-D-014"} {
		f := reportFinding(t, repUnknown, id)
		if f.Status != doctor.StatusUnknown || !strings.Contains(f.Evidence, "unreadable or incomplete") {
			t.Errorf("%s on detail failure = %+v, want scoped unknown with read gap", id, f)
		}
	}
}

func TestS18710_DoctorOrgRulesetReadViaRepoRouteAndPerProbeGaps(t *testing.T) {
	t.Run("org ruleset detail is read through the repo route even when org route is forbidden", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		orgBody := map[string]any{
			"name": "org-gate", "target": "branch", "enforcement": "active",
			"bypass_actors": []any{},
			"conditions": map[string]any{
				"ref_name":        map[string]any{"include": []string{"refs/heads/main"}},
				"repository_name": map[string]any{"include": []string{"~ALL"}},
			},
			"rules": []any{
				map[string]any{"type": "deletion"},
				map[string]any{"type": "non_fast_forward"},
				map[string]any{"type": "required_status_checks", "parameters": map[string]any{
					"required_status_checks":               []any{map[string]any{"context": "merge-checkers/main", "integration_id": e.app.ID}},
					"strict_required_status_checks_policy": false,
				}},
			},
		}
		e.createOrgRuleset(t, orgBody)
		inner := e.env.Fake.Handler()
		orgRouteHits := 0
		wrapped := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/v3/orgs/acme/rulesets") {
				orgRouteHits++
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
				return
			}
			inner.ServeHTTP(w, r)
		}))
		defer wrapped.Close()
		client, err := gh.New(wrapped.URL+"/api/v3/", nil)
		if err != nil {
			t.Fatal(err)
		}
		rep, _, _ := runDoc(t, client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		if orgRouteHits != 0 {
			t.Errorf("doctor called the org ruleset route %d times, want 0 (repo route)", orgRouteHits)
		}
		for _, id := range []string{"MC-D-001", "MC-D-002", "MC-D-003", "MC-D-005", "MC-D-013", "MC-D-014"} {
			if f := reportFinding(t, rep, id); f.Status != doctor.StatusOK {
				t.Errorf("%s with org route forbidden = %+v, want ok via repo route/branch rules", id, f)
			}
		}
		if f := reportFinding(t, rep, "MC-D-004"); f.Status != doctor.StatusUnknown {
			t.Errorf("MC-D-004 = %+v, want unknown hidden org bypass", f)
		}
		if f := reportFinding(t, rep, "MC-D-012"); f.Status != doctor.StatusUnknown || !strings.Contains(f.Evidence, "org-sourced") {
			t.Errorf("MC-D-012 = %+v, want unknown hidden org-sourced fields", f)
		}
	})

	t.Run("non-branch target rulesets are skipped and unmodelled gaps only affect ruleset probes", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		e.createRepoRuleset(t, repoRulesetBody(e.app.ID, true, []any{}))
		inner := e.env.Fake.Handler()
		repoTargetDetailHits := 0
		wrapped := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/app/rulesets" {
				rec := httptest.NewRecorder()
				inner.ServeHTTP(rec, r)
				var list []map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
					t.Errorf("decode list: %v", err)
				}
				list = append(list,
					map[string]any{"id": 900, "name": "repo-target", "target": "repository", "source_type": "Repository", "source": "acme/app", "enforcement": "active"},
					map[string]any{"id": 901, "name": "org-prop", "target": "branch", "source_type": "Organization", "source": "acme", "enforcement": "active"},
				)
				for k, v := range rec.Header() {
					w.Header()[k] = v
				}
				w.WriteHeader(rec.Code)
				_ = json.NewEncoder(w).Encode(list)
				return
			}
			if r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/app/rulesets/900" {
				repoTargetDetailHits++
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
				return
			}
			if r.Method == http.MethodGet && r.URL.Path == "/api/v3/repos/acme/app/rulesets/901" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":901,"name":"org-prop","target":"branch","source_type":"Organization","source":"acme","enforcement":"active","conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]},"repository_property":{"include":[{"name":"tier","property_values":["prod"]}]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"}]}`))
				return
			}
			inner.ServeHTTP(w, r)
		}))
		defer wrapped.Close()
		client, err := gh.New(wrapped.URL+"/api/v3/", nil)
		if err != nil {
			t.Fatal(err)
		}
		rep, _, _ := runDoc(t, client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		if repoTargetDetailHits != 0 {
			t.Errorf("repository target ruleset detail was fetched %d times, want 0", repoTargetDetailHits)
		}
		for _, id := range []string{"MC-D-001", "MC-D-002", "MC-D-003", "MC-D-005", "MC-D-013"} {
			if f := reportFinding(t, rep, id); f.Status != doctor.StatusOK {
				t.Errorf("%s with unmodelled org ruleset = %+v, want ok from branch rules", id, f)
			}
		}
		for _, id := range []string{"MC-D-004", "MC-D-012", "MC-D-014"} {
			f := reportFinding(t, rep, id)
			if f.Status != doctor.StatusUnknown || !strings.Contains(f.Evidence, "unreadable or incomplete") {
				t.Errorf("%s with unmodelled org ruleset = %+v, want scoped unknown gap", id, f)
			}
		}
	})

	t.Run("missing organization_rulesets read permission is an MC-D-010 finding", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		e.tokens.perms = map[string]string{
			"contents": "read", "pull_requests": "read", "members": "read",
			"administration": "read", "organization_administration": "read",
		}
		e.createRepoRuleset(t, repoRulesetBody(e.app.ID, true, []any{}))
		rep, _, _ := runDoc(t, e.client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		f := reportFinding(t, rep, "MC-D-010")
		if f.Status != doctor.StatusFinding || !strings.Contains(f.Evidence, "organization_rulesets") ||
			!strings.Contains(f.Evidence, "Rulesets") || !strings.Contains(f.Evidence, "docs/runbooks/github-app-permissions.md") {
			t.Errorf("MC-D-010 = %+v, want finding naming Rulesets (organization_rulesets) and the runbook", f)
		}
		var out strings.Builder
		if err := doctor.RenderAgent(&out, rep); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Organization permissions → Rulesets", "organization_rulesets: read", "docs/runbooks/github-app-permissions.md"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("MC-D-010 output missing %q: %s", want, out.String())
			}
		}
	})
}
