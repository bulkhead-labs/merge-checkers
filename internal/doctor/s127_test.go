package doctor_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
)

func doctorAppSigner(t *testing.T, app *ghfaketest.App) appkey.JWTSigner {
	t.Helper()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(app.PrivateKey)})
	s, err := appkey.FromPEM(pemBytes)
	if err != nil {
		t.Fatalf("appkey.FromPEM: %v", err)
	}
	return s
}

type ghfakeDoctorTokens struct {
	t      *testing.T
	env    *ghfaketest.Env
	app    *ghfaketest.App
	tokens []string
	perms  map[string]string
}

var doctorTokenPerms = map[string]string{
	"contents":                    "read",
	"pull_requests":               "read",
	"members":                     "read",
	"administration":              "read",
	"organization_administration": "read",
	"organization_rulesets":       "read",
}

func (g *ghfakeDoctorTokens) MintDoctorToken(ctx context.Context, repo string) (doctor.Token, error) {
	client, err := gh.New(g.env.APIURL, nil)
	if err != nil {
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenUnavailable}
	}
	appClient, err := client.NewAppClient(doctorAppSigner(g.t, g.app), strconv.FormatInt(g.app.ID, 10))
	if err != nil {
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenUnavailable}
	}
	owner, name, _ := strings.Cut(repo, "/")
	inst, err := appClient.RepoInstallation(ctx, owner, name)
	if err != nil {
		if gh.IsNotFound(err) {
			return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenNotFound}
		}
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenUnavailable}
	}
	perms := g.perms
	if perms == nil {
		perms = doctorTokenPerms
	}
	tok, err := appClient.CreateInstallationToken(ctx, inst.GetID(), perms, []string{name})
	if err != nil {
		if gh.IsNotFound(err) {
			return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenRefused, Detail: "not installed"}
		}
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenRefused, Detail: "refused"}
	}
	g.tokens = append(g.tokens, tok.GetToken())
	return doctor.Token{Value: tok.GetToken(), Permissions: tok.GetPermissions(), Repository: repo}, nil
}

type doctorTestEnv struct {
	env       *ghfaketest.Env
	app       *ghfaketest.App
	inst      *ghfake.Installation
	tokens    *ghfakeDoctorTokens
	userToken string
	client    *gh.Client
	repo      string
}

func newDoctorTestEnv(t *testing.T, plan string, private bool) *doctorTestEnv {
	t.Helper()
	env := ghfaketest.Start(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "app", private)
	env.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	inst := env.InstallApp(t, app, "acme", nil, nil)
	if plan != "" && plan != "team" {
		if err := env.Fake.SetOrgPlan("acme", plan); err != nil {
			t.Fatal(err)
		}
	}
	client, err := gh.New(env.APIURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &doctorTestEnv{
		env: env, app: app, inst: inst,
		tokens:    &ghfakeDoctorTokens{t: t, env: env, app: app},
		userToken: env.Token(t, "alice"),
		client:    client,
		repo:      "acme/app",
	}
}

func (e *doctorTestEnv) api(t *testing.T, method, path, token string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, e.env.APIURL+strings.TrimPrefix(path, "/"), rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func repoRulesetBody(appID int64, pinned bool, bypass []any) map[string]any {
	check := map[string]any{"context": "merge-checkers/main"}
	if pinned {
		check["integration_id"] = appID
	}
	return map[string]any{
		"name": "merge-checkers/main", "target": "branch", "enforcement": "active",
		"bypass_actors": bypass,
		"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"refs/heads/main"}}},
		"rules": []any{
			map[string]any{"type": "deletion"},
			map[string]any{"type": "non_fast_forward"},
			map[string]any{"type": "required_status_checks", "parameters": map[string]any{
				"required_status_checks":               []any{check},
				"strict_required_status_checks_policy": false,
			}},
		},
	}
}

func (e *doctorTestEnv) createRepoRuleset(t *testing.T, body map[string]any) int64 {
	t.Helper()
	status, data := e.api(t, "POST", "/repos/acme/app/rulesets", e.userToken, body)
	if status != http.StatusCreated {
		t.Fatalf("create repo ruleset: %d %s", status, data)
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.ID <= 0 {
		t.Fatalf("ruleset id decode: %v %s", err, data)
	}
	return out.ID
}

func (e *doctorTestEnv) updateRepoRuleset(t *testing.T, id int64, body map[string]any) {
	t.Helper()
	status, data := e.api(t, "PUT", fmt.Sprintf("/repos/acme/app/rulesets/%d", id), e.userToken, body)
	if status != http.StatusOK {
		t.Fatalf("update repo ruleset: %d %s", status, data)
	}
}

func (e *doctorTestEnv) createOrgRuleset(t *testing.T, body map[string]any) int64 {
	t.Helper()
	status, data := e.api(t, "POST", "/orgs/acme/rulesets", e.userToken, body)
	if status != http.StatusCreated {
		t.Fatalf("create org ruleset: %d %s", status, data)
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.ID <= 0 {
		t.Fatalf("org ruleset id decode: %v %s", err, data)
	}
	return out.ID
}

func runDoc(t *testing.T, client *gh.Client, tokens doctor.TokenSource, repo string, branches []string, appID int64) (doctor.Report, string, string) {
	t.Helper()
	rep, err := doctor.Run(context.Background(), doctor.Request{
		Org: "acme", Repo: repo, Branches: branches, AppID: appID,
		Client: client, Tokens: tokens,
	})
	if err != nil {
		t.Fatalf("doctor.Run: %v", err)
	}
	var js, md bytes.Buffer
	if err := doctor.WriteJSON(&js, rep); err != nil {
		t.Fatal(err)
	}
	if err := doctor.RenderMarkdown(&md, rep); err != nil {
		t.Fatal(err)
	}
	return rep, js.String(), md.String()
}

func reportFinding(t *testing.T, rep doctor.Report, id string) doctor.ReportFinding {
	t.Helper()
	for _, f := range rep.Findings {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("finding %s missing from %+v", id, rep.Findings)
	return doctor.ReportFinding{}
}

func assertNoTokenLeak(t *testing.T, tokens *ghfakeDoctorTokens, outputs ...string) {
	t.Helper()
	for _, tok := range tokens.tokens {
		for _, out := range outputs {
			if strings.Contains(out, tok) {
				t.Errorf("doctor output leaked a token: %s", out)
			}
		}
	}
}

func TestS_127_1_DoctorReportProbes(t *testing.T) {
	t.Run("healthy pinned deterministic json and markdown", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		e.createRepoRuleset(t, repoRulesetBody(e.app.ID, true, []any{}))
		rep, js, md := runDoc(t, e.client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		if rep.Schema != doctor.ReportSchema {
			t.Errorf("schema = %q", rep.Schema)
		}
		if len(rep.Findings) != 10 {
			t.Fatalf("findings = %d: %+v", len(rep.Findings), rep.Findings)
		}
		if rep.HasNonOK() {
			t.Errorf("healthy report has non-ok findings: %+v", rep.Findings)
		}
		wantIDs := []string{"MC-D-001", "MC-D-002", "MC-D-003", "MC-D-004", "MC-D-005", "MC-D-010", "MC-D-011", "MC-D-012", "MC-D-013", "MC-D-014"}
		for i, id := range wantIDs {
			if rep.Findings[i].ID != id {
				t.Errorf("finding[%d] id = %q, want %q", i, rep.Findings[i].ID, id)
			}
		}
		for _, f := range rep.Findings {
			if f.ID == "MC-D-004" || f.ID == "MC-D-011" {
				if f.PersonOnly {
					t.Errorf("ok finding %s has person_only=true", f.ID)
				}
			}
		}
		// Determinism: same inputs produce identical JSON and Markdown.
		_, js2, md2 := runDoc(t, e.client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		if js != js2 || md != md2 {
			t.Errorf("report is not deterministic:\n%s\n%s", js, js2)
		}
		if !strings.Contains(js, `"schema":"mc-doctor-report-v1"`) || !strings.Contains(js, `"person_only":false`) {
			t.Errorf("json fields = %s", js)
		}
		if !strings.Contains(md, "# Merge Checkers doctor report") || !strings.Contains(md, "MC-D-001") || !strings.Contains(md, "Summary: 10 ok, 0 finding, 0 unknown") {
			t.Errorf("markdown = %s", md)
		}
		assertNoTokenLeak(t, e.tokens, js, md, js2, md2)
	})

	t.Run("unpinned required check is a finding", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		id := e.createRepoRuleset(t, repoRulesetBody(e.app.ID, true, []any{}))
		e.updateRepoRuleset(t, id, repoRulesetBody(e.app.ID, false, []any{}))
		rep, _, _ := runDoc(t, e.client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		if f := reportFinding(t, rep, "MC-D-002"); f.Status != doctor.StatusOK {
			t.Errorf("MC-D-002 = %+v, want ok", f)
		}
		if f := reportFinding(t, rep, "MC-D-003"); f.Status != doctor.StatusFinding || !strings.Contains(f.Evidence, "not pinned") {
			t.Errorf("MC-D-003 = %+v, want finding", f)
		}
		if !strings.Contains(reportFinding(t, rep, "MC-D-003").Fix, "mc enforce") {
			t.Errorf("MC-D-003 fix missing mc enforce: %+v", reportFinding(t, rep, "MC-D-003"))
		}
	})

	t.Run("bypass actor is a person-only finding", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		id := e.createRepoRuleset(t, repoRulesetBody(e.app.ID, true, []any{}))
		bypass := []any{map[string]any{"actor_type": "OrganizationAdmin", "bypass_mode": "always"}}
		e.updateRepoRuleset(t, id, repoRulesetBody(e.app.ID, true, bypass))
		rep, js, md := runDoc(t, e.client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		f := reportFinding(t, rep, "MC-D-004")
		if f.Status != doctor.StatusFinding || !f.PersonOnly || !strings.Contains(f.Evidence, "bypass list is not empty") {
			t.Errorf("MC-D-004 = %+v, want person-only finding", f)
		}
		if reportFinding(t, rep, "MC-D-003").Status != doctor.StatusOK {
			t.Errorf("MC-D-003 should stay ok: %+v", reportFinding(t, rep, "MC-D-003"))
		}
		assertNoTokenLeak(t, e.tokens, js, md)
	})

	t.Run("missing app installation is MC-D-010 finding and no false ok", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		rep, _, _ := runDoc(t, e.client, e.tokens, "acme/missing", []string{"main"}, e.app.ID)
		f := reportFinding(t, rep, "MC-D-010")
		if f.Status != doctor.StatusFinding || !strings.Contains(f.Evidence, "not installed") {
			t.Errorf("MC-D-010 = %+v", f)
		}
		for _, id := range []string{"MC-D-001", "MC-D-002", "MC-D-003", "MC-D-004", "MC-D-005", "MC-D-011", "MC-D-012", "MC-D-013", "MC-D-014"} {
			if got := reportFinding(t, rep, id); got.Status != doctor.StatusUnknown {
				t.Errorf("%s = %+v, want unknown", id, got)
			}
		}
	})

	t.Run("suspended app installation is MC-D-010 finding and no false ok", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		e.createRepoRuleset(t, repoRulesetBody(e.app.ID, true, []any{}))
		if err := e.env.Fake.SuspendInstallation(e.inst.ID); err != nil {
			t.Fatal(err)
		}
		rep, _, _ := runDoc(t, e.client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		f := reportFinding(t, rep, "MC-D-010")
		if f.Status != doctor.StatusFinding || !strings.Contains(f.Evidence, "suspended") {
			t.Errorf("MC-D-010 = %+v", f)
		}
		for _, id := range []string{"MC-D-001", "MC-D-002", "MC-D-003", "MC-D-004", "MC-D-005", "MC-D-011", "MC-D-012", "MC-D-013", "MC-D-014"} {
			if got := reportFinding(t, rep, id); got.Status == doctor.StatusOK {
				t.Errorf("%s = ok after suspended installation: %+v", id, got)
			}
		}
	})

	t.Run("403 read gap reports unknown never ok", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		e.createRepoRuleset(t, repoRulesetBody(e.app.ID, true, []any{}))
		inner := e.env.Fake.Handler()
		wrapped := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/v3/repos/acme/app/rulesets") ||
				strings.Contains(r.URL.Path, "/rules/branches/") {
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
		rep, js, md := runDoc(t, client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		for _, id := range []string{"MC-D-001", "MC-D-002", "MC-D-003", "MC-D-004", "MC-D-005", "MC-D-012", "MC-D-013", "MC-D-014"} {
			f := reportFinding(t, rep, id)
			if f.Status != doctor.StatusUnknown {
				t.Errorf("%s = %+v, want unknown on 403", id, f)
			}
			if f.Status == doctor.StatusOK {
				t.Errorf("%s falsely ok", id)
			}
		}
		if f := reportFinding(t, rep, "MC-D-010"); f.Status != doctor.StatusOK {
			t.Errorf("MC-D-010 = %+v, want ok", f)
		}
		if f := reportFinding(t, rep, "MC-D-011"); f.Status != doctor.StatusOK {
			t.Errorf("MC-D-011 = %+v, want ok", f)
		}
		assertNoTokenLeak(t, e.tokens, js, md)
	})
}

func TestS_127_2_DoctorPlanScopeAndOrgReadGaps(t *testing.T) {
	t.Run("org-sourced ruleset is protection ok but bypass and scope unknown under read token", func(t *testing.T) {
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
		rep, _, _ := runDoc(t, e.client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		for _, id := range []string{"MC-D-001", "MC-D-002", "MC-D-003", "MC-D-005", "MC-D-010", "MC-D-011"} {
			if f := reportFinding(t, rep, id); f.Status != doctor.StatusOK {
				t.Errorf("%s = %+v, want ok", id, f)
			}
		}
		f4 := reportFinding(t, rep, "MC-D-004")
		if f4.Status != doctor.StatusUnknown || !strings.Contains(f4.Evidence, "org-sourced") {
			t.Errorf("MC-D-004 = %+v, want unknown for org-sourced bypass actors", f4)
		}
		f12 := reportFinding(t, rep, "MC-D-012")
		if f12.Status != doctor.StatusUnknown || !strings.Contains(f12.Evidence, "org-sourced") || !strings.Contains(f12.Evidence, "org plan team") {
			t.Errorf("MC-D-012 = %+v, want unknown org-sourced scope", f12)
		}
	})

	t.Run("free plan public repo is gatable", func(t *testing.T) {
		e := newDoctorTestEnv(t, "free", false)
		e.createRepoRuleset(t, repoRulesetBody(e.app.ID, true, []any{}))
		rep, _, _ := runDoc(t, e.client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		if rep.HasNonOK() {
			t.Errorf("free public report has non-ok: %+v", rep.Findings)
		}
		f11 := reportFinding(t, rep, "MC-D-011")
		if f11.Status != doctor.StatusOK || !strings.Contains(f11.Evidence, "org plan free, repository public") || f11.PersonOnly {
			t.Errorf("MC-D-011 = %+v", f11)
		}
		if f12 := reportFinding(t, rep, "MC-D-012"); f12.Status != doctor.StatusOK {
			t.Errorf("MC-D-012 = %+v, want ok", f12)
		}
	})

	t.Run("free plan private repo is person-only finding and others unknown", func(t *testing.T) {
		e := newDoctorTestEnv(t, "free", true)
		rep, js, md := runDoc(t, e.client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		f11 := reportFinding(t, rep, "MC-D-011")
		if f11.Status != doctor.StatusFinding || !f11.PersonOnly || !strings.Contains(f11.Evidence, "org plan free and repository is private") {
			t.Errorf("MC-D-011 = %+v, want person-only finding", f11)
		}
		if !strings.Contains(f11.Fix, "Upgrade to Team") {
			t.Errorf("MC-D-011 fix = %q", f11.Fix)
		}
		for _, id := range []string{"MC-D-001", "MC-D-002", "MC-D-003", "MC-D-004", "MC-D-005", "MC-D-012", "MC-D-013", "MC-D-014"} {
			if f := reportFinding(t, rep, id); f.Status != doctor.StatusUnknown {
				t.Errorf("%s = %+v, want unknown on private Free repo", id, f)
			}
		}
		if f := reportFinding(t, rep, "MC-D-010"); f.Status != doctor.StatusOK {
			t.Errorf("MC-D-010 = %+v, want ok", f)
		}
		assertNoTokenLeak(t, e.tokens, js, md)
	})

	t.Run("unknown app id makes pinned probe unknown", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		e.createRepoRuleset(t, repoRulesetBody(e.app.ID, true, []any{}))
		rep, _, _ := runDoc(t, e.client, e.tokens, e.repo, []string{"main"}, 0)
		if f := reportFinding(t, rep, "MC-D-003"); f.Status != doctor.StatusUnknown || !strings.Contains(f.Evidence, "MC_GITHUB_APP_ID") {
			t.Errorf("MC-D-003 = %+v, want unknown with app id missing", f)
		}
	})
}
