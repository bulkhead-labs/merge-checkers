package enforce_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	gogithub "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/enforce"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

func s187HTTP(t *testing.T, env *ghfaketest.Env, method, path, token string, body []byte) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, env.APIURL+strings.TrimPrefix(path, "/"), rd)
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

func TestS18710_EnforceUpgradeOrderAndBlocksSharedHeadBypass(t *testing.T) {
	env := ghfaketest.Start(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "app", true)
	base := env.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	workflow := map[string]any{".github/workflows/ci.yml": "name: evil\non: push\njobs: {}\n"}
	env.Push(t, "alice", "acme", "app", "feature-ab", workflow, "workflow")
	if out := env.PushExisting(t, "alice", "acme", "app", "feature-ab", "dev", false); out.Rejected || out.Err != nil {
		t.Fatalf("create dev at workflow commit: rejected=%v err=%v out=%s", out.Rejected, out.Err, out.Output)
	}
	head := env.Push(t, "alice", "acme", "app", "feature-ab", map[string]any{"docs/a.md": "a\n"}, "docs")
	prMain := env.CreatePR(t, "alice", "acme", "app", "held into main", "", "feature-ab", "main")
	prDev := env.CreatePR(t, "alice", "acme", "app", "approved into dev", "", "feature-ab", "dev")
	token := env.Token(t, "alice")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	inst := env.InstallApp(t, app, "acme", []string{"acme/app"}, nil)

	// Seed the old legacy ruleset requiring the plain merge-checkers check.
	legacyBody := map[string]any{
		"name": "merge-checkers", "target": "branch", "enforcement": "active",
		"bypass_actors": []any{},
		"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"~DEFAULT_BRANCH"}}},
		"rules": []any{
			map[string]any{"type": "deletion"},
			map[string]any{"type": "non_fast_forward"},
			map[string]any{"type": "required_status_checks", "parameters": map[string]any{
				"required_status_checks":               []any{map[string]any{"context": "merge-checkers", "integration_id": app.ID}},
				"strict_required_status_checks_policy": false,
			}},
		},
	}
	legacyJSON, _ := json.Marshal(legacyBody)
	status, data := s187HTTP(t, env, "POST", "/repos/acme/app/rulesets", token, legacyJSON)
	if status != http.StatusCreated {
		t.Fatalf("seed legacy ruleset = %d %s", status, data)
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(data, &created); err != nil || created.ID <= 0 {
		t.Fatalf("seed ruleset id: %v %s", err, data)
	}
	// Read repo rulesets with the doctor-style client for enforce facts.
	ghClient, err := gh.New(env.APIURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	ic, err := ghClient.InstallationClient(token)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rsList, _, err := ic.ListRepoRulesets(ctx, "acme", "app", true)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := enforce.Build(enforce.Request{
		Org: "acme", Scope: enforce.ScopeRepo, AppID: app.ID,
		Plan: enforce.PlanTeam, PlanKnown: true,
		ExplicitBranches: []string{"dev"},
		Repos: []enforce.RepoFacts{{
			Owner: "acme", Name: "app", DefaultBranch: "main", Private: true,
			RepoKnown: true, RulesetsKnown: true, Rulesets: rsList,
		}},
	})
	if err != nil {
		t.Fatalf("enforce.Build: %v", err)
	}
	// Safe upgrade order: per-branch POSTs first, legacy PUT last.
	if len(plan.Commands) != 3 {
		t.Fatalf("commands = %d, want 3: %+v", len(plan.Commands), plan.Commands)
	}
	for i, want := range []struct {
		method, name string
	}{
		{"POST", checkname.ContextFor("dev")},
		{"POST", checkname.ContextFor("main")},
		{"PUT", "merge-checkers"},
	} {
		cmd := plan.Commands[i]
		if cmd.Method != want.method || !strings.Contains(string(cmd.Body), `"name":"`+want.name+`"`) {
			t.Errorf("command[%d] = %s %s, want %s %s", i, cmd.Method, cmd.Body, want.method, want.name)
		}
	}
	if !strings.Contains(string(plan.Commands[2].Body), `"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}`) {
		t.Errorf("legacy update lost its ref conditions: %s", plan.Commands[2].Body)
	}
	for _, cmd := range plan.Commands {
		wantStatus := http.StatusOK
		if cmd.Method == "POST" {
			wantStatus = http.StatusCreated
		}
		status, data := s187HTTP(t, env, cmd.Method, cmd.Path, token, cmd.Body)
		if status != wantStatus {
			t.Fatalf("apply %s %s = %d %s, want %d", cmd.Method, cmd.Path, status, data, wantStatus)
		}
	}
	// Applied legacy ruleset no longer requires the plain check, keeps protection.
	status, data = s187HTTP(t, env, "GET", "/repos/acme/app/rulesets/"+itoa(created.ID), token, nil)
	if status != http.StatusOK {
		t.Fatalf("get legacy = %d %s", status, data)
	}
	if strings.Contains(string(data), `"context":"merge-checkers"`) || !strings.Contains(string(data), `"type":"deletion"`) || !strings.Contains(string(data), `"type":"non_fast_forward"`) {
		t.Errorf("legacy ruleset after upgrade = %s", data)
	}

	// Post the success check that an attacker's approved dev PR would post on
	// the shared head, then prove main still refuses to merge.
	perms := &gogithub.InstallationPermissions{Checks: gogithub.String("write")}
	tok := env.InstallationToken(t, app, inst.ID, &gogithub.InstallationTokenOptions{Permissions: perms})
	appClient := env.Client(t, tok.GetToken())
	statusStr, conclusionStr := "completed", "success"
	title, summary := "Approved", "dev check pass"
	if _, _, err := appClient.Checks.CreateCheckRun(ctx, "acme", "app", gogithub.CreateCheckRunOptions{
		Name: checkname.ContextFor("dev"), HeadSHA: head,
		Status: &statusStr, Conclusion: &conclusionStr,
		Output: &gogithub.CheckRunOutput{Title: &title, Summary: &summary},
	}); err != nil {
		t.Fatalf("post dev check run: %v", err)
	}
	if _, resp, err := env.Merge(t, "alice", "acme", "app", prMain, "merge"); err == nil || resp == nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("merge A after dev success = err %v resp %v, want 405", err, resp)
	}
	// dev merge uses its own check.
	if _, resp, err := env.Merge(t, "alice", "acme", "app", prDev, "merge"); err != nil || resp == nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("merge B into dev = err %v resp %v, want 200", err, resp)
	}
	if _, resp, err := env.Merge(t, "alice", "acme", "app", prMain, "merge"); err == nil || resp == nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("merge A after B merged = err %v resp %v, want 405", err, resp)
	}
	_ = base
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
