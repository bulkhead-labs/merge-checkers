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
	for i := range rsList {
		detail, _, err := ic.GetRepoRuleset(ctx, "acme", "app", rsList[i].ID, false)
		if err != nil {
			t.Fatalf("ruleset detail %d: %v", rsList[i].ID, err)
		}
		rsList[i] = detail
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

func s187FullLegacyRules(appID int64) []gh.Rule {
	dnf := false
	id := appID
	return []gh.Rule{
		{Type: "deletion", Raw: json.RawMessage(`{"type":"deletion"}`)},
		{Type: "non_fast_forward", Raw: json.RawMessage(`{"type":"non_fast_forward"}`)},
		{Type: "required_status_checks", RequiredChecks: &gh.RequiredStatusChecksParams{
			Strict:               false,
			DoNotEnforceOnCreate: &dnf,
			Checks:               []gh.RequiredStatusCheck{{Context: "merge-checkers", IntegrationID: &id}},
		}},
	}
}

func s187OrgLegacy(id int64, repos, refs []string, rules []gh.Rule) gh.Ruleset {
	empty := []gh.BypassActor{}
	return gh.Ruleset{
		ID: id, Name: "merge-checkers", Target: "branch", Enforcement: "active",
		SourceType: "Organization", Source: "acme", BypassActors: &empty,
		Conditions: gh.RulesetConditions{
			RefName:        &gh.RefNameCondition{Include: refs},
			RepositoryName: &gh.RepositoryNameCondition{Include: repos},
		},
		Rules: rules,
	}
}

func s187RepoLegacy(id int64, refs []string, rules []gh.Rule) gh.Ruleset {
	empty := []gh.BypassActor{}
	return gh.Ruleset{
		ID: id, Name: "merge-checkers", Target: "branch", Enforcement: "active",
		BypassActors: &empty,
		Conditions:   gh.RulesetConditions{RefName: &gh.RefNameCondition{Include: refs}},
		Rules:        rules,
	}
}

func s187Findings(plan enforce.Plan, id string) []enforce.Finding {
	var out []enforce.Finding
	for _, f := range plan.Findings {
		if f.ID == id {
			out = append(out, f)
		}
	}
	return out
}

func TestS18710_EnforceLegacyUpgradeNeverDropsUncoveredPlainCheck(t *testing.T) {
	const appID int64 = 555

	t.Run("single-repo run leaves other repo covered by legacy ruleset uncovered", func(t *testing.T) {
		existing := s187OrgLegacy(1, []string{"app", "web"}, []string{"~DEFAULT_BRANCH"}, s187FullLegacyRules(appID))
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			OrgRulesetsKnown: true, OrgRulesets: []gh.Ruleset{existing},
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 1 || plan.Commands[0].Method != "POST" {
			t.Fatalf("commands = %+v, want only the per-branch POST (no plain-dropping legacy PUT)", plan.Commands)
		}
		findings := s187Findings(plan, enforce.FindingLegacyUncovered)
		if len(findings) != 1 || !strings.Contains(findings[0].Evidence, "web@") {
			t.Fatalf("MC-E-003 findings = %+v, want uncovered web", findings)
		}
		if !plan.HasOpen() {
			t.Fatal("uncovered legacy upgrade must stay open")
		}
	})

	t.Run("read error on a repo covered by legacy keeps the plain check", func(t *testing.T) {
		existing := s187OrgLegacy(2, []string{"app", "web"}, []string{"~DEFAULT_BRANCH"}, s187FullLegacyRules(appID))
		web := repoFacts("web", "main", true)
		web.RulesetsKnown = false
		web.RulesetsErr = "read refused (HTTP 403)"
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			OrgRulesetsKnown: true, OrgRulesets: []gh.Ruleset{existing},
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true), web},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, cmd := range plan.Commands {
			if cmd.Method == "PUT" {
				t.Fatalf("legacy PUT emitted despite read error on covered repo: %+v", cmd)
			}
		}
		findings := s187Findings(plan, enforce.FindingLegacyUncovered)
		if len(findings) != 1 || !strings.Contains(findings[0].Evidence, "web@") {
			t.Fatalf("MC-E-003 findings = %+v, want uncovered web from read error", findings)
		}
	})

	t.Run("wildcard ref pattern like release glob keeps the plain check", func(t *testing.T) {
		existing := s187RepoLegacy(3, []string{"~DEFAULT_BRANCH", "refs/heads/release/*"}, s187FullLegacyRules(appID))
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeRepo, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true, existing)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 1 || plan.Commands[0].Method != "POST" {
			t.Fatalf("commands = %+v, want only per-branch main POST", plan.Commands)
		}
		findings := s187Findings(plan, enforce.FindingLegacyUncovered)
		if len(findings) != 1 || !strings.Contains(findings[0].Evidence, "refs/heads/release/*") {
			t.Fatalf("MC-E-003 findings = %+v, want release/* pattern", findings)
		}
	})

	t.Run("uncovered legacy ruleset with drift keeps the plain check in its PUT", func(t *testing.T) {
		id := appID
		rules := []gh.Rule{
			{Type: "deletion", Raw: json.RawMessage(`{"type":"deletion"}`)},
			{Type: "required_status_checks", RequiredChecks: &gh.RequiredStatusChecksParams{
				Strict:               false,
				DoNotEnforceOnCreate: cloneBoolPtr(false),
				Checks:               []gh.RequiredStatusCheck{{Context: "merge-checkers", IntegrationID: &id}},
			}},
		}
		existing := s187OrgLegacy(4, []string{"app", "web"}, []string{"~DEFAULT_BRANCH"}, rules)
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			OrgRulesetsKnown: true, OrgRulesets: []gh.Ruleset{existing},
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 2 || plan.Commands[0].Method != "POST" || plan.Commands[1].Method != "PUT" {
			t.Fatalf("commands = %+v, want per-branch POST then legacy PUT", plan.Commands)
		}
		legacyBody := string(plan.Commands[1].Body)
		if !strings.Contains(legacyBody, `"context":"merge-checkers"`) || !strings.Contains(legacyBody, `"type":"non_fast_forward"`) {
			t.Fatalf("uncovered legacy PUT must keep the plain check and add protection: %s", legacyBody)
		}
		if !strings.Contains(legacyBody, `"web"`) {
			t.Fatalf("legacy PUT must preserve its repository include: %s", legacyBody)
		}
		if len(s187Findings(plan, enforce.FindingLegacyUncovered)) != 1 {
			t.Fatalf("findings = %+v, want MC-E-003", plan.Findings)
		}
		notes := strings.Join(plan.Notes, "\n")
		if !strings.Contains(notes, "run them only after every per-branch ruleset POST/PUT command has succeeded") {
			t.Fatalf("notes = %q, want legacy PUT ordering warning", notes)
		}
	})

	t.Run("all legacy-covered repos and branches covered allows dropping the plain check", func(t *testing.T) {
		existing := s187OrgLegacy(5, []string{"app", "web"}, []string{"~DEFAULT_BRANCH"}, s187FullLegacyRules(appID))
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			OrgRulesetsKnown: true, OrgRulesets: []gh.Ruleset{existing},
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true), repoFacts("web", "main", true)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 2 || plan.Commands[0].Method != "POST" || plan.Commands[1].Method != "PUT" {
			t.Fatalf("commands = %+v, want POST main then legacy PUT", plan.Commands)
		}
		if strings.Contains(string(plan.Commands[1].Body), `"context":"merge-checkers"`) {
			t.Fatalf("covered legacy PUT still requires plain check: %s", plan.Commands[1].Body)
		}
		if got := s187Findings(plan, enforce.FindingLegacyUncovered); len(got) != 0 {
			t.Fatalf("unexpected MC-E-003 findings: %+v", got)
		}
	})

	t.Run("tilde ALL repository include keeps the plain check", func(t *testing.T) {
		existing := s187OrgLegacy(6, []string{"~ALL"}, []string{"~DEFAULT_BRANCH"}, s187FullLegacyRules(appID))
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			OrgRulesetsKnown: true, OrgRulesets: []gh.Ruleset{existing},
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true)},
		})
		if err != nil {
			t.Fatal(err)
		}
		findings := s187Findings(plan, enforce.FindingLegacyUncovered)
		if len(findings) != 1 || !strings.Contains(findings[0].Evidence, "~ALL") {
			t.Fatalf("MC-E-003 findings = %+v, want ~ALL pattern", findings)
		}
	})

	t.Run("invalid exact ref branch name keeps the plain check", func(t *testing.T) {
		existing := s187RepoLegacy(7, []string{"refs/heads/feature+x"}, s187FullLegacyRules(appID))
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeRepo, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true, existing)},
		})
		if err != nil {
			t.Fatal(err)
		}
		findings := s187Findings(plan, enforce.FindingLegacyUncovered)
		if len(findings) != 1 || !strings.Contains(findings[0].Evidence, "feature+x") {
			t.Fatalf("MC-E-003 findings = %+v, want feature+x pattern", findings)
		}
	})

	t.Run("summary-shaped legacy ruleset keeps plain check and prints no PUT", func(t *testing.T) {
		existing := gh.Ruleset{
			ID: 20, Name: "merge-checkers", Target: "branch", Enforcement: "active",
			SourceType: "Organization", Source: "acme",
			ConditionsAbsent: true, RulesAbsent: true,
		}
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			OrgRulesetsKnown: true, OrgRulesets: []gh.Ruleset{existing},
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true, existing)},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, cmd := range plan.Commands {
			if cmd.Method == "PUT" {
				t.Fatalf("legacy PUT emitted from summary-only ruleset: %+v", cmd)
			}
		}
		findings := s187Findings(plan, enforce.FindingLegacyUncovered)
		if len(findings) != 1 || !strings.Contains(findings[0].Evidence, "no PUT is printed") {
			t.Fatalf("MC-E-003 findings = %+v, want summary read gap", findings)
		}
	})

	t.Run("legacy ruleset missing repository_name or ref_name keeps plain check and prints no PUT", func(t *testing.T) {
		cases := []struct {
			name string
			rs   gh.Ruleset
		}{
			{
				name: "org missing repository_name",
				rs: gh.Ruleset{
					ID: 21, Name: "merge-checkers", Target: "branch", Enforcement: "active",
					SourceType: "Organization", Source: "acme",
					Conditions: gh.RulesetConditions{RefName: &gh.RefNameCondition{Include: []string{"~DEFAULT_BRANCH"}}},
					Rules:      s187FullLegacyRules(appID),
				},
			},
			{
				name: "org missing ref_name",
				rs: gh.Ruleset{
					ID: 22, Name: "merge-checkers", Target: "branch", Enforcement: "active",
					SourceType: "Organization", Source: "acme",
					Conditions: gh.RulesetConditions{RepositoryName: &gh.RepositoryNameCondition{Include: []string{"app"}}},
					Rules:      s187FullLegacyRules(appID),
				},
			},
			{
				name: "org repository_id unmodelled",
				rs: gh.Ruleset{
					ID: 23, Name: "merge-checkers", Target: "branch", Enforcement: "active",
					SourceType: "Organization", Source: "acme",
					Conditions:           gh.RulesetConditions{RefName: &gh.RefNameCondition{Include: []string{"~DEFAULT_BRANCH"}}},
					Rules:                s187FullLegacyRules(appID),
					UnmodelledConditions: []string{"repository_id"},
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				plan, err := enforce.Build(enforce.Request{
					Org: "acme", Scope: enforce.ScopeOrg, AppID: appID,
					Plan: enforce.PlanTeam, PlanKnown: true,
					OrgRulesetsKnown: true, OrgRulesets: []gh.Ruleset{tc.rs},
					Repos: []enforce.RepoFacts{repoFacts("app", "main", true)},
				})
				if err != nil {
					t.Fatal(err)
				}
				for _, cmd := range plan.Commands {
					if cmd.Method == "PUT" {
						t.Fatalf("legacy PUT emitted from partial/unmodelled ruleset: %+v", cmd)
					}
				}
				if len(s187Findings(plan, enforce.FindingLegacyUncovered)) != 1 {
					t.Fatalf("findings = %+v, want MC-E-003", plan.Findings)
				}
			})
		}
	})

	t.Run("existing branch ruleset summary or extra branch pattern prints no PUT", func(t *testing.T) {
		cases := []struct {
			name string
			rs   gh.Ruleset
		}{
			{
				name: "summary only",
				rs: gh.Ruleset{
					ID: 30, Name: "merge-checkers/main", Target: "branch", Enforcement: "active",
					ConditionsAbsent: true, RulesAbsent: true, ReadGap: "detail read failed (HTTP 403)",
				},
			},
			{
				name: "extra branch pattern",
				rs: gh.Ruleset{
					ID: 31, Name: "merge-checkers/main", Target: "branch", Enforcement: "active",
					Conditions: gh.RulesetConditions{RefName: &gh.RefNameCondition{Include: []string{"refs/heads/main", "refs/heads/release/*"}}},
					Rules:      s187FullLegacyRules(appID),
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				plan, err := enforce.Build(enforce.Request{
					Org: "acme", Scope: enforce.ScopeRepo, AppID: appID,
					Plan: enforce.PlanTeam, PlanKnown: true,
					Repos: []enforce.RepoFacts{repoFacts("app", "main", true, tc.rs)},
				})
				if err != nil {
					t.Fatal(err)
				}
				for _, cmd := range plan.Commands {
					if cmd.Method == "PUT" {
						t.Fatalf("PUT emitted for unsafe existing branch ruleset: %+v", cmd)
					}
				}
				if len(plan.Commands) != 0 {
					t.Fatalf("commands = %+v, want none", plan.Commands)
				}
				if len(s187Findings(plan, enforce.FindingRulesetUpdating)) != 1 {
					t.Fatalf("findings = %+v, want MC-E-002", plan.Findings)
				}
				if !plan.HasOpen() {
					t.Fatal("unsafe existing branch ruleset must stay open")
				}
			})
		}
	})

	t.Run("long branch in an unrelated ruleset is skipped and reported", func(t *testing.T) {
		long := strings.Repeat("a", 90)
		if checkname.ContextFor(long) != "" {
			t.Fatal("test branch is not over the check-name limit")
		}
		other := gh.Ruleset{
			ID: 8, Name: "unrelated", Target: "branch", Enforcement: "active",
			Conditions: gh.RulesetConditions{RefName: &gh.RefNameCondition{Include: []string{"refs/heads/" + long}}},
		}
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeRepo, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true, other)},
		})
		if err != nil {
			t.Fatalf("unrelated long branch aborted the run: %v", err)
		}
		if len(plan.Commands) != 1 || plan.Commands[0].Method != "POST" || !strings.Contains(string(plan.Commands[0].Body), `"name":"merge-checkers/main"`) {
			t.Fatalf("commands = %+v, want main POST", plan.Commands)
		}
		findings := s187Findings(plan, enforce.FindingBranchUnencodable)
		if len(findings) != 1 || !strings.Contains(findings[0].Evidence, long) {
			t.Fatalf("MC-E-004 findings = %+v, want long branch reported", findings)
		}
	})
}

func s187UpgradedLegacy(id int64, refs []string) gh.Ruleset {
	return gh.Ruleset{
		ID: id, Name: "merge-checkers", Target: "branch", Enforcement: "active",
		BypassActors: &[]gh.BypassActor{},
		Conditions:   gh.RulesetConditions{RefName: &gh.RefNameCondition{Include: refs}},
		Rules: []gh.Rule{
			{Type: "deletion", Raw: json.RawMessage(`{"type":"deletion"}`)},
			{Type: "non_fast_forward", Raw: json.RawMessage(`{"type":"non_fast_forward"}`)},
		},
	}
}

func s187HealthyBranchRuleset(id int64, branch string, appID int64) gh.Ruleset {
	dnf := false
	idp := appID
	return gh.Ruleset{
		ID: id, Name: checkname.ContextFor(branch), Target: "branch", Enforcement: "active",
		BypassActors: &[]gh.BypassActor{},
		Conditions: gh.RulesetConditions{
			RefName:        &gh.RefNameCondition{Include: []string{"refs/heads/" + branch}},
			RepositoryName: &gh.RepositoryNameCondition{Include: []string{"app"}},
		},
		Rules: []gh.Rule{
			{Type: "deletion", Raw: json.RawMessage(`{"type":"deletion"}`)},
			{Type: "non_fast_forward", Raw: json.RawMessage(`{"type":"non_fast_forward"}`)},
			{Type: "required_status_checks", RequiredChecks: &gh.RequiredStatusChecksParams{
				Strict:               false,
				DoNotEnforceOnCreate: &dnf,
				Checks:               []gh.RequiredStatusCheck{{Context: checkname.ContextFor(branch), IntegrationID: &idp}},
			}},
		},
	}
}

func TestS18710_EnforceAlreadyUpgradedLegacyIsClean(t *testing.T) {
	const appID int64 = 556
	t.Run("repo scope", func(t *testing.T) {
		legacy := s187UpgradedLegacy(10, []string{"~DEFAULT_BRANCH"})
		branch := s187HealthyBranchRuleset(11, "main", appID)
		branch.Conditions.RepositoryName = nil
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeRepo, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true, legacy, branch)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 0 || len(plan.Findings) != 0 || plan.HasOpen() {
			t.Fatalf("fully upgraded legacy must be clean: commands=%+v findings=%+v", plan.Commands, plan.Findings)
		}
		if len(plan.Targets) != 1 || plan.Targets[0].State != enforce.StateUpToDate {
			t.Errorf("targets = %+v, want up-to-date", plan.Targets)
		}
	})
	t.Run("org scope", func(t *testing.T) {
		legacy := s187UpgradedLegacy(12, []string{"~DEFAULT_BRANCH"})
		legacy.SourceType = "Organization"
		legacy.Source = "acme"
		legacy.Conditions.RepositoryName = &gh.RepositoryNameCondition{Include: []string{"app"}}
		emptyBypass := []gh.BypassActor{}
		legacy.BypassActors = &emptyBypass // readable empty bypass
		branch := s187HealthyBranchRuleset(13, "main", appID)
		branch.SourceType = "Organization"
		branch.Source = "acme"
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			OrgRulesetsKnown: true, OrgRulesets: []gh.Ruleset{legacy, branch},
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true, branch)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 0 || len(plan.Findings) != 0 || plan.HasOpen() {
			t.Fatalf("fully upgraded org legacy must be clean: commands=%+v findings=%+v", plan.Commands, plan.Findings)
		}
		if len(plan.Targets) != 1 || plan.Targets[0].State != enforce.StateUpToDate {
			t.Errorf("targets = %+v, want up-to-date", plan.Targets)
		}
	})
	t.Run("already upgraded legacy with drift still reports update but no MC-E-003", func(t *testing.T) {
		legacy := s187UpgradedLegacy(14, []string{"~DEFAULT_BRANCH"})
		legacy.Rules = []gh.Rule{{Type: "deletion", Raw: json.RawMessage(`{"type":"deletion"}`)}}
		branch := s187HealthyBranchRuleset(15, "main", appID)
		branch.Conditions.RepositoryName = nil
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeRepo, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true, legacy, branch)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 1 || plan.Commands[0].Method != "PUT" {
			t.Fatalf("commands = %+v, want legacy PUT", plan.Commands)
		}
		if got := s187Findings(plan, enforce.FindingLegacyUncovered); len(got) != 0 {
			t.Errorf("unexpected MC-E-003 for already upgraded legacy: %+v", got)
		}
	})
	t.Run("read gap on any named ruleset raises MC-D-012 even when default branch is healthy", func(t *testing.T) {
		main := s187HealthyBranchRuleset(20, "main", appID)
		main.Conditions.RepositoryName = nil
		missingDetail := gh.Ruleset{
			ID: 21, Name: checkname.ContextFor("release"), Target: "branch", Enforcement: "active",
			ReadGap: "detail read failed (HTTP 403)",
		}
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeRepo, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true, main, missingDetail)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 0 {
			t.Fatalf("commands = %+v, want none", plan.Commands)
		}
		findings := s187Findings(plan, enforce.FindingReadGap)
		if len(findings) != 1 || !strings.Contains(findings[0].Evidence, "detail read failed") || !strings.Contains(findings[0].Evidence, checkname.ContextFor("release")) {
			t.Fatalf("MC-D-012 findings = %+v, want read gap naming merge-checkers/release", findings)
		}
		if !plan.HasOpen() {
			t.Fatal("read gap must keep the plan open")
		}
		if len(plan.Targets) != 1 || plan.Targets[0].State != enforce.StateUnknown {
			t.Errorf("targets = %+v, want unknown read gap", plan.Targets)
		}
	})
}

func TestS18713_EnforceSkipsNonBranchTargetsAndQuotesRulesetNames(t *testing.T) {
	const appID int64 = 557
	pushTarget := func() gh.Ruleset {
		return gh.Ruleset{
			ID: 300, Name: "push-null", Target: "push", Enforcement: "active",
			ConditionsAbsent: true, RulesAbsent: true,
		}
	}
	repoTarget := func() gh.Ruleset {
		return gh.Ruleset{
			ID: 301, Name: "repo-target", Target: "repository", Enforcement: "active",
			ConditionsAbsent: true, RulesAbsent: true,
		}
	}
	tagTarget := func() gh.Ruleset {
		return gh.Ruleset{
			ID: 302, Name: "tag-target", Target: "tag", Enforcement: "active",
			ConditionsAbsent: true, RulesAbsent: true,
		}
	}

	t.Run("repo scope skips non-branch targets and stays clean", func(t *testing.T) {
		main := s187HealthyBranchRuleset(310, "main", appID)
		main.Conditions.RepositoryName = nil
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeRepo, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true, main, pushTarget(), repoTarget(), tagTarget())},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 0 || len(plan.Findings) != 0 || plan.HasOpen() {
			t.Fatalf("non-branch targets must not open repo-scope plan: commands=%+v findings=%+v", plan.Commands, plan.Findings)
		}
		if len(plan.Targets) != 1 || plan.Targets[0].State != enforce.StateUpToDate {
			t.Errorf("targets = %+v, want up-to-date", plan.Targets)
		}
	})

	t.Run("org scope skips non-branch targets and stays clean", func(t *testing.T) {
		main := s187HealthyBranchRuleset(320, "main", appID)
		main.SourceType = "Organization"
		main.Source = "acme"
		pushOrg := pushTarget()
		pushOrg.SourceType = "Organization"
		pushOrg.Source = "acme"
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			OrgRulesetsKnown: true, OrgRulesets: []gh.Ruleset{main, pushOrg, repoTarget()},
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true, main, pushTarget(), tagTarget())},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 0 || len(plan.Findings) != 0 || plan.HasOpen() {
			t.Fatalf("non-branch targets must not open org-scope plan: commands=%+v findings=%+v", plan.Commands, plan.Findings)
		}
		if len(plan.Targets) != 1 || plan.Targets[0].State != enforce.StateUpToDate {
			t.Errorf("targets = %+v, want up-to-date", plan.Targets)
		}
	})

	t.Run("newline in ruleset name is quoted and cannot inject a fake command", func(t *testing.T) {
		main := s187HealthyBranchRuleset(330, "main", appID)
		main.Conditions.RepositoryName = nil
		evil := gh.Ruleset{
			ID: 99, Name: "bad\ngh api --method DELETE '/repos/acme/app/rulesets/1'",
			Target: "branch", Enforcement: "active",
			ReadGap: "detail read failed (HTTP 403)",
		}
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeRepo, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true, main, evil)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 0 {
			t.Fatalf("commands = %+v, want none", plan.Commands)
		}
		if findings := s187Findings(plan, enforce.FindingReadGap); len(findings) != 1 {
			t.Fatalf("MC-D-012 findings = %+v, want 1", findings)
		}
		var out strings.Builder
		if err := enforce.Render(&out, plan); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		if !strings.Contains(text, `\ngh api --method DELETE`) {
			t.Errorf("ruleset name was not %%-quoted with an escaped newline:\n%s", text)
		}
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, "gh api --method DELETE") {
				t.Fatalf("ruleset name injected a fake command line:\n%s", text)
			}
		}
	})

	t.Run("read gap target detail does not also say up to date", func(t *testing.T) {
		main := s187HealthyBranchRuleset(340, "main", appID)
		main.Conditions.RepositoryName = nil
		missing := gh.Ruleset{
			ID: 341, Name: checkname.ContextFor("release"), Target: "branch", Enforcement: "active",
			ReadGap: "detail read failed (HTTP 403)",
		}
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeRepo, AppID: appID,
			Plan: enforce.PlanTeam, PlanKnown: true,
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true, main, missing)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Targets) != 1 || plan.Targets[0].State != enforce.StateUnknown {
			t.Fatalf("targets = %+v, want unknown", plan.Targets)
		}
		if strings.Contains(plan.Targets[0].Detail, "up to date") {
			t.Errorf("unknown target detail also says up to date: %q", plan.Targets[0].Detail)
		}
	})
}

func cloneBoolPtr(v bool) *bool { return &v }
