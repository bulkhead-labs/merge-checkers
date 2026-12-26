package enforce_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/enforce"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

func repoFacts(name, branch string, private bool, rulesets ...gh.Ruleset) enforce.RepoFacts {
	return enforce.RepoFacts{
		Owner:         "acme",
		Name:          name,
		DefaultBranch: branch,
		Private:       private,
		RepoKnown:     true,
		RulesetsKnown: true,
		Rulesets:      rulesets,
	}
}

func bodyOf(t *testing.T, plan enforce.Plan) map[string]any {
	t.Helper()
	if len(plan.Commands) != 1 {
		t.Fatalf("commands = %d, want 1", len(plan.Commands))
	}
	var out map[string]any
	if err := json.Unmarshal(plan.Commands[0].Body, &out); err != nil {
		t.Fatalf("command body JSON: %v\n%s", err, plan.Commands[0].Body)
	}
	return out
}

func TestS_127_3_PlannerExactOrgAndRepoCommands(t *testing.T) {
	t.Run("org Team emits exact POST with pinned app and empty bypass", func(t *testing.T) {
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: 12345,
			Plan: enforce.PlanTeam, PlanKnown: true, ScopeNote: "org plan team",
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 1 {
			t.Fatalf("commands = %d, want 1", len(plan.Commands))
		}
		wantBody := `{"name":"merge-checkers","target":"branch","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]},"repository_name":{"include":["app"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"merge-checkers","integration_id":12345}],"strict_required_status_checks_policy":false,"do_not_enforce_on_create":false}}]}`
		wantCmd := "gh api --method POST '/orgs/acme/rulesets' --input - <<'JSON'\n" + wantBody + "\nJSON"
		if got := plan.Commands[0].String(); got != wantCmd {
			t.Errorf("command mismatch\n got: %s\nwant: %s", got, wantCmd)
		}
		if !plan.HasOpen() {
			t.Error("missing gate should be open")
		}
		// Every finding is deterministic and the missing ruleset is reported.
		if len(plan.Findings) != 1 || plan.Findings[0].ID != enforce.FindingRulesetMissing {
			t.Errorf("findings = %+v", plan.Findings)
		}
		var rendered bytes.Buffer
		if err := enforce.Render(&rendered, plan); err != nil {
			t.Fatal(err)
		}
		out := rendered.String()
		for _, want := range []string{
			"Merge Checkers enforce plan\n",
			"org: acme\n",
			"ruleset: merge-checkers (scope org; app id 12345; org plan team)\n",
			wantCmd,
			"[MC-E-001] org acme finding person_only=false",
			"read-only: mc enforce never writes GitHub and holds no admin token",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("rendered output missing %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "evaluate") {
			t.Errorf("output mentions evaluate: %s", out)
		}
	})

	t.Run("repo scope emits exact POST with ref_name only", func(t *testing.T) {
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeRepo, AppID: 777,
			Plan: enforce.PlanFree, PlanKnown: true, ScopeNote: "org plan free (no org rulesets)",
			ExplicitBranches: []string{"release/v1"},
			Repos:            []enforce.RepoFacts{repoFacts("pub", "main", false)},
		})
		if err != nil {
			t.Fatal(err)
		}
		wantBody := `{"name":"merge-checkers","target":"branch","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["refs/heads/main","refs/heads/release/v1"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"merge-checkers","integration_id":777}],"strict_required_status_checks_policy":false,"do_not_enforce_on_create":false}}]}`
		wantCmd := "gh api --method POST '/repos/acme/pub/rulesets' --input - <<'JSON'\n" + wantBody + "\nJSON"
		if got := plan.Commands[0].String(); got != wantCmd {
			t.Errorf("command mismatch\n got: %s\nwant: %s", got, wantCmd)
		}
		body := bodyOf(t, plan)
		conds, _ := body["conditions"].(map[string]any)
		if _, ok := conds["repository_name"]; ok {
			t.Errorf("repo ruleset body must not carry repository_name: %s", plan.Commands[0].Body)
		}
	})

	t.Run("free private repo emits no command and a person-only finding", func(t *testing.T) {
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeRepo, AppID: 42,
			Plan: enforce.PlanFree, PlanKnown: true,
			Repos: []enforce.RepoFacts{{
				Owner: "acme", Name: "secret", DefaultBranch: "main", Private: true,
				RepoKnown: true, RulesetsKnown: false,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 0 {
			t.Fatalf("free private repo produced commands: %+v", plan.Commands)
		}
		if !plan.HasOpen() {
			t.Error("free private finding must keep plan open")
		}
		if len(plan.Findings) != 1 {
			t.Fatalf("findings = %+v", plan.Findings)
		}
		f := plan.Findings[0]
		if f.ID != enforce.FindingPrivateFree || !f.PersonOnly || f.Status != enforce.StatusFinding {
			t.Errorf("finding = %+v", f)
		}
		if !strings.Contains(f.Fix, "Upgrade to Team") || !strings.Contains(f.Evidence, "org plan free and repository is private") {
			t.Errorf("finding text = %+v", f)
		}
		var out bytes.Buffer
		if err := enforce.Render(&out, plan); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "gh api") {
			t.Errorf("free private output contains a command:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "person_only=true") || !strings.Contains(out.String(), "[MC-D-011]") {
			t.Errorf("free private output not clear:\n%s", out.String())
		}
	})

	t.Run("existing gate ruleset PUT preserves unrelated rules and other checks", func(t *testing.T) {
		existingDoNotEnforce := true
		existing := gh.Ruleset{
			ID: 7, Name: "merge-checkers", Target: "branch", Enforcement: "active",
			BypassActors: &[]gh.BypassActor{{ActorType: "OrganizationAdmin", BypassMode: "always"}},
			Conditions: gh.RulesetConditions{
				RefName: &gh.RefNameCondition{Include: []string{"~DEFAULT_BRANCH", "refs/heads/dev"}},
			},
			Rules: []gh.Rule{
				{Type: "pull_request", Raw: json.RawMessage(`{"type":"pull_request","parameters":{"dismiss_stale_reviews_on_push":false,"require_code_owner_review":false,"require_last_push_approval":false,"required_approving_review_count":0,"required_review_thread_resolution":false,"allowed_merge_methods":["squash"]}}`)},
				{Type: "required_status_checks", RequiredChecks: &gh.RequiredStatusChecksParams{
					Strict:               true,
					DoNotEnforceOnCreate: &existingDoNotEnforce,
					Checks:               []gh.RequiredStatusCheck{{Context: "other"}},
				}},
			},
		}
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeRepo, AppID: 555,
			Plan: enforce.PlanTeam, PlanKnown: true,
			Repos: []enforce.RepoFacts{repoFacts("app", "main", true, existing)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 1 {
			t.Fatalf("commands = %d, want 1", len(plan.Commands))
		}
		cmd := plan.Commands[0]
		if cmd.Method != "PUT" || cmd.Path != "/repos/acme/app/rulesets/7" {
			t.Errorf("command = %s %s", cmd.Method, cmd.Path)
		}
		if !strings.HasPrefix(cmd.String(), "gh api --method PUT '/repos/acme/app/rulesets/7' --input - <<'JSON'\n") {
			t.Errorf("command text = %s", cmd.String())
		}
		var body struct {
			Name         string            `json:"name"`
			Target       string            `json:"target"`
			Enforcement  string            `json:"enforcement"`
			BypassActors []json.RawMessage `json:"bypass_actors"`
			Conditions   struct {
				RefName struct {
					Include []string `json:"include"`
					Exclude []string `json:"exclude"`
				} `json:"ref_name"`
			} `json:"conditions"`
			Rules []json.RawMessage `json:"rules"`
		}
		if err := json.Unmarshal(cmd.Body, &body); err != nil {
			t.Fatal(err)
		}
		if body.Name != "merge-checkers" || body.Target != "branch" || body.Enforcement != "active" {
			t.Errorf("header = %+v", body)
		}
		if len(body.BypassActors) != 0 {
			t.Errorf("bypass actors = %s, want []", cmd.Body)
		}
		if len(body.Conditions.RefName.Include) != 3 || body.Conditions.RefName.Include[0] != "refs/heads/dev" || body.Conditions.RefName.Include[1] != "refs/heads/main" || body.Conditions.RefName.Include[2] != "~DEFAULT_BRANCH" {
			t.Errorf("ref include = %v, want [refs/heads/dev refs/heads/main ~DEFAULT_BRANCH]", body.Conditions.RefName.Include)
		}
		if len(body.Rules) != 4 {
			t.Fatalf("rules = %s", body.Rules)
		}
		wantTypes := []string{"deletion", "non_fast_forward", "required_status_checks", "pull_request"}
		for i, raw := range body.Rules {
			var r struct {
				Type string `json:"type"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			if r.Type != wantTypes[i] {
				t.Errorf("rule[%d] type = %q, want %q", i, r.Type, wantTypes[i])
			}
		}
		// Unrelated rule preserved byte-for-byte as canonical JSON.
		if !strings.Contains(string(body.Rules[3]), `"allowed_merge_methods":["squash"]`) || !strings.Contains(string(body.Rules[3]), `"type":"pull_request"`) {
			t.Errorf("unrelated pull_request rule lost: %s", body.Rules[3])
		}
		// Other required check preserved, merge-checkers pinned, strict policy kept.
		var reqRule struct {
			Parameters struct {
				Checks []struct {
					Context       string `json:"context"`
					IntegrationID *int64 `json:"integration_id"`
				} `json:"required_status_checks"`
				Strict               bool  `json:"strict_required_status_checks_policy"`
				DoNotEnforceOnCreate *bool `json:"do_not_enforce_on_create"`
			} `json:"parameters"`
		}
		if err := json.Unmarshal(body.Rules[2], &reqRule); err != nil {
			t.Fatal(err)
		}
		if !reqRule.Parameters.Strict {
			t.Error("strict_required_status_checks_policy was not preserved")
		}
		if reqRule.Parameters.DoNotEnforceOnCreate == nil || *reqRule.Parameters.DoNotEnforceOnCreate {
			t.Errorf("do_not_enforce_on_create = %v, want forced false", reqRule.Parameters.DoNotEnforceOnCreate)
		}
		if len(reqRule.Parameters.Checks) != 2 || reqRule.Parameters.Checks[0].Context != "other" || reqRule.Parameters.Checks[1].Context != "merge-checkers" || reqRule.Parameters.Checks[1].IntegrationID == nil || *reqRule.Parameters.Checks[1].IntegrationID != 555 {
			t.Errorf("required checks = %+v", reqRule.Parameters.Checks)
		}
	})

	t.Run("org gate PUT updates target repos and notes hidden bypass", func(t *testing.T) {
		existing := gh.Ruleset{
			ID: 9, Name: "merge-checkers", Target: "branch", Enforcement: "active",
			SourceType: "Organization", Source: "acme",
			Conditions: gh.RulesetConditions{
				RefName:        &gh.RefNameCondition{Include: []string{"~DEFAULT_BRANCH"}},
				RepositoryName: &gh.RepositoryNameCondition{Include: []string{"app"}},
			},
			Rules: []gh.Rule{{Type: "deletion"}},
		}
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: 321,
			Plan: enforce.PlanTeam, PlanKnown: true,
			OrgRulesetsKnown: true,
			OrgRulesets:      []gh.Ruleset{existing},
			Repos:            []enforce.RepoFacts{repoFacts("app", "main", true), repoFacts("other", "main", true)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 1 || plan.Commands[0].Method != "PUT" || plan.Commands[0].Path != "/orgs/acme/rulesets/9" {
			t.Fatalf("commands = %+v", plan.Commands)
		}
		body := bodyOf(t, plan)
		conds := body["conditions"].(map[string]any)
		ref := conds["ref_name"].(map[string]any)
		refInc := ref["include"].([]any)
		if len(refInc) != 2 || refInc[0] != "refs/heads/main" || refInc[1] != "~DEFAULT_BRANCH" {
			t.Errorf("ref_name include = %v, want [refs/heads/main ~DEFAULT_BRANCH]", refInc)
		}
		rn := conds["repository_name"].(map[string]any)
		inc := rn["include"].([]any)
		if len(inc) != 2 || inc[0] != "app" || inc[1] != "other" {
			t.Errorf("repository_name include = %v, want [app other]", inc)
		}
		joined := strings.Join(plan.Notes, "\n")
		if !strings.Contains(joined, "bypass_actors are not readable") {
			t.Errorf("notes = %v, want hidden bypass note", plan.Notes)
		}
		if !strings.Contains(joined, "person-only") {
			t.Errorf("notes = %v, want person-only mention", plan.Notes)
		}
		var sawUnknown, sawUpdating bool
		for _, f := range plan.Findings {
			if f.ID == enforce.FindingBypassUnknown && f.Status == enforce.StatusUnknown {
				sawUnknown = true
			}
			if f.ID == enforce.FindingRulesetUpdating && f.Status == enforce.StatusFinding {
				sawUpdating = true
			}
		}
		if !sawUnknown || !sawUpdating {
			t.Errorf("findings = %+v, want MC-D-004 unknown and MC-E-002", plan.Findings)
		}
	})

	t.Run("matching org gate with hidden bypass is open unknown and emits no PUT", func(t *testing.T) {
		existing := gh.Ruleset{
			ID: 11, Name: "merge-checkers", Target: "branch", Enforcement: "active",
			SourceType: "Organization", Source: "acme",
			Conditions: gh.RulesetConditions{
				RefName:        &gh.RefNameCondition{Include: []string{"refs/heads/main"}, Exclude: []string{}},
				RepositoryName: &gh.RepositoryNameCondition{Include: []string{"app"}, Exclude: []string{}},
			},
			Rules: []gh.Rule{
				{Type: "deletion", Raw: json.RawMessage(`{"type":"deletion"}`)},
				{Type: "non_fast_forward", Raw: json.RawMessage(`{"type":"non_fast_forward"}`)},
				{Type: "required_status_checks", Raw: json.RawMessage(`{"parameters":{"required_status_checks":[{"context":"merge-checkers","integration_id":321}],"strict_required_status_checks_policy":false,"do_not_enforce_on_create":false},"type":"required_status_checks"}`)},
			},
		}
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: 321,
			Plan: enforce.PlanTeam, PlanKnown: true,
			OrgRulesetsKnown: true,
			OrgRulesets:      []gh.Ruleset{existing},
			Repos:            []enforce.RepoFacts{repoFacts("app", "main", true)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 0 {
			t.Fatalf("matching org gate emitted commands: %+v", plan.Commands)
		}
		if !plan.HasOpen() {
			t.Error("hidden org bypass_actors must keep the plan open (never a false ok)")
		}
		if len(plan.Findings) != 1 {
			t.Fatalf("findings = %+v, want one unknown bypass finding", plan.Findings)
		}
		f := plan.Findings[0]
		if f.ID != enforce.FindingBypassUnknown || f.Status != enforce.StatusUnknown || !f.PersonOnly {
			t.Errorf("finding = %+v, want MC-D-004 unknown person-only", f)
		}
		if len(plan.Targets) != 1 || plan.Targets[0].State != enforce.StateUnknown || !strings.Contains(plan.Targets[0].Detail, "bypass_actors not readable") {
			t.Errorf("targets = %+v, want unknown bypass detail", plan.Targets)
		}
		if !strings.Contains(strings.Join(plan.Notes, "\n"), "bypass_actors are not readable") {
			t.Errorf("notes = %v", plan.Notes)
		}
	})

	t.Run("matching org gate with readable empty bypass is up to date", func(t *testing.T) {
		empty := []gh.BypassActor{}
		existing := gh.Ruleset{
			ID: 12, Name: "merge-checkers", Target: "branch", Enforcement: "active",
			SourceType: "Organization", Source: "acme",
			BypassActors: &empty,
			Conditions: gh.RulesetConditions{
				RefName:        &gh.RefNameCondition{Include: []string{"refs/heads/main"}, Exclude: []string{}},
				RepositoryName: &gh.RepositoryNameCondition{Include: []string{"app"}, Exclude: []string{}},
			},
			Rules: []gh.Rule{
				{Type: "deletion", Raw: json.RawMessage(`{"type":"deletion"}`)},
				{Type: "non_fast_forward", Raw: json.RawMessage(`{"type":"non_fast_forward"}`)},
				{Type: "required_status_checks", Raw: json.RawMessage(`{"parameters":{"required_status_checks":[{"context":"merge-checkers","integration_id":321}],"strict_required_status_checks_policy":false,"do_not_enforce_on_create":false},"type":"required_status_checks"}`)},
			},
		}
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: 321,
			Plan: enforce.PlanTeam, PlanKnown: true,
			OrgRulesetsKnown: true,
			OrgRulesets:      []gh.Ruleset{existing},
			Repos:            []enforce.RepoFacts{repoFacts("app", "main", true)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 0 || plan.HasOpen() || len(plan.Findings) != 0 {
			t.Errorf("readable-empty matching org gate should be up to date: commands=%+v findings=%+v", plan.Commands, plan.Findings)
		}
		if len(plan.Targets) != 1 || plan.Targets[0].State != enforce.StateUpToDate {
			t.Errorf("targets = %+v, want up-to-date", plan.Targets)
		}
	})

	t.Run("repo scope existing excludes matching protected refs are dropped and PUT", func(t *testing.T) {
		empty := []gh.BypassActor{}
		for _, tc := range []struct {
			name    string
			exclude []string
		}{
			{"exact main exclude", []string{"refs/heads/main"}},
			{"wildcard exclude", []string{"refs/heads/*"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				existing := gh.Ruleset{
					ID: 21, Name: "merge-checkers", Target: "branch", Enforcement: "active",
					BypassActors: &empty,
					Conditions: gh.RulesetConditions{
						RefName: &gh.RefNameCondition{Include: []string{"refs/heads/main"}, Exclude: tc.exclude},
					},
					Rules: []gh.Rule{{Type: "deletion"}},
				}
				plan, err := enforce.Build(enforce.Request{
					Org: "acme", Scope: enforce.ScopeRepo, AppID: 555,
					Plan: enforce.PlanTeam, PlanKnown: true,
					Repos: []enforce.RepoFacts{repoFacts("app", "main", true, existing)},
				})
				if err != nil {
					t.Fatal(err)
				}
				if len(plan.Commands) != 1 || plan.Commands[0].Method != "PUT" || plan.Commands[0].Path != "/repos/acme/app/rulesets/21" {
					t.Fatalf("commands = %+v, want PUT closing exclusion hole", plan.Commands)
				}
				body := bodyOf(t, plan)
				ref := body["conditions"].(map[string]any)["ref_name"].(map[string]any)
				exc := ref["exclude"].([]any)
				if len(exc) != 0 {
					t.Errorf("ref_name exclude = %v, want []", exc)
				}
				inc := ref["include"].([]any)
				if len(inc) != 1 || inc[0] != "refs/heads/main" {
					t.Errorf("ref_name include = %v, want [refs/heads/main]", inc)
				}
				if !plan.HasOpen() {
					t.Error("exclusion hole must keep the plan open")
				}
				var sawUpdate bool
				for _, f := range plan.Findings {
					if f.ID == enforce.FindingRulesetUpdating && strings.Contains(f.Evidence, "exclude") {
						sawUpdate = true
					}
				}
				if !sawUpdate {
					t.Errorf("findings = %+v, want MC-E-002 mentioning excluded protected branches", plan.Findings)
				}
			})
		}
	})

	t.Run("org scope existing repository and ref exclusions plus protected are dropped", func(t *testing.T) {
		empty := []gh.BypassActor{}
		protected := true
		existing := gh.Ruleset{
			ID: 22, Name: "merge-checkers", Target: "branch", Enforcement: "active",
			SourceType: "Organization", Source: "acme",
			BypassActors: &empty,
			Conditions: gh.RulesetConditions{
				RefName: &gh.RefNameCondition{Include: []string{"refs/heads/main"}, Exclude: []string{"refs/heads/*"}},
				RepositoryName: &gh.RepositoryNameCondition{
					Include: []string{"app", "other"}, Exclude: []string{"app"}, Protected: &protected,
				},
			},
			Rules: []gh.Rule{{Type: "deletion"}},
		}
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: 555,
			Plan: enforce.PlanTeam, PlanKnown: true,
			OrgRulesetsKnown: true,
			OrgRulesets:      []gh.Ruleset{existing},
			Repos:            []enforce.RepoFacts{repoFacts("app", "main", true)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 1 || plan.Commands[0].Method != "PUT" || plan.Commands[0].Path != "/orgs/acme/rulesets/22" {
			t.Fatalf("commands = %+v, want PUT closing exclusion hole", plan.Commands)
		}
		body := bodyOf(t, plan)
		conds := body["conditions"].(map[string]any)
		ref := conds["ref_name"].(map[string]any)
		if exc := ref["exclude"].([]any); len(exc) != 0 {
			t.Errorf("ref_name exclude = %v, want []", exc)
		}
		rn := conds["repository_name"].(map[string]any)
		if exc := rn["exclude"].([]any); len(exc) != 0 {
			t.Errorf("repository_name exclude = %v, want []", exc)
		}
		if _, ok := rn["protected"]; ok {
			t.Errorf("repository_name protected carried forward: %v", rn["protected"])
		}
		inc := rn["include"].([]any)
		if len(inc) != 2 || inc[0] != "app" || inc[1] != "other" {
			t.Errorf("repository_name include = %v, want [app other]", inc)
		}
		if !plan.HasOpen() {
			t.Error("org exclusions must keep the plan open")
		}
	})

	t.Run("org single-target run preserves ~DEFAULT_BRANCH and other target repos", func(t *testing.T) {
		empty := []gh.BypassActor{}
		// Existing org ruleset targets app (default main) and other (default
		// master) via ~DEFAULT_BRANCH. A single-target run for app must keep
		// ~DEFAULT_BRANCH so other's master is not left unprotected.
		existing := gh.Ruleset{
			ID: 23, Name: "merge-checkers", Target: "branch", Enforcement: "active",
			SourceType: "Organization", Source: "acme",
			BypassActors: &empty,
			Conditions: gh.RulesetConditions{
				RefName:        &gh.RefNameCondition{Include: []string{"~DEFAULT_BRANCH"}},
				RepositoryName: &gh.RepositoryNameCondition{Include: []string{"app", "other"}},
			},
			Rules: []gh.Rule{{Type: "deletion"}},
		}
		plan, err := enforce.Build(enforce.Request{
			Org: "acme", Scope: enforce.ScopeOrg, AppID: 555,
			Plan: enforce.PlanTeam, PlanKnown: true,
			OrgRulesetsKnown: true,
			OrgRulesets:      []gh.Ruleset{existing},
			Repos:            []enforce.RepoFacts{repoFacts("app", "main", true)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 1 || plan.Commands[0].Method != "PUT" {
			t.Fatalf("commands = %+v, want PUT with preserved ~DEFAULT_BRANCH", plan.Commands)
		}
		body := bodyOf(t, plan)
		conds := body["conditions"].(map[string]any)
		refInc := conds["ref_name"].(map[string]any)["include"].([]any)
		refSet := map[string]bool{}
		for _, v := range refInc {
			refSet[v.(string)] = true
		}
		if !refSet["~DEFAULT_BRANCH"] || !refSet["refs/heads/main"] {
			t.Errorf("ref_name include = %v, want ~DEFAULT_BRANCH and refs/heads/main", refInc)
		}
		repoInc := conds["repository_name"].(map[string]any)["include"].([]any)
		if len(repoInc) != 2 || repoInc[0] != "app" || repoInc[1] != "other" {
			t.Errorf("repository_name include = %v, want [app other]", repoInc)
		}
	})
}

func TestS_127_3_ValidationRejectsBadInputs(t *testing.T) {
	base := enforce.Request{
		Org: "acme", Scope: enforce.ScopeOrg, AppID: 1, Plan: enforce.PlanTeam, PlanKnown: true,
		Repos: []enforce.RepoFacts{repoFacts("app", "main", true)},
	}
	for _, tc := range []struct {
		name string
		edit func(*enforce.Request)
	}{
		{"bad org", func(r *enforce.Request) { r.Org = ".." }},
		{"bad repo name", func(r *enforce.Request) { r.Repos[0].Name = ".." }},
		{"repo owner mismatch", func(r *enforce.Request) { r.Repos[0].Owner = "other" }},
		{"bad default branch", func(r *enforce.Request) { r.Repos[0].DefaultBranch = "main..dev" }},
		{"bad explicit branch", func(r *enforce.Request) { r.ExplicitBranches = []string{"bad..branch"} }},
		{"bad app id", func(r *enforce.Request) { r.AppID = 0 }},
		{"bad scope", func(r *enforce.Request) { r.Scope = "team" }},
		{"no repos", func(r *enforce.Request) { r.Repos = nil }},
		{"org scope on free", func(r *enforce.Request) { r.Plan = enforce.PlanFree }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := base
			req.Repos = append([]enforce.RepoFacts(nil), base.Repos...)
			tc.edit(&req)
			if _, err := enforce.Build(req); err == nil {
				t.Errorf("Build(%s) succeeded, want error", tc.name)
			}
		})
	}
	for _, bad := range []string{"..", ".", ".hidden", "a b", "a'b", "a/b", ""} {
		if enforce.ValidOrg(bad) {
			t.Errorf("ValidOrg(%q) = true", bad)
		}
	}
	for _, bad := range []string{"acme/..", "acme/.", "../app", "acme", "acme/app/x", "acme/a b", ""} {
		if enforce.ValidRepo(bad) {
			t.Errorf("ValidRepo(%q) = true", bad)
		}
	}
	for _, bad := range []string{"..", ".", "a..b", "a b", "a'b", ""} {
		if enforce.ValidBranch(bad) {
			t.Errorf("ValidBranch(%q) = true", bad)
		}
	}
	for _, ok := range []string{"acme", "acme-org", "a.b_c"} {
		if !enforce.ValidOrg(ok) {
			t.Errorf("ValidOrg(%q) = false", ok)
		}
	}
	for _, ok := range []string{"acme/app", "a.b/c-d_e"} {
		if !enforce.ValidRepo(ok) {
			t.Errorf("ValidRepo(%q) = false", ok)
		}
	}
	for _, ok := range []string{"main", "release/v1", "feature/x-1.2"} {
		if !enforce.ValidBranch(ok) {
			t.Errorf("ValidBranch(%q) = false", ok)
		}
	}
}

func TestS_127_3_StableOrderAndNoEvaluate(t *testing.T) {
	repos := []enforce.RepoFacts{repoFacts("zeta", "main", true), repoFacts("alpha", "main", true)}
	req := enforce.Request{
		Org: "acme", Scope: enforce.ScopeRepo, AppID: 99,
		Plan: enforce.PlanTeam, PlanKnown: true,
		Repos: repos,
	}
	first, err := enforce.Build(req)
	if err != nil {
		t.Fatal(err)
	}
	req.Repos = []enforce.RepoFacts{repos[1], repos[0]}
	second, err := enforce.Build(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Commands) != 2 || len(second.Commands) != 2 {
		t.Fatalf("commands = %d/%d", len(first.Commands), len(second.Commands))
	}
	for i := range first.Commands {
		if first.Commands[i].String() != second.Commands[i].String() {
			t.Errorf("command order not deterministic:\n%s\n%s", first.Commands[i].String(), second.Commands[i].String())
		}
		if first.Commands[i].Target != []string{"acme/alpha", "acme/zeta"}[i] {
			t.Errorf("command[%d] target = %q", i, first.Commands[i].Target)
		}
		if strings.Contains(first.Commands[i].String(), "evaluate") {
			t.Errorf("command used evaluate: %s", first.Commands[i].String())
		}
	}
}
