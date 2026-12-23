package ghfake_test

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
)

func s127Token(t *testing.T, minter *tokenMinter, perms map[string]string, repo string) string {
	t.Helper()
	return minter.token(perms, []string{repo})
}

func s127OrgRulesetBody(name string, bypass []any) map[string]any {
	return map[string]any{
		"name": name, "target": "branch", "enforcement": "active",
		"bypass_actors": bypass,
		"conditions": map[string]any{
			"ref_name":        map[string]any{"include": []string{"~DEFAULT_BRANCH"}},
			"repository_name": map[string]any{"include": []string{"~ALL"}},
		},
		"rules": []any{map[string]any{"type": "deletion"}, map[string]any{"type": "non_fast_forward"}},
	}
}

func TestS_127_2_GhfakePlanAwareOrgRulesetsAndReads(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.User(t, "bob")
	env.SetOrgRole(t, "bob", "acme", "read")
	env.CreateRepo(t, "acme", "r1", true)
	env.CreateRepo(t, "acme", "pub", false)
	mainSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"README.md": "feature\n"}, "feature")
	_ = mainSHA
	aliceToken := env.Token(t, "alice")
	bobToken := env.Token(t, "bob")
	app := env.NewApp(t, allPermissions())
	inst := env.InstallApp(t, app, "acme", nil, nil)
	minter := newTokenMinter(t, env, app, inst.ID)
	doctorToken := s127Token(t, minter, map[string]string{
		"contents": "read", "pull_requests": "read", "members": "read",
		"administration": "read", "organization_administration": "read",
	}, "r1")

	// Default plan is permissive Team; alice can create an org ruleset.
	bypass := []any{map[string]any{"actor_type": "OrganizationAdmin", "bypass_mode": "always"}}
	res := doAPI(t, env, "POST", "/orgs/acme/rulesets", aliceToken, nil, s127OrgRulesetBody("org-gate", bypass))
	if res.Status != http.StatusCreated {
		t.Fatalf("create org ruleset: %d %s", res.Status, res.Body)
	}
	var orgCreated struct {
		ID int64 `json:"id"`
	}
	decodeJSON(t, res.Body, &orgCreated)
	if orgCreated.ID <= 0 {
		t.Fatalf("org ruleset id = %d", orgCreated.ID)
	}

	// Org ruleset GET/list as owner includes bypass_actors; doctor read token omits it.
	res = doAPI(t, env, "GET", "/orgs/acme/rulesets", aliceToken, nil, nil)
	if res.Status != http.StatusOK || !strings.Contains(string(res.Body), "bypass_actors") {
		t.Fatalf("owner list org rulesets = %d %s", res.Status, res.Body)
	}
	res = doAPI(t, env, "GET", "/orgs/acme/rulesets", doctorToken, nil, nil)
	if res.Status != http.StatusOK {
		t.Fatalf("doctor list org rulesets = %d %s", res.Status, res.Body)
	}
	var orgList []map[string]any
	decodeJSON(t, res.Body, &orgList)
	if len(orgList) != 1 {
		t.Fatalf("doctor org rulesets = %+v", orgList)
	}
	if _, ok := orgList[0]["bypass_actors"]; ok {
		t.Errorf("doctor read token saw org bypass_actors: %+v", orgList[0])
	}
	if orgList[0]["source_type"] != "Organization" {
		t.Errorf("org ruleset source_type = %v", orgList[0]["source_type"])
	}

	// Repo ruleset GET includes bypass_actors for the doctor read token (repo-scoped),
	// and includes_parents=true adds the org ruleset without org bypass_actors.
	repoBody := map[string]any{
		"name": "repo-gate", "target": "branch", "enforcement": "active",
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
	res = doAPI(t, env, "POST", "/repos/acme/r1/rulesets", aliceToken, nil, repoBody)
	if res.Status != http.StatusCreated {
		t.Fatalf("create repo ruleset: %d %s", res.Status, res.Body)
	}
	res = doAPI(t, env, "GET", "/repos/acme/r1/rulesets", doctorToken, nil, nil)
	var repoOnly []map[string]any
	decodeJSON(t, res.Body, &repoOnly)
	if res.Status != http.StatusOK || len(repoOnly) != 1 {
		t.Fatalf("repo rulesets without parents = %d %s", res.Status, res.Body)
	}
	if _, ok := repoOnly[0]["bypass_actors"]; !ok {
		t.Errorf("doctor read token missing repo bypass_actors: %+v", repoOnly[0])
	}
	res = doAPI(t, env, "GET", "/repos/acme/r1/rulesets?includes_parents=true", doctorToken, nil, nil)
	var withParents []map[string]any
	decodeJSON(t, res.Body, &withParents)
	if res.Status != http.StatusOK || len(withParents) != 2 {
		t.Fatalf("repo rulesets with parents = %d %s", res.Status, res.Body)
	}
	foundOrg := false
	for _, rs := range withParents {
		if rs["source_type"] == "Organization" {
			foundOrg = true
			if _, ok := rs["bypass_actors"]; ok {
				t.Errorf("includes_parents exposed org bypass_actors: %+v", rs)
			}
		}
	}
	if !foundOrg {
		t.Errorf("includes_parents omitted org ruleset: %+v", withParents)
	}
	// Owner sees org bypass actors through includes_parents too.
	res = doAPI(t, env, "GET", "/repos/acme/r1/rulesets?includes_parents=true", aliceToken, nil, nil)
	if !strings.Contains(string(res.Body), "bypass_actors") {
		t.Errorf("owner includes_parents missing bypass_actors: %s", res.Body)
	}

	// Effective branch rules include both rulesets with source metadata.
	res = doAPI(t, env, "GET", "/repos/acme/r1/rules/branches/main", doctorToken, nil, nil)
	if res.Status != http.StatusOK {
		t.Fatalf("branch rules = %d %s", res.Status, res.Body)
	}
	var rules []map[string]any
	decodeJSON(t, res.Body, &rules)
	sawRepoReq, sawOrgDeletion := false, false
	for _, r := range rules {
		if r["type"] == "required_status_checks" && r["ruleset_source_type"] == "Repository" {
			sawRepoReq = true
		}
		if r["type"] == "deletion" && r["ruleset_source_type"] == "Organization" {
			sawOrgDeletion = true
		}
	}
	if !sawRepoReq || !sawOrgDeletion {
		t.Errorf("branch rules missing expected sources: %+v", rules)
	}

	// Legacy branch protection GET: seeded 200, absent 404.
	trueVal := true
	if err := env.Fake.SetBranchProtection("acme", "r1", "main", ghfake.BranchProtection{
		RequiredStatusChecks: []ghfake.RequiredStatusCheck{{Context: "merge-checkers"}},
		EnforceAdmins:        &trueVal,
	}); err != nil {
		t.Fatal(err)
	}
	res = doAPI(t, env, "GET", "/repos/acme/r1/branches/main/protection", doctorToken, nil, nil)
	if res.Status != http.StatusOK || !strings.Contains(string(res.Body), "merge-checkers") {
		t.Fatalf("branch protection = %d %s", res.Status, res.Body)
	}
	res = doAPI(t, env, "GET", "/repos/acme/r1/branches/feature/protection", doctorToken, nil, nil)
	if res.Status != http.StatusNotFound {
		t.Errorf("absent branch protection status = %d, want 404; body=%s", res.Status, res.Body)
	}

	// Org ruleset rules are enforced: clear the owner bypass and branch
	// deletion is refused.
	noBypass := s127OrgRulesetBody("org-gate", nil)
	noBypass["conditions"] = map[string]any{
		"ref_name":        map[string]any{"include": []string{"~ALL"}},
		"repository_name": map[string]any{"include": []string{"~ALL"}},
	}
	res = doAPI(t, env, "PUT", "/orgs/acme/rulesets/"+itoaHost(orgCreated.ID), aliceToken, nil, noBypass)
	if res.Status != http.StatusOK {
		t.Fatalf("update org ruleset bypass: %d %s", res.Status, res.Body)
	}
	out := env.DeleteBranch(t, "alice", "acme", "r1", "feature")
	if !out.Rejected || !strings.Contains(out.Reason, "Cannot delete this branch") {
		t.Errorf("org ruleset deletion enforcement = %+v", out)
	}

	// Org JSON includes plan when readable to owner and doctor read token, omits
	// it for a read-role member.
	res = doAPI(t, env, "GET", "/orgs/acme", aliceToken, nil, nil)
	if res.Status != http.StatusOK || !strings.Contains(string(res.Body), `"plan"`) {
		t.Errorf("owner org plan = %d %s", res.Status, res.Body)
	}
	res = doAPI(t, env, "GET", "/orgs/acme", doctorToken, nil, nil)
	if res.Status != http.StatusOK || !strings.Contains(string(res.Body), `"name":"team"`) {
		t.Errorf("doctor org plan = %d %s", res.Status, res.Body)
	}
	res = doAPI(t, env, "GET", "/orgs/acme", bobToken, nil, nil)
	var bobOrg map[string]any
	decodeJSON(t, res.Body, &bobOrg)
	if _, ok := bobOrg["plan"]; ok {
		t.Errorf("read-role user saw org plan: %s", res.Body)
	}

	// Free plan: org rulesets refused; private repo rulesets refused; public allowed.
	if err := env.Fake.SetOrgPlan("acme", "free"); err != nil {
		t.Fatal(err)
	}
	res = doAPI(t, env, "POST", "/orgs/acme/rulesets", aliceToken, nil, s127OrgRulesetBody("free-gate", nil))
	if res.Status != http.StatusForbidden || !strings.Contains(string(res.Body), "Free plan") {
		t.Errorf("free org ruleset create = %d %s", res.Status, res.Body)
	}
	res = doAPI(t, env, "GET", "/orgs/acme/rulesets", doctorToken, nil, nil)
	if res.Status != http.StatusForbidden {
		t.Errorf("free org ruleset list = %d %s", res.Status, res.Body)
	}
	res = doAPI(t, env, "GET", "/repos/acme/r1/rulesets", doctorToken, nil, nil)
	if res.Status != http.StatusForbidden || !strings.Contains(string(res.Body), "Free plan") {
		t.Errorf("free private rulesets = %d %s", res.Status, res.Body)
	}
	res = doAPI(t, env, "POST", "/repos/acme/r1/rulesets", aliceToken, nil, repoBody)
	if res.Status != http.StatusForbidden {
		t.Errorf("free private ruleset create = %d %s", res.Status, res.Body)
	}
	res = doAPI(t, env, "GET", "/repos/acme/r1/rules/branches/main", doctorToken, nil, nil)
	if res.Status != http.StatusForbidden {
		t.Errorf("free private branch rules = %d %s", res.Status, res.Body)
	}
	res = doAPI(t, env, "GET", "/repos/acme/r1/branches/main/protection", doctorToken, nil, nil)
	if res.Status != http.StatusForbidden {
		t.Errorf("free private branch protection = %d %s", res.Status, res.Body)
	}
	res = doAPI(t, env, "POST", "/repos/acme/pub/rulesets", aliceToken, nil, repoBody)
	if res.Status != http.StatusCreated {
		t.Errorf("free public repo ruleset create = %d %s", res.Status, res.Body)
	}
	pubDoctor := s127Token(t, minter, map[string]string{
		"contents": "read", "pull_requests": "read", "members": "read",
		"administration": "read", "organization_administration": "read",
	}, "pub")
	res = doAPI(t, env, "GET", "/repos/acme/pub/rulesets", pubDoctor, nil, nil)
	if res.Status != http.StatusOK {
		t.Errorf("free public repo rulesets = %d %s", res.Status, res.Body)
	}
	// Invalid plan setter refused.
	if err := env.Fake.SetOrgPlan("acme", "platinum"); err == nil {
		t.Error("SetOrgPlan accepted unknown plan")
	}
}

func itoaHost(v int64) string {
	return strconv.FormatInt(v, 10)
}

func TestS_127_2_GhfakePlanControlHTTP(t *testing.T) {
	dir := t.TempDir()
	controlToken := "ctl_plan_test_token_8a7f"
	env := ghfaketest.StartWithConfig(t, ghfake.Config{StateDir: dir, ControlToken: controlToken})
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	body, _ := json.Marshal(map[string]any{"plan": "free"})
	req, _ := http.NewRequest(http.MethodPut, env.URL+"/_ghfake/v1/orgs/acme/plan", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+controlToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("control plan status = %d", resp.StatusCode)
	}
	res := doAPI(t, env, "GET", "/repos/acme/r1/rulesets", env.Token(t, "alice"), nil, nil)
	if res.Status != http.StatusForbidden {
		t.Errorf("after control plan free, rulesets status = %d; body=%s", res.Status, res.Body)
	}
}
