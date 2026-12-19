package ghfake_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

type s13CaseEnv struct {
	env        *ghfaketest.Env
	mainSHA    string
	featureSHA string
	prNumber   int
	appA       *ghfaketest.App
	appB       *ghfaketest.App
	checksA    *github.Client
	checksB    *github.Client
	instA      int64
	instB      int64
	writer     *github.Client
	owner      *github.Client
	admin      *github.Client
}

func newS13CaseEnv(t *testing.T, withAppB bool) *s13CaseEnv {
	t.Helper()
	env := startEnv(t)
	mainSHA := setupS13Repo(t, env, "acme", "r1")
	featureSHA := env.Push(t, "writer", "acme", "r1", "feature", map[string]any{"README.md": "feature\n"}, "feature")
	appA, checksA, instA := appWithChecks(t, env, "acme", nil)
	c := &s13CaseEnv{
		env: env, mainSHA: mainSHA, featureSHA: featureSHA,
		appA: appA, checksA: checksA, instA: instA,
		writer: env.Client(t, env.Token(t, "writer")),
		owner:  env.Client(t, env.Token(t, "alice")),
		admin:  env.Client(t, env.Token(t, "admin")),
	}
	if withAppB {
		appB, checksB, instB := appWithChecks(t, env, "acme", nil)
		c.appB, c.checksB, c.instB = appB, checksB, instB
	}
	pr, _, err := c.writer.PullRequests.Create(context.Background(), "acme", "r1", github.CreatePullRequest{
		Title: github.String("feature"), Head: "feature", Base: "main",
	})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}
	c.prNumber = pr.GetNumber()
	return c
}

func TestS13_2_RequiredCheckSourcesAndBypass(t *testing.T) {
	t.Run("same_name_other_app_refused", func(t *testing.T) {
		c := newS13CaseEnv(t, true)
		appAID := c.appA.ID
		c.env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{},
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appAID}}, false, nil)))
		createCheckRun(t, c.checksB, "acme", "r1", "merge-checkers", c.featureSHA, "completed", "success")
		_, status, _ := mergePR(c.writer, "acme", "r1", c.prNumber, nil)
		if status != http.StatusMethodNotAllowed {
			t.Fatalf("merge with other App check: status=%d, want 405", status)
		}
	})

	t.Run("stale_head_refused", func(t *testing.T) {
		c := newS13CaseEnv(t, false)
		appAID := c.appA.ID
		c.env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{},
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appAID}}, false, nil)))
		createCheckRun(t, c.checksA, "acme", "r1", "merge-checkers", c.featureSHA, "completed", "success")
		newHead := c.env.Push(t, "writer", "acme", "r1", "feature", map[string]any{"README.md": "feature two\n"}, "feature two")
		_, status, _ := mergePR(c.writer, "acme", "r1", c.prNumber, nil)
		if status != http.StatusMethodNotAllowed {
			t.Fatalf("merge after new push: status=%d, want 405", status)
		}
		if got := bareRef(t, c.env, "acme", "r1", "refs/heads/feature"); got != newHead {
			t.Fatalf("feature tip = %s, want %s", got, newHead)
		}
	})

	t.Run("newest_run_decides", func(t *testing.T) {
		c := newS13CaseEnv(t, false)
		appAID := c.appA.ID
		c.env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{},
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appAID}}, false, nil)))
		createCheckRun(t, c.checksA, "acme", "r1", "merge-checkers", c.featureSHA, "completed", "success")
		createCheckRun(t, c.checksA, "acme", "r1", "merge-checkers", c.featureSHA, "completed", "failure")
		_, status, _ := mergePR(c.writer, "acme", "r1", c.prNumber, nil)
		if status != http.StatusMethodNotAllowed {
			t.Fatalf("merge with newer failure: status=%d, want 405", status)
		}
	})

	t.Run("unpinned_any_app_satisfies", func(t *testing.T) {
		c := newS13CaseEnv(t, true)
		c.env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{},
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers"}}, false, nil)))
		createCheckRun(t, c.checksB, "acme", "r1", "merge-checkers", c.featureSHA, "completed", "success")
		_, status, err := mergePR(c.writer, "acme", "r1", c.prNumber, nil)
		if err != nil || status != http.StatusOK {
			t.Fatalf("merge with unpinned check: status=%d err=%v", status, err)
		}
	})

	t.Run("owner_and_admin_not_listed_refused", func(t *testing.T) {
		c := newS13CaseEnv(t, false)
		appAID := c.appA.ID
		c.env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{},
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appAID}}, false, nil)))
		if _, status, _ := mergePR(c.owner, "acme", "r1", c.prNumber, nil); status != http.StatusMethodNotAllowed {
			t.Fatalf("owner merge without bypass: status=%d, want 405", status)
		}
		if _, status, _ := mergePR(c.admin, "acme", "r1", c.prNumber, nil); status != http.StatusMethodNotAllowed {
			t.Fatalf("admin merge without bypass: status=%d, want 405", status)
		}
	})

	t.Run("organization_admin_bypass", func(t *testing.T) {
		c := newS13CaseEnv(t, false)
		appAID := c.appA.ID
		bypass := []*github.BypassActor{bypassActor(github.BypassActorTypeOrganizationAdmin, nil, github.BypassModeAlways)}
		c.env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, bypass,
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appAID}}, false, nil)))
		if _, status, err := mergePR(c.owner, "acme", "r1", c.prNumber, nil); err != nil || status != http.StatusOK {
			t.Fatalf("owner merge with OrganizationAdmin bypass: status=%d err=%v", status, err)
		}
	})

	t.Run("repository_admin_role_bypass", func(t *testing.T) {
		c := newS13CaseEnv(t, false)
		appAID := c.appA.ID
		adminRole := int64(5)
		bypass := []*github.BypassActor{bypassActor(github.BypassActorTypeRepositoryRole, &adminRole, github.BypassModeAlways)}
		c.env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, bypass,
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appAID}}, false, nil)))
		if _, status, _ := mergePR(c.writer, "acme", "r1", c.prNumber, nil); status != http.StatusMethodNotAllowed {
			t.Fatalf("write user with admin-only bypass: status=%d, want 405", status)
		}
		if _, status, err := mergePR(c.admin, "acme", "r1", c.prNumber, nil); err != nil || status != http.StatusOK {
			t.Fatalf("admin merge with role bypass: status=%d err=%v", status, err)
		}
	})

	t.Run("integration_bypass", func(t *testing.T) {
		c := newS13CaseEnv(t, true)
		appAID := c.appA.ID
		appBID := c.appB.ID
		bypass := []*github.BypassActor{bypassActor(github.BypassActorTypeIntegration, &appBID, github.BypassModeAlways)}
		c.env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, bypass,
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appAID}}, false, nil)))
		minterA := newTokenMinter(t, c.env, c.appA, c.instA)
		clientA := c.env.Client(t, minterA.token(map[string]string{"pull_requests": "write", "contents": "write"}, []string{"r1"}))
		if _, status, _ := mergePR(clientA, "acme", "r1", c.prNumber, nil); status != http.StatusMethodNotAllowed {
			t.Fatalf("App A merge without bypass: status=%d, want 405", status)
		}
		minterB := newTokenMinter(t, c.env, c.appB, c.instB)
		clientB := c.env.Client(t, minterB.token(map[string]string{"pull_requests": "write", "contents": "write"}, []string{"r1"}))
		if _, status, err := mergePR(clientB, "acme", "r1", c.prNumber, nil); err != nil || status != http.StatusOK {
			t.Fatalf("App B merge with Integration bypass: status=%d err=%v", status, err)
		}
	})

	t.Run("pull_request_bypass_mode", func(t *testing.T) {
		c := newS13CaseEnv(t, false)
		appAID := c.appA.ID
		bypass := []*github.BypassActor{bypassActor(github.BypassActorTypeOrganizationAdmin, nil, github.BypassModePullRequest)}
		c.env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, bypass,
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appAID}}, false, nil)))
		push := c.env.PushResult(t, "alice", "acme", "r1", "main", map[string]any{"direct.txt": "direct\n"}, "direct")
		if !push.Rejected || !strings.Contains(push.Reason, "Required status check") {
			t.Fatalf("direct push with pull_request bypass: rejected=%v reason=%q out=%s", push.Rejected, push.Reason, push.Output)
		}
		if got := bareRef(t, c.env, "acme", "r1", "refs/heads/main"); got != c.mainSHA {
			t.Fatalf("main moved to %s after refused direct push", got)
		}
		if _, status, err := mergePR(c.owner, "acme", "r1", c.prNumber, nil); err != nil || status != http.StatusOK {
			t.Fatalf("owner merge with pull_request bypass: status=%d err=%v", status, err)
		}
	})

	t.Run("disabled_does_not_enforce", func(t *testing.T) {
		c := newS13CaseEnv(t, false)
		appAID := c.appA.ID
		rs := baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{},
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appAID}}, false, nil))
		rs.Enforcement = github.RulesetEnforcementDisabled
		c.env.CreateRuleset(t, "alice", "acme", "r1", rs)
		if _, status, err := mergePR(c.writer, "acme", "r1", c.prNumber, nil); err != nil || status != http.StatusOK {
			t.Fatalf("merge with disabled ruleset: status=%d err=%v", status, err)
		}
	})

	t.Run("owner_deletes_ruleset_then_merge_allowed", func(t *testing.T) {
		c := newS13CaseEnv(t, false)
		appAID := c.appA.ID
		receiver := ghfaketest.NewReceiver(t)
		active := true
		hook, _, err := c.owner.Repositories.CreateHook(context.Background(), "acme", "r1", &github.Hook{
			Active: &active,
			Events: []string{"repository_ruleset"},
			Config: &github.HookConfig{URL: github.String(receiver.URL), ContentType: github.String("json")},
		})
		if err != nil {
			t.Fatalf("create hook: %v", err)
		}
		flush(t, c.env)
		receiver.Reset()
		rs := c.env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{},
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appAID}}, false, nil)))
		_, err = c.owner.Repositories.DeleteRuleset(context.Background(), "acme", "r1", rs.GetID())
		if err != nil {
			t.Fatalf("delete ruleset: %v", err)
		}
		flush(t, c.env)
		deliveries := receiver.Deliveries()
		found := false
		for _, d := range deliveries {
			if d.Event != "repository_ruleset" || d.HookID == "" {
				continue
			}
			var body map[string]any
			if err := json.Unmarshal(d.Body, &body); err == nil && body["action"] == "deleted" {
				if d.HookID != strconv.FormatInt(hook.GetID(), 10) {
					t.Errorf("delivery hook id = %q, want %d", d.HookID, hook.GetID())
				}
				found = true
			}
		}
		if !found {
			t.Fatalf("no repository_ruleset deleted delivery: %+v", deliveries)
		}
		if _, status, err := mergePR(c.writer, "acme", "r1", c.prNumber, nil); err != nil || status != http.StatusOK {
			t.Fatalf("merge after ruleset delete: status=%d err=%v", status, err)
		}
	})

	t.Run("sha_mismatch_conflict", func(t *testing.T) {
		c := newS13CaseEnv(t, false)
		appAID := c.appA.ID
		c.env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{},
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appAID}}, false, nil)))
		createCheckRun(t, c.checksA, "acme", "r1", "merge-checkers", c.featureSHA, "completed", "success")
		_, status, err := mergePR(c.writer, "acme", "r1", c.prNumber, &github.PullRequestOptions{SHA: strings.Repeat("0", 40)})
		if status != http.StatusConflict || err == nil {
			t.Fatalf("merge with wrong sha: status=%d err=%v, want 409", status, err)
		}
		if got := bareRef(t, c.env, "acme", "r1", "refs/heads/main"); got != c.mainSHA {
			t.Fatalf("main moved to %s after sha mismatch", got)
		}
	})
}

func TestS13_2_NeutralCheckCountsAsPassing(t *testing.T) {
	c := newS13CaseEnv(t, false)
	appAID := c.appA.ID
	c.env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{},
		requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appAID}}, false, nil)))
	createCheckRun(t, c.checksA, "acme", "r1", "merge-checkers", c.featureSHA, "completed", "neutral")
	if _, status, err := mergePR(c.writer, "acme", "r1", c.prNumber, nil); err != nil || status != http.StatusOK {
		t.Fatalf("merge with neutral check: status=%d err=%v (GitHub counts neutral as passing)", status, err)
	}
}

func TestS13_2_MergeRequiresContentsWriteForApp(t *testing.T) {
	c := newS13CaseEnv(t, false)
	app := c.env.NewApp(t, map[string]string{
		"checks":        "write",
		"contents":      "read",
		"pull_requests": "write",
	})
	inst := c.env.InstallApp(t, app, "acme", nil, nil)
	minter := newTokenMinter(t, c.env, app, inst.ID)
	client := c.env.Client(t, minter.token(map[string]string{"pull_requests": "write", "contents": "read"}, []string{"r1"}))
	_, status, err := mergePR(client, "acme", "r1", c.prNumber, nil)
	if status != http.StatusForbidden || err == nil {
		t.Fatalf("App with contents:read merged PR: status=%d err=%v, want 403", status, err)
	}
}
