package ghfake_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

var refMovingOps = []string{"receive-pack", "git/create-ref", "git/update-ref", "git/delete-ref", "pulls/merge"}

func ptrVal[T any](p *T) T {
	var z T
	if p == nil {
		return z
	}
	return *p
}

func rulesetErrorStatus(err error) int {
	var er *github.ErrorResponse
	if errors.As(err, &er) && er.Response != nil {
		return er.Response.StatusCode
	}
	return 0
}

func rulesetErrorDetail(err error) (string, []github.Error) {
	var er *github.ErrorResponse
	if errors.As(err, &er) {
		return er.Message, er.Errors
	}
	return "", nil
}

func TestS13_3_RoundTrip(t *testing.T) {
	env := startEnv(t)
	setupS13Repo(t, env, "acme", "r1")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	appID := app.ID
	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()

	always := github.BypassModeAlways
	prMode := github.BypassModePullRequest
	writeRole := int64(4)
	strict := true
	doNotEnforce := true
	checks := []*github.RuleStatusCheck{
		{Context: "merge-checkers", IntegrationID: &appID},
		{Context: "ci"},
	}
	pullParams := &github.PullRequestRuleParameters{
		AllowedMergeMethods:            []github.PullRequestMergeMethod{github.PullRequestMergeMethodMerge, github.PullRequestMergeMethodSquash},
		DismissStaleReviewsOnPush:      false,
		RequireCodeOwnerReview:         false,
		RequireLastPushApproval:        false,
		RequiredApprovingReviewCount:   0,
		RequiredReviewThreadResolution: false,
	}
	body := baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{
		bypassActor(github.BypassActorTypeIntegration, &appID, always),
		bypassActor(github.BypassActorTypeOrganizationAdmin, nil, prMode),
		bypassActor(github.BypassActorTypeRepositoryRole, &writeRole, always),
	}, &github.RepositoryRulesetRules{
		RequiredStatusChecks: &github.RequiredStatusChecksRuleParameters{
			RequiredStatusChecks:             checks,
			StrictRequiredStatusChecksPolicy: strict,
			DoNotEnforceOnCreate:             &doNotEnforce,
		},
		Deletion:       &github.EmptyRuleParameters{},
		NonFastForward: &github.EmptyRuleParameters{},
		PullRequest:    pullParams,
	})
	created := env.CreateRuleset(t, "alice", "acme", "r1", body)
	if created.GetID() == 0 {
		t.Fatal("created ruleset has no id")
	}
	id := created.GetID()

	checkCreated := func(label string, rs *github.RepositoryRuleset, name string, strict, doNotEnforce bool, checks []*github.RuleStatusCheck, methods []github.PullRequestMergeMethod) {
		t.Helper()
		if rs.GetName() != name || ptrVal(rs.GetTarget()) != github.RulesetTargetBranch || ptrVal(rs.GetSourceType()) != github.RulesetSourceTypeRepository || rs.GetSource() != "acme/r1" || rs.GetEnforcement() != github.RulesetEnforcementActive {
			t.Errorf("%s metadata = name %q target %q source_type %q source %q enforcement %q", label, rs.GetName(), ptrVal(rs.GetTarget()), ptrVal(rs.GetSourceType()), rs.GetSource(), rs.GetEnforcement())
		}
		if rs.GetNodeID() == "" || rs.GetLinks() == nil || rs.GetLinks().GetSelf().GetHRef() == "" || rs.GetLinks().GetHTML().GetHRef() == "" || ptrVal(rs.GetCurrentUserCanBypass()) == "" || rs.GetCreatedAt().IsZero() || rs.GetUpdatedAt().IsZero() {
			t.Errorf("%s missing response fields: %+v", label, rs)
		}
		if rs.Conditions == nil || rs.Conditions.RefName == nil {
			t.Fatalf("%s missing conditions", label)
		}
		if len(rs.Conditions.RefName.Include) != 1 || rs.Conditions.RefName.Include[0] != "~DEFAULT_BRANCH" {
			t.Errorf("%s include = %v", label, rs.Conditions.RefName.Include)
		}
		if len(rs.BypassActors) != 3 {
			t.Fatalf("%s bypass actors = %d, want 3", label, len(rs.BypassActors))
		}
		if ptrVal(rs.BypassActors[0].GetActorType()) != github.BypassActorTypeIntegration || rs.BypassActors[0].GetActorID() != appID || ptrVal(rs.BypassActors[0].GetBypassMode()) != always {
			t.Errorf("%s integration actor = %+v", label, rs.BypassActors[0])
		}
		if ptrVal(rs.BypassActors[1].GetActorType()) != github.BypassActorTypeOrganizationAdmin || ptrVal(rs.BypassActors[1].GetBypassMode()) != prMode {
			t.Errorf("%s org admin actor = %+v", label, rs.BypassActors[1])
		}
		if ptrVal(rs.BypassActors[2].GetActorType()) != github.BypassActorTypeRepositoryRole || rs.BypassActors[2].GetActorID() != writeRole || ptrVal(rs.BypassActors[2].GetBypassMode()) != always {
			t.Errorf("%s repo role actor = %+v", label, rs.BypassActors[2])
		}
		if rs.Rules == nil {
			t.Fatalf("%s missing rules", label)
		}
		if rs.Rules.Deletion == nil || rs.Rules.NonFastForward == nil {
			t.Errorf("%s missing deletion/non_fast_forward rules: %+v", label, rs.Rules)
		}
		rsc := rs.Rules.RequiredStatusChecks
		if rsc == nil || len(rsc.RequiredStatusChecks) != len(checks) || rsc.StrictRequiredStatusChecksPolicy != strict {
			t.Fatalf("%s required_status_checks = %+v", label, rsc)
		}
		if rsc.RequiredStatusChecks[0].GetContext() != "merge-checkers" || rsc.RequiredStatusChecks[0].IntegrationID == nil || *rsc.RequiredStatusChecks[0].IntegrationID != appID {
			t.Errorf("%s check[0] = %+v", label, rsc.RequiredStatusChecks[0])
		}
		if rsc.RequiredStatusChecks[1].GetContext() != "ci" || rsc.RequiredStatusChecks[1].IntegrationID != nil {
			t.Errorf("%s check[1] = %+v", label, rsc.RequiredStatusChecks[1])
		}
		if (rsc.DoNotEnforceOnCreate != nil) != doNotEnforce {
			t.Errorf("%s do_not_enforce_on_create pointer = %v, want %v", label, rsc.DoNotEnforceOnCreate, doNotEnforce)
		} else if doNotEnforce && !*rsc.DoNotEnforceOnCreate {
			t.Errorf("%s do_not_enforce_on_create = false", label)
		}
		if rs.Rules.PullRequest == nil {
			t.Fatalf("%s missing pull_request rule", label)
		}
		pr := rs.Rules.PullRequest
		if len(pr.AllowedMergeMethods) != len(methods) {
			t.Fatalf("%s allowed methods = %v, want %v", label, pr.AllowedMergeMethods, methods)
		}
		for i := range methods {
			if pr.AllowedMergeMethods[i] != methods[i] {
				t.Errorf("%s allowed method %d = %v, want %v", label, i, pr.AllowedMergeMethods[i], methods[i])
			}
		}
		if pr.DismissStaleReviewsOnPush || pr.RequireCodeOwnerReview || pr.RequireLastPushApproval || pr.RequiredApprovingReviewCount != 0 || pr.RequiredReviewThreadResolution {
			t.Errorf("%s pull_request review fields = %+v", label, pr)
		}
	}
	checkCreated("create", created, "gate", true, true, checks, []github.PullRequestMergeMethod{github.PullRequestMergeMethodMerge, github.PullRequestMergeMethodSquash})

	got, _, err := client.Repositories.GetRuleset(ctx, "acme", "r1", id, false)
	if err != nil {
		t.Fatalf("GetRuleset: %v", err)
	}
	checkCreated("get", got, "gate", true, true, checks, []github.PullRequestMergeMethod{github.PullRequestMergeMethodMerge, github.PullRequestMergeMethodSquash})
	list, _, err := client.Repositories.GetAllRulesets(ctx, "acme", "r1", nil)
	if err != nil || len(list) != 1 || list[0].GetID() != id {
		t.Fatalf("GetAllRulesets = %+v, err=%v", list, err)
	}

	updatedBody := baseRuleset("gate2", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{
		bypassActor(github.BypassActorTypeRepositoryRole, &writeRole, always),
	}, &github.RepositoryRulesetRules{
		RequiredStatusChecks: &github.RequiredStatusChecksRuleParameters{
			RequiredStatusChecks:             []*github.RuleStatusCheck{{Context: "ci"}},
			StrictRequiredStatusChecksPolicy: false,
		},
		Deletion:       &github.EmptyRuleParameters{},
		NonFastForward: &github.EmptyRuleParameters{},
		PullRequest: &github.PullRequestRuleParameters{
			AllowedMergeMethods: []github.PullRequestMergeMethod{github.PullRequestMergeMethodRebase},
		},
	})
	updatedBody.Conditions.RefName.Exclude = []string{"refs/heads/tmp/*"}
	updated, _, err := client.Repositories.UpdateRuleset(ctx, "acme", "r1", id, updatedBody)
	if err != nil {
		t.Fatalf("UpdateRuleset: %v", err)
	}
	if updated.GetName() != "gate2" || len(updated.Conditions.RefName.Exclude) != 1 || updated.Conditions.RefName.Exclude[0] != "refs/heads/tmp/*" {
		t.Errorf("updated = name %q exclude %v", updated.GetName(), updated.Conditions.RefName.Exclude)
	}
	if updated.Rules.RequiredStatusChecks.StrictRequiredStatusChecksPolicy != false || len(updated.Rules.RequiredStatusChecks.RequiredStatusChecks) != 1 {
		t.Errorf("updated required checks = %+v", updated.Rules.RequiredStatusChecks)
	}
	if len(updated.Rules.PullRequest.AllowedMergeMethods) != 1 || updated.Rules.PullRequest.AllowedMergeMethods[0] != github.PullRequestMergeMethodRebase {
		t.Errorf("updated pull_request = %+v", updated.Rules.PullRequest)
	}
	if len(updated.BypassActors) != 1 || ptrVal(updated.BypassActors[0].GetActorType()) != github.BypassActorTypeRepositoryRole {
		t.Errorf("updated bypass actors = %+v", updated.BypassActors)
	}

	if _, err := client.Repositories.DeleteRuleset(ctx, "acme", "r1", id); err != nil {
		t.Fatalf("DeleteRuleset: %v", err)
	}
	if _, resp, err := client.Repositories.GetRuleset(ctx, "acme", "r1", id, false); err == nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("GetRuleset after delete: err=%v resp=%v, want 404", err, resp)
	}
	empty, _, err := client.Repositories.GetAllRulesets(ctx, "acme", "r1", nil)
	if err != nil || len(empty) != 0 {
		t.Errorf("GetAllRulesets after delete = %v, err=%v", empty, err)
	}

	// Refusals: unsupported rule types, unsupported fields, target, enforcement, bypass actors.
	expect422 := func(name string, rs github.RepositoryRuleset, wantField string) {
		t.Helper()
		_, resp, err := client.Repositories.CreateRuleset(ctx, "acme", "r1", rs)
		if err == nil || resp == nil || resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s: err=%v resp=%v, want 422", name, err, resp)
			return
		}
		if wantField != "" && !strings.Contains(err.Error(), wantField) {
			// go-github's ErrorResponse error string doesn't include error item fields;
			// fetch the response body details through the ErrorResponse when present.
			var er *github.ErrorResponse
			if errors.As(err, &er) {
				found := strings.Contains(er.Message, wantField)
				for _, item := range er.Errors {
					if strings.Contains(item.Message, wantField) || strings.Contains(item.Field, wantField) {
						found = true
					}
				}
				if !found {
					t.Errorf("%s: error does not name %q: %+v", name, wantField, er)
				}
			}
		}
	}
	expect422("creation_rule", baseRuleset("x", []string{"~DEFAULT_BRANCH"}, nil, &github.RepositoryRulesetRules{Creation: &github.EmptyRuleParameters{}}), "type")
	expect422("update_rule", baseRuleset("x", []string{"~DEFAULT_BRANCH"}, nil, &github.RepositoryRulesetRules{Update: &github.UpdateRuleParameters{}}), "type")
	expect422("required_signatures_rule", baseRuleset("x", []string{"~DEFAULT_BRANCH"}, nil, &github.RepositoryRulesetRules{RequiredSignatures: &github.EmptyRuleParameters{}}), "type")
	targetTag := github.RulesetTargetTag
	tagRS := baseRuleset("x", []string{"refs/tags/*"}, nil, &github.RepositoryRulesetRules{Deletion: &github.EmptyRuleParameters{}})
	tagRS.Target = &targetTag
	expect422("target_tag", tagRS, "target")
	evalRS := baseRuleset("x", []string{"~DEFAULT_BRANCH"}, nil, &github.RepositoryRulesetRules{Deletion: &github.EmptyRuleParameters{}})
	evalRS.Enforcement = github.RulesetEnforcementEvaluate
	expect422("enforcement_evaluate", evalRS, "enforcement")
	teamActor := int64(1)
	expect422("team_actor", baseRuleset("x", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{
		bypassActor(github.BypassActorTypeTeam, &teamActor, always),
	}, &github.RepositoryRulesetRules{Deletion: &github.EmptyRuleParameters{}}), "actor_type")
	expect422("deploy_key_actor", baseRuleset("x", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{
		bypassActor(github.BypassActorTypeDeployKey, nil, always),
	}, &github.RepositoryRulesetRules{Deletion: &github.EmptyRuleParameters{}}), "actor_type")
	expect422("exempt_bypass_mode", baseRuleset("x", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{
		bypassActor(github.BypassActorTypeOrganizationAdmin, nil, github.BypassModeExempt),
	}, &github.RepositoryRulesetRules{Deletion: &github.EmptyRuleParameters{}}), "bypass_mode")
	badRole := int64(3)
	expect422("bad_repo_role", baseRuleset("x", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{
		bypassActor(github.BypassActorTypeRepositoryRole, &badRole, always),
	}, &github.RepositoryRulesetRules{Deletion: &github.EmptyRuleParameters{}}), "actor_id")
	prTrue := baseRuleset("x", []string{"~DEFAULT_BRANCH"}, nil, &github.RepositoryRulesetRules{PullRequest: &github.PullRequestRuleParameters{
		AllowedMergeMethods:          []github.PullRequestMergeMethod{github.PullRequestMergeMethodMerge},
		DismissStaleReviewsOnPush:    true,
		RequiredApprovingReviewCount: 0,
	}})
	expect422("dismiss_stale_reviews_true", prTrue, "dismiss_stale_reviews_on_push")
	prCount := baseRuleset("x", []string{"~DEFAULT_BRANCH"}, nil, &github.RepositoryRulesetRules{PullRequest: &github.PullRequestRuleParameters{
		AllowedMergeMethods:          []github.PullRequestMergeMethod{github.PullRequestMergeMethodMerge},
		RequiredApprovingReviewCount: 2,
	}})
	expect422("review_count_nonzero", prCount, "required_approving_review_count")

	// Raw request checks for unsupported parameters and unknown top-level keys.
	postRaw := func(name string, body map[string]any, wantField string) {
		t.Helper()
		res := doAPI(t, env, "POST", "/repos/acme/r1/rulesets", env.Token(t, "alice"), nil, body)
		if res.Status != http.StatusUnprocessableEntity {
			t.Errorf("%s: status=%d body=%s, want 422", name, res.Status, res.Body)
			return
		}
		if wantField != "" && !strings.Contains(string(res.Body), wantField) {
			t.Errorf("%s: body does not name %q: %s", name, wantField, res.Body)
		}
	}
	postRaw("unknown_top_field", map[string]any{"name": "x", "enforcement": "active", "bogus": true}, "bogus")
	postRaw("required_reviewers_field", map[string]any{
		"name": "x", "enforcement": "active",
		"rules": []any{map[string]any{"type": "pull_request", "parameters": map[string]any{
			"required_reviewers": []any{},
		}}},
	}, "required_reviewers")
	postRaw("unknown_rule_type", map[string]any{
		"name": "x", "enforcement": "active",
		"rules": []any{map[string]any{"type": "merge_queue"}},
	}, "type")
}

func TestS13_3_Enforcement(t *testing.T) {
	t.Run("deletion", func(t *testing.T) {
		env := startEnv(t)
		setupS13Repo(t, env, "acme", "r1")
		env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("no-delete", []string{"~DEFAULT_BRANCH"}, nil,
			&github.RepositoryRulesetRules{Deletion: &github.EmptyRuleParameters{}}))
		push := env.DeleteBranch(t, "alice", "acme", "r1", "main")
		if !push.Rejected || push.Reason != "Cannot delete this branch" {
			t.Fatalf("git push --delete main: rejected=%v reason=%q out=%s", push.Rejected, push.Reason, push.Output)
		}
		client := env.Client(t, env.Token(t, "alice"))
		resp, err := client.Git.DeleteRef(context.Background(), "acme", "r1", "heads/main")
		if err == nil || resp == nil || resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("API delete ref: err=%v resp=%v, want 422", err, resp)
		}
		if msg, _ := rulesetErrorDetail(err); msg != "Cannot delete this branch" {
			t.Errorf("API delete refusal message = %q, want Cannot delete this branch", msg)
		}
		if bareRef(t, env, "acme", "r1", "refs/heads/main") == "" {
			t.Error("main branch was deleted")
		}
	})

	t.Run("non_fast_forward", func(t *testing.T) {
		env := startEnv(t)
		mainSHA := setupS13Repo(t, env, "acme", "r1")
		env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("no-force", []string{"~DEFAULT_BRANCH"}, nil,
			&github.RepositoryRulesetRules{NonFastForward: &github.EmptyRuleParameters{}}))
		orphan := env.PushNewRoot(t, "alice", "acme", "r1", "rewrite", map[string]any{"rewrite.txt": "new\n"}, "rewrite")
		if orphan.Err != nil || orphan.Rejected {
			t.Fatalf("push orphan branch: %v %s", orphan.Err, orphan.Output)
		}
		push := env.PushExisting(t, "alice", "acme", "r1", "rewrite", "main", true)
		if !push.Rejected || push.Reason != "Cannot force-push to this branch" {
			t.Fatalf("force push main: rejected=%v reason=%q out=%s", push.Rejected, push.Reason, push.Output)
		}
		client := env.Client(t, env.Token(t, "alice"))
		_, resp, err := client.Git.UpdateRef(context.Background(), "acme", "r1", "heads/main", github.UpdateRef{SHA: orphan.SHA, Force: github.Bool(true)})
		if err == nil || resp == nil || resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("API force update ref: err=%v resp=%v, want 422", err, resp)
		}
		if msg, _ := rulesetErrorDetail(err); msg != "Cannot force-push to this branch" {
			t.Errorf("API update refusal message = %q, want Cannot force-push to this branch", msg)
		}
		if got := bareRef(t, env, "acme", "r1", "refs/heads/main"); got != mainSHA {
			t.Errorf("main moved to %s, want %s", got, mainSHA)
		}
	})

	t.Run("pull_request", func(t *testing.T) {
		env := startEnv(t)
		mainSHA := setupS13Repo(t, env, "acme", "r1")
		env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("pr-only", []string{"~DEFAULT_BRANCH"}, nil,
			&github.RepositoryRulesetRules{PullRequest: &github.PullRequestRuleParameters{
				AllowedMergeMethods: []github.PullRequestMergeMethod{github.PullRequestMergeMethodMerge, github.PullRequestMergeMethodSquash, github.PullRequestMergeMethodRebase},
			}}))
		push := env.PushResult(t, "alice", "acme", "r1", "main", map[string]any{"direct.txt": "direct\n"}, "direct")
		if !push.Rejected || push.Reason != "Changes must be made through a pull request." {
			t.Fatalf("direct push main: rejected=%v reason=%q out=%s", push.Rejected, push.Reason, push.Output)
		}
		if got := bareRef(t, env, "acme", "r1", "refs/heads/main"); got != mainSHA {
			t.Fatalf("main moved after refused direct push: %s", got)
		}
		featureSHA := env.Push(t, "writer", "acme", "r1", "feature", map[string]any{"feature.txt": "feature\n"}, "feature")
		if got := bareRef(t, env, "acme", "r1", "refs/heads/feature"); got != featureSHA {
			t.Fatalf("feature = %s, want %s", got, featureSHA)
		}
	})

	t.Run("required_status_checks_on_push", func(t *testing.T) {
		env := startEnv(t)
		mainSHA := setupS13Repo(t, env, "acme", "r1")
		app, checks, _ := appWithChecks(t, env, "acme", nil)
		appID := app.ID
		env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("checks", []string{"~DEFAULT_BRANCH"}, nil,
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appID}}, false, nil)))
		sideSHA := env.Push(t, "writer", "acme", "r1", "side", map[string]any{"side.txt": "side\n"}, "side")
		refused := env.PushExisting(t, "writer", "acme", "r1", "side", "main", false)
		if !refused.Rejected || refused.Reason != `Required status check "merge-checkers" is expected.` {
			t.Fatalf("push side to main before check: rejected=%v reason=%q out=%s", refused.Rejected, refused.Reason, refused.Output)
		}
		if got := bareRef(t, env, "acme", "r1", "refs/heads/main"); got != mainSHA {
			t.Fatalf("main moved before passing check: %s", got)
		}
		createCheckRun(t, checks, "acme", "r1", "merge-checkers", sideSHA, "completed", "success")
		accepted := env.PushExisting(t, "writer", "acme", "r1", "side", "main", false)
		if accepted.Err != nil || accepted.Rejected {
			t.Fatalf("push side to main after check: %v %s", accepted.Err, accepted.Output)
		}
		if got := bareRef(t, env, "acme", "r1", "refs/heads/main"); got != sideSHA {
			t.Fatalf("main = %s, want %s", got, sideSHA)
		}
	})

	t.Run("do_not_enforce_on_create", func(t *testing.T) {
		env := startEnv(t)
		setupS13Repo(t, env, "acme", "r1")
		app, _, _ := appWithChecks(t, env, "acme", nil)
		appID := app.ID
		yes := true
		env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("release-checks", []string{"refs/heads/release/*"}, nil,
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appID}}, false, &yes)))
		first := env.PushResult(t, "writer", "acme", "r1", "release/one", map[string]any{"a.txt": "one\n"}, "one")
		if first.Err != nil || first.Rejected {
			t.Fatalf("create release branch: %v %s", first.Err, first.Output)
		}
		second := env.PushResult(t, "writer", "acme", "r1", "release/one", map[string]any{"a.txt": "two\n"}, "two")
		if !second.Rejected || second.Reason != `Required status check "merge-checkers" is expected.` {
			t.Fatalf("update release branch without check: rejected=%v reason=%q out=%s", second.Rejected, second.Reason, second.Output)
		}
		if got := bareRef(t, env, "acme", "r1", "refs/heads/release/one"); got != first.SHA {
			t.Fatalf("release branch = %s, want %s", got, first.SHA)
		}
	})
	t.Run("strict_required_status_checks_policy", func(t *testing.T) {
		env := startEnv(t)
		setupS13Repo(t, env, "acme", "r1")
		app, checks, _ := appWithChecks(t, env, "acme", nil)
		featureSHA := env.Push(t, "writer", "acme", "r1", "feature", map[string]any{"feature.txt": "feature\n"}, "feature")
		appID := app.ID
		env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("strict", []string{"~DEFAULT_BRANCH"}, nil,
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appID}}, true, nil)))
		createCheckRun(t, checks, "acme", "r1", "merge-checkers", featureSHA, "completed", "success")
		// Advance main with a checked commit on a side branch.
		sideSHA := env.Push(t, "writer", "acme", "r1", "side", map[string]any{"side.txt": "side\n"}, "side")
		createCheckRun(t, checks, "acme", "r1", "merge-checkers", sideSHA, "completed", "success")
		if res := env.PushExisting(t, "writer", "acme", "r1", "side", "main", false); res.Err != nil || res.Rejected {
			t.Fatalf("advance main with checked commit: %v %s", res.Err, res.Output)
		}
		writer := env.Client(t, env.Token(t, "writer"))
		pr, _, err := writer.PullRequests.Create(context.Background(), "acme", "r1", github.CreatePullRequest{Title: github.String("f"), Head: "feature", Base: "main"})
		if err != nil {
			t.Fatalf("create PR: %v", err)
		}
		if _, status, err := mergePR(writer, "acme", "r1", pr.GetNumber(), nil); status != http.StatusMethodNotAllowed || err == nil {
			t.Fatalf("strict merge with stale base: status=%d err=%v, want 405", status, err)
		}
	})

}

func TestS13_3_RefUpdateBypass(t *testing.T) {
	t.Run("required_status_checks_same_reason", func(t *testing.T) {
		env := startEnv(t)
		mainSHA := setupS13Repo(t, env, "acme", "r1")
		app, _, _ := appWithChecks(t, env, "acme", nil)
		sideSHA := env.Push(t, "writer", "acme", "r1", "side", map[string]any{"side.txt": "side\n"}, "side")
		featureSHA := env.Push(t, "writer", "acme", "r1", "feature", map[string]any{"feature.txt": "feature\n"}, "feature")
		appID := app.ID
		env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("checks", []string{"~ALL"}, nil,
			requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appID}}, false, nil)))
		want := `Required status check "merge-checkers" is expected.`
		client := env.Client(t, env.Token(t, "alice"))
		ctx := context.Background()

		push := env.PushExisting(t, "writer", "acme", "r1", "side", "main", false)
		if !push.Rejected || push.Reason != want {
			t.Errorf("receive-pack reason = %q rejected=%v, want %q", push.Reason, push.Rejected, want)
		}
		_, resp, err := client.Git.CreateRef(ctx, "acme", "r1", github.CreateRef{Ref: "refs/heads/created", SHA: mainSHA})
		if err == nil || resp == nil || resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("create-ref: err=%v resp=%v, want 422", err, resp)
		} else if msg, _ := rulesetErrorDetail(err); msg != want {
			t.Errorf("create-ref reason = %q, want %q", msg, want)
		}
		_, resp, err = client.Git.UpdateRef(ctx, "acme", "r1", "heads/main", github.UpdateRef{SHA: sideSHA, Force: github.Bool(false)})
		if err == nil || resp == nil || resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("update-ref: err=%v resp=%v, want 422", err, resp)
		} else if msg, _ := rulesetErrorDetail(err); msg != want {
			t.Errorf("update-ref reason = %q, want %q", msg, want)
		}
		writer := env.Client(t, env.Token(t, "writer"))
		pr, _, err := writer.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{Title: github.String("f"), Head: "feature", Base: "main"})
		if err != nil {
			t.Fatalf("create PR: %v", err)
		}
		_, status, err := mergePR(writer, "acme", "r1", pr.GetNumber(), nil)
		if status != http.StatusMethodNotAllowed || err == nil {
			t.Errorf("merge: status=%d err=%v, want 405", status, err)
		} else if _, items := rulesetErrorDetail(err); len(items) == 0 || items[0].Message != want {
			t.Errorf("merge reason items = %+v, want %q", items, want)
		}
		if bareRef(t, env, "acme", "r1", "refs/heads/main") != mainSHA || bareRef(t, env, "acme", "r1", "refs/heads/feature") != featureSHA {
			t.Error("refs changed by refused updates")
		}
	})

	t.Run("deletion_same_reason", func(t *testing.T) {
		env := startEnv(t)
		mainSHA := setupS13Repo(t, env, "acme", "r1")
		env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("no-delete", []string{"~DEFAULT_BRANCH"}, nil,
			&github.RepositoryRulesetRules{Deletion: &github.EmptyRuleParameters{}}))
		want := "Cannot delete this branch"
		push := env.DeleteBranch(t, "alice", "acme", "r1", "main")
		if !push.Rejected || push.Reason != want {
			t.Errorf("receive-pack reason = %q rejected=%v, want %q", push.Reason, push.Rejected, want)
		}
		client := env.Client(t, env.Token(t, "alice"))
		_, err := client.Git.DeleteRef(context.Background(), "acme", "r1", "heads/main")
		if err == nil {
			t.Errorf("delete-ref succeeded, want 422")
		} else if msg, _ := rulesetErrorDetail(err); msg != want {
			t.Errorf("delete-ref reason = %q, want %q", msg, want)
		}
		if bareRef(t, env, "acme", "r1", "refs/heads/main") != mainSHA {
			t.Error("main changed after refused deletes")
		}
	})

	t.Run("non_fast_forward_same_reason", func(t *testing.T) {
		env := startEnv(t)
		mainSHA := setupS13Repo(t, env, "acme", "r1")
		env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("no-force", []string{"~DEFAULT_BRANCH"}, nil,
			&github.RepositoryRulesetRules{NonFastForward: &github.EmptyRuleParameters{}}))
		orphan := env.PushNewRoot(t, "alice", "acme", "r1", "rewrite", map[string]any{"encoded": "new\n"}, "rewrite")
		want := "Cannot force-push to this branch"
		push := env.PushExisting(t, "alice", "acme", "r1", "rewrite", "main", true)
		if !push.Rejected || push.Reason != want {
			t.Errorf("receive-pack reason = %q rejected=%v, want %q", push.Reason, push.Rejected, want)
		}
		client := env.Client(t, env.Token(t, "alice"))
		_, resp, err := client.Git.UpdateRef(context.Background(), "acme", "r1", "heads/main", github.UpdateRef{SHA: orphan.SHA, Force: github.Bool(true)})
		if err == nil || resp == nil || resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("update-ref: err=%v resp=%v, want 422", err, resp)
		} else if msg, _ := rulesetErrorDetail(err); msg != want {
			t.Errorf("update-ref reason = %q, want %q", msg, want)
		}
		if bareRef(t, env, "acme", "r1", "refs/heads/main") != mainSHA {
			t.Error("main changed after refused updates")
		}
	})

	t.Run("pull_request_same_reason", func(t *testing.T) {
		env := startEnv(t)
		mainSHA := setupS13Repo(t, env, "acme", "r1")
		sideSHA := env.Push(t, "writer", "acme", "r1", "side", map[string]any{"side.txt": "side\n"}, "side")
		env.Push(t, "writer", "acme", "r1", "feature", map[string]any{"feature.txt": "feature\n"}, "feature")
		env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("pr-only", []string{"~ALL"}, nil,
			&github.RepositoryRulesetRules{PullRequest: &github.PullRequestRuleParameters{
				AllowedMergeMethods: []github.PullRequestMergeMethod{github.PullRequestMergeMethodMerge, github.PullRequestMergeMethodSquash, github.PullRequestMergeMethodRebase},
			}}))
		want := "Changes must be made through a pull request."
		client := env.Client(t, env.Token(t, "alice"))
		ctx := context.Background()
		push := env.PushExisting(t, "writer", "acme", "r1", "side", "main", false)
		if !push.Rejected || push.Reason != want {
			t.Errorf("receive-pack reason = %q rejected=%v, want %q", push.Reason, push.Rejected, want)
		}
		for name, call := range map[string]func() error{
			"create-ref": func() error {
				_, _, err := client.Git.CreateRef(ctx, "acme", "r1", github.CreateRef{Ref: "refs/heads/created", SHA: mainSHA})
				return err
			},
			"update-ref": func() error {
				_, _, err := client.Git.UpdateRef(ctx, "acme", "r1", "heads/main", github.UpdateRef{SHA: sideSHA, Force: github.Bool(false)})
				return err
			},
			"delete-ref": func() error {
				_, err := client.Git.DeleteRef(ctx, "acme", "r1", "heads/main")
				return err
			},
		} {
			err := call()
			if err == nil {
				t.Errorf("%s succeeded, want 422", name)
			} else if msg, _ := rulesetErrorDetail(err); msg != want {
				t.Errorf("%s reason = %q, want %q", name, msg, want)
			}
		}
		if bareRef(t, env, "acme", "r1", "refs/heads/main") != mainSHA {
			t.Error("main changed after refused API updates")
		}
	})

	t.Run("merge_method_must_be_allowed", func(t *testing.T) {
		env := startEnv(t)
		setupS13Repo(t, env, "acme", "r1")
		env.Push(t, "writer", "acme", "r1", "feature", map[string]any{"feature.txt": "feature\n"}, "feature")
		env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("squash-only", []string{"~DEFAULT_BRANCH"}, nil,
			&github.RepositoryRulesetRules{PullRequest: &github.PullRequestRuleParameters{
				AllowedMergeMethods: []github.PullRequestMergeMethod{github.PullRequestMergeMethodSquash},
			}}))
		writer := env.Client(t, env.Token(t, "writer"))
		pr, _, err := writer.PullRequests.Create(context.Background(), "acme", "r1", github.CreatePullRequest{Title: github.String("f"), Head: "feature", Base: "main"})
		if err != nil {
			t.Fatalf("create PR: %v", err)
		}
		_, status, err := mergePR(writer, "acme", "r1", pr.GetNumber(), &github.PullRequestOptions{MergeMethod: "merge"})
		if status != http.StatusMethodNotAllowed || err == nil {
			t.Fatalf("merge with disallowed method: status=%d err=%v, want 405", status, err)
		}
		if _, items := rulesetErrorDetail(err); len(items) == 0 || !strings.Contains(items[0].Message, "not allowed") {
			t.Errorf("merge method refusal items = %+v", items)
		}
		if _, status, err := mergePR(writer, "acme", "r1", pr.GetNumber(), &github.PullRequestOptions{MergeMethod: "squash"}); err != nil || status != http.StatusOK {
			t.Fatalf("squash merge: status=%d err=%v", status, err)
		}
	})
}

func TestS13_3_RefUpdateBypass_MultiRefPushAllOrNothing(t *testing.T) {
	env := startEnv(t)
	mainSHA := setupS13Repo(t, env, "acme", "r1")
	env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("pr-only", []string{"~DEFAULT_BRANCH"}, nil,
		&github.RepositoryRulesetRules{PullRequest: &github.PullRequestRuleParameters{
			AllowedMergeMethods: []github.PullRequestMergeMethod{github.PullRequestMergeMethodMerge, github.PullRequestMergeMethodSquash, github.PullRequestMergeMethodRebase},
		}}))
	// Push a source branch first (allowed: not main), then push it to both ok and main.
	source := env.Push(t, "writer", "acme", "r1", "source", map[string]any{"source.txt": "source\n"}, "source")
	if source == "" {
		t.Fatal("source push failed")
	}
	res := env.PushMany(t, "writer", "acme", "r1", "source", false, "HEAD:refs/heads/ok", "HEAD:refs/heads/main")
	if res.Err == nil {
		t.Fatalf("multi-ref push succeeded, want rejected; output=%s", res.Output)
	}
	if !strings.Contains(res.Output, "Changes must be made through a pull request.") {
		t.Errorf("output missing refused reason: %s", res.Output)
	}
	if !strings.Contains(res.Output, "push declined due to repository rule violations") {
		t.Errorf("output missing declined reason for other ref: %s", res.Output)
	}
	if got := bareRef(t, env, "acme", "r1", "refs/heads/main"); got != mainSHA {
		t.Errorf("main moved to %s, want %s", got, mainSHA)
	}
	client := env.Client(t, env.Token(t, "alice"))
	if _, _, err := client.Git.GetRef(context.Background(), "acme", "r1", "heads/ok"); err == nil {
		t.Error("ok branch was created despite all-or-nothing refusal")
	}
}

func TestS13_3_PushAndMergeRaceNeverMergeUncheckedHead(t *testing.T) {
	env := startEnv(t)
	setupS13Repo(t, env, "acme", "r1")
	app, checks, _ := appWithChecks(t, env, "acme", nil)
	appID := app.ID
	env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, nil,
		requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appID}}, false, nil)))
	writer := env.Client(t, env.Token(t, "writer"))
	for i := 0; i < 4; i++ {
		branch := "race-" + string(rune('a'+i))
		raceFile := "race-" + branch + ".txt"
		checkedHead := env.Push(t, "writer", "acme", "r1", branch, map[string]any{raceFile: "checked\n"}, "checked")
		pr, _, err := writer.PullRequests.Create(context.Background(), "acme", "r1", github.CreatePullRequest{Title: github.String("race"), Head: branch, Base: "main"})
		if err != nil {
			t.Fatalf("create PR: %v", err)
		}
		createCheckRun(t, checks, "acme", "r1", "merge-checkers", checkedHead, "completed", "success")
		start := make(chan struct{})
		pushDone := make(chan ghfaketest.PushOutcome, 1)
		go func() {
			<-start
			pushDone <- env.PushResult(t, "writer", "acme", "r1", branch, map[string]any{raceFile: "unchecked\n"}, "unchecked")
		}()
		type mergeOutcome struct {
			res    *github.PullRequestMergeResult
			status int
			err    error
		}
		mergeDone := make(chan mergeOutcome, 1)
		go func() {
			<-start
			res, status, err := mergePR(writer, "acme", "r1", pr.GetNumber(), nil)
			mergeDone <- mergeOutcome{res: res, status: status, err: err}
		}()
		close(start)
		merge := <-mergeDone
		push := <-pushDone
		if push.Err != nil || push.Rejected {
			t.Fatalf("iteration %d race push failed: %v %s", i, push.Err, push.Output)
		}
		if merge.err == nil && merge.status == http.StatusOK {
			parents := bareCommitParents(t, env, "acme", "r1", merge.res.GetSHA())
			if len(parents) != 2 || parents[1] != checkedHead {
				t.Fatalf("iteration %d merged unchecked head: parents=%v checkedHead=%s pushSHA=%s", i, parents, checkedHead, push.SHA)
			}
		} else {
			if merge.status != http.StatusMethodNotAllowed {
				t.Fatalf("iteration %d merge status=%d err=%v, want 405 or 200", i, merge.status, merge.err)
			}
			gotPR, _, err := writer.PullRequests.Get(context.Background(), "acme", "r1", pr.GetNumber())
			if err != nil {
				t.Fatalf("get PR: %v", err)
			}
			if gotPR.GetMerged() {
				t.Fatalf("iteration %d PR marked merged after refused merge", i)
			}
		}
	}
}

func TestS13_3_GuardNoRefMovesOutsideUpdateRefs(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if name == "refupdate.go" {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		src := string(data)
		for _, forbidden := range []string{`"update-ref"`, `"receive-pack"`} {
			if strings.Contains(src, forbidden) {
				t.Errorf("%s contains %s outside refupdate.go", name, forbidden)
			}
		}
	}
	controlSrc, err := os.ReadFile("control.go")
	if err != nil {
		t.Fatalf("read control.go: %v", err)
	}
	if strings.Contains(string(controlSrc), "refs/heads/") || strings.Contains(string(controlSrc), "refs/tags/") {
		t.Error("control surface mentions ref paths; it must not move refs")
	}
	allowedOps := map[string]bool{}
	for _, op := range refMovingOps {
		allowedOps[op] = true
	}
	for _, route := range ghfake.RoutesForTest() {
		if route.Stub {
			continue
		}
		if route.Permission == "contents" && route.Level == "write" && !allowedOps[route.OperationID] {
			t.Errorf("route %s %s needs contents:write but is not in refMovingOps", route.Method, route.Pattern)
		}
	}
	for _, op := range refMovingOps {
		if op == "receive-pack" {
			continue
		}
		found := false
		for _, route := range ghfake.RoutesForTest() {
			if route.OperationID == op {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("refMovingOps entry %q is not a route in the table", op)
		}
	}
}

var _ = json.Marshal
var _ = filepath.Join
