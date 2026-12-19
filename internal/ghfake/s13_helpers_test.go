package ghfake_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

func baseRuleset(name string, include []string, bypass []*github.BypassActor, rules *github.RepositoryRulesetRules) github.RepositoryRuleset {
	target := github.RulesetTargetBranch
	exclude := []string{}
	return github.RepositoryRuleset{
		Name:        name,
		Target:      &target,
		Enforcement: github.RulesetEnforcementActive,
		Conditions: &github.RepositoryRulesetConditions{
			RefName: &github.RepositoryRulesetRefConditionParameters{Include: include, Exclude: exclude},
		},
		BypassActors: bypass,
		Rules:        rules,
	}
}

func bypassActor(actorType github.BypassActorType, actorID *int64, mode github.BypassMode) *github.BypassActor {
	return &github.BypassActor{ActorType: &actorType, ActorID: actorID, BypassMode: &mode}
}

func requiredChecksRule(checks []*github.RuleStatusCheck, strict bool, doNotEnforceOnCreate *bool) *github.RepositoryRulesetRules {
	return &github.RepositoryRulesetRules{
		RequiredStatusChecks: &github.RequiredStatusChecksRuleParameters{
			RequiredStatusChecks:             checks,
			StrictRequiredStatusChecksPolicy: strict,
			DoNotEnforceOnCreate:             doNotEnforceOnCreate,
		},
	}
}

func bareRef(t *testing.T, env *ghfaketest.Env, owner, repo, ref string) string {
	t.Helper()
	dir := filepath.Join(env.Dir, "repos", strings.ToLower(owner), strings.ToLower(repo)+".git")
	return strings.TrimSpace(localGit(t, "", "-C", dir, "rev-parse", ref))
}

func bareCommitParents(t *testing.T, env *ghfaketest.Env, owner, repo, sha string) []string {
	t.Helper()
	dir := filepath.Join(env.Dir, "repos", strings.ToLower(owner), strings.ToLower(repo)+".git")
	out := strings.TrimSpace(localGit(t, "", "-C", dir, "show", "-s", "--format=%P", sha))
	if out == "" {
		return nil
	}
	return strings.Fields(out)
}

func mergePR(client *github.Client, owner, repo string, number int, opts *github.PullRequestOptions) (*github.PullRequestMergeResult, int, error) {
	res, resp, err := client.PullRequests.Merge(context.Background(), owner, repo, number, "", opts)
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	return res, status, err
}

func setupS13Repo(t *testing.T, env *ghfaketest.Env, org, repo string) (mainSHA string) {
	t.Helper()
	env.CreateOrg(t, org)
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", org, "owner")
	env.User(t, "writer")
	env.User(t, "admin")
	env.CreateRepo(t, org, repo, true)
	env.SetRepoRole(t, "writer", org, repo, "write")
	env.SetRepoRole(t, "admin", org, repo, "admin")
	return env.Push(t, "alice", org, repo, "main", map[string]any{"README.md": "base\n"}, "base")
}

func appWithChecks(t *testing.T, env *ghfaketest.Env, org string, repos []string) (*ghfaketest.App, *github.Client, int64) {
	t.Helper()
	app := env.NewApp(t, map[string]string{
		"checks":        "write",
		"contents":      "write",
		"pull_requests": "write",
		"metadata":      "read",
	})
	inst := env.InstallApp(t, app, org, repos, nil)
	minter := newTokenMinter(t, env, app, inst.ID)
	client := env.Client(t, minter.token(map[string]string{"checks": "write"}, []string{"r1"}))
	return app, client, inst.ID
}

func createCheckRun(t *testing.T, client *github.Client, owner, repo, name, sha, status, conclusion string) *github.CreateCheckRunOptions {
	t.Helper()
	opts := github.CreateCheckRunOptions{Name: name, HeadSHA: sha}
	if status != "" {
		opts.Status = github.String(status)
	}
	if conclusion != "" {
		opts.Conclusion = github.String(conclusion)
	}
	if _, _, err := client.Checks.CreateCheckRun(context.Background(), owner, repo, opts); err != nil {
		t.Fatalf("CreateCheckRun(%s %s %s): %v", name, sha, conclusion, err)
	}
	return &opts
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func flush(t *testing.T, env *ghfaketest.Env) {
	t.Helper()
	if err := env.Fake.FlushWebhooks(context.Background()); err != nil {
		t.Fatalf("FlushWebhooks: %v", err)
	}
}

var _ = fmt.Sprintf
