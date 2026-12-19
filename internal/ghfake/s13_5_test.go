package ghfake_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

func gitEnvForToken(home, token string) []string {
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
	return []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"HOME=" + home,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.extraHeader",
		"GIT_CONFIG_VALUE_0=Authorization: " + auth,
		"PATH=" + os.Getenv("PATH"),
	}
}

func runTestGit(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func seedIdenticalCommits(t *testing.T, env *ghfaketest.Env, login, branch, message string, targets [][2]string) (sha string) {
	t.Helper()
	work := filepath.Join(t.TempDir(), "shared")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(filepath.Dir(work), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	genv := gitEnvForToken(home, env.Token(t, login))
	runTestGit(t, work, genv, "init", "-q", "-b", "main")
	runTestGit(t, work, genv, "config", "user.name", login)
	runTestGit(t, work, genv, "config", "user.email", login+"@ghfake.local")
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, work, genv, "add", "-A")
	runTestGit(t, work, genv, "commit", "-q", "-m", message)
	sha = strings.TrimSpace(runTestGit(t, work, genv, "rev-parse", "HEAD"))
	for i, target := range targets {
		remote := "r" + string(rune('0'+i))
		runTestGit(t, work, genv, "remote", "add", remote, env.GitURL+target[0]+"/"+target[1]+".git")
		runTestGit(t, work, genv, "push", "-q", remote, "HEAD:refs/heads/"+branch)
	}
	return sha
}

func TestS13_5_RulesetsScopedToRepo(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.CreateOrg(t, "other")
	env.User(t, "alice")
	env.User(t, "writer")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.SetOrgRole(t, "alice", "other", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.CreateRepo(t, "acme", "r2", true)
	env.CreateRepo(t, "other", "r3", true)
	env.SetRepoRole(t, "writer", "acme", "r1", "write")
	env.SetRepoRole(t, "writer", "acme", "r2", "write")
	alice := env.Client(t, env.Token(t, "alice"))
	writer := env.Client(t, env.Token(t, "writer"))
	ctx := context.Background()

	shared := seedIdenticalCommits(t, env, "alice", "main", "base", [][2]string{{"acme", "r1"}, {"acme", "r2"}, {"other", "r3"}})
	// Push a shared feature commit to all three repos from the same local tree.
	work := filepath.Join(t.TempDir(), "feature")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(filepath.Dir(work), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	genv := gitEnvForToken(home, env.Token(t, "alice"))
	runTestGit(t, work, genv, "init", "-q", "-b", "feature")
	runTestGit(t, work, genv, "config", "user.name", "alice")
	runTestGit(t, work, genv, "config", "user.email", "alice@ghfake.local")
	targets := [][2]string{{"acme", "r1"}, {"acme", "r2"}, {"other", "r3"}}
	for i, target := range targets {
		runTestGit(t, work, genv, "remote", "add", "r"+string(rune('0'+i)), env.GitURL+target[0]+"/"+target[1]+".git")
	}
	runTestGit(t, work, genv, "fetch", "-q", "r0", "main")
	runTestGit(t, work, genv, "reset", "--hard", "FETCH_HEAD")
	if err := os.WriteFile(filepath.Join(work, "feature.txt"), []byte("feature\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, work, genv, "add", "-A")
	runTestGit(t, work, genv, "commit", "-q", "-m", "feature")
	featureSHA := strings.TrimSpace(runTestGit(t, work, genv, "rev-parse", "HEAD"))
	if featureSHA == shared {
		t.Fatal("feature commit has same SHA as base")
	}
	for i := range targets {
		runTestGit(t, work, genv, "push", "-q", "r"+string(rune('0'+i)), "HEAD:refs/heads/feature")
	}

	appA := env.NewApp(t, ghfaketest.DesignPermissions())
	instAcme := env.InstallApp(t, appA, "acme", nil, nil)
	_ = env.InstallApp(t, appA, "other", nil, nil)
	appID := appA.ID
	rs := env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, nil,
		requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appID}}, false, nil)))

	// GET rulesets on B is empty; A's ruleset id is 404 on B.
	listB, _, err := alice.Repositories.GetAllRulesets(ctx, "acme", "r2", nil)
	if err != nil || len(listB) != 0 {
		t.Fatalf("rulesets on r2 = %+v, err=%v, want empty", listB, err)
	}
	if _, resp, err := alice.Repositories.GetRuleset(ctx, "acme", "r2", rs.GetID(), false); err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("get A ruleset on r2: err=%v resp=%v, want 404", err, resp)
	}

	// Ruleset on A does not affect pushes or merges on B or C.
	env.Push(t, "writer", "acme", "r2", "main", map[string]any{"b.txt": "b\n"}, "B push")
	env.Push(t, "alice", "other", "r3", "main", map[string]any{"c.txt": "c\n"}, "C push")
	// A direct push to A without a check is refused, showing the rule is active on A.
	refused := env.PushResult(t, "writer", "acme", "r1", "main", map[string]any{"a.txt": "a\n"}, "A push")
	if !refused.Rejected || !strings.Contains(refused.Reason, "Required status check") {
		t.Fatalf("direct push to r1 without check: rejected=%v reason=%q", refused.Rejected, refused.Reason)
	}

	prB, _, err := writer.PullRequests.Create(ctx, "acme", "r2", github.CreatePullRequest{Title: github.String("B"), Head: "feature", Base: "main"})
	if err != nil {
		t.Fatalf("create PR B: %v", err)
	}
	if _, status, err := mergePR(writer, "acme", "r2", prB.GetNumber(), nil); err != nil || status != http.StatusOK {
		t.Fatalf("merge PR B: status=%d err=%v", status, err)
	}
	prC, _, err := alice.PullRequests.Create(ctx, "other", "r3", github.CreatePullRequest{Title: github.String("C"), Head: "feature", Base: "main"})
	if err != nil {
		t.Fatalf("create PR C: %v", err)
	}
	if _, status, err := mergePR(alice, "other", "r3", prC.GetNumber(), nil); err != nil || status != http.StatusOK {
		t.Fatalf("merge PR C: status=%d err=%v", status, err)
	}

	// Same commit SHA exists in A and B; a passing check posted only in B does not satisfy A.
	if got := bareRef(t, env, "acme", "r1", "refs/heads/feature"); got != featureSHA {
		t.Fatalf("r1 feature = %s, want shared SHA %s", got, featureSHA)
	}
	if got := bareRef(t, env, "acme", "r2", "refs/heads/feature"); got != featureSHA {
		t.Fatalf("r2 feature = %s, want shared SHA %s", got, featureSHA)
	}
	minter := newTokenMinter(t, env, appA, instAcme.ID)
	checksB := env.Client(t, minter.token(map[string]string{"checks": "write"}, []string{"r2"}))
	createCheckRun(t, checksB, "acme", "r2", "merge-checkers", featureSHA, "completed", "success")

	prA, _, err := writer.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{Title: github.String("A"), Head: "feature", Base: "main"})
	if err != nil {
		t.Fatalf("create PR A: %v", err)
	}
	if _, status, _ := mergePR(writer, "acme", "r1", prA.GetNumber(), nil); status != http.StatusMethodNotAllowed {
		t.Fatalf("merge PR A satisfied by check in B: status=%d, want 405", status)
	}
	if got := bareRef(t, env, "acme", "r1", "refs/heads/main"); got != shared {
		t.Fatalf("r1 main moved to %s, want %s", got, shared)
	}
	checksA := env.Client(t, minter.token(map[string]string{"checks": "write"}, []string{"r1"}))
	createCheckRun(t, checksA, "acme", "r1", "merge-checkers", featureSHA, "completed", "success")
	if _, status, err := mergePR(writer, "acme", "r1", prA.GetNumber(), nil); err != nil || status != http.StatusOK {
		t.Fatalf("merge PR A after check in A: status=%d err=%v", status, err)
	}
}
