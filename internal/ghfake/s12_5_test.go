package ghfake_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

func TestS_12_5_InProcessStatePersists(t *testing.T) {
	dir := t.TempDir()
	env := startEnvConfig(t, ghfake.Config{StateDir: dir})
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	featureSHA := env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"README.md": "feature\n"}, "feature")
	aliceToken := env.Token(t, "alice")
	aliceClient := env.Client(t, aliceToken)
	if _, _, err := aliceClient.PullRequests.Create(context.Background(), "acme", "r1", github.CreatePullRequest{
		Title: github.String("Persist me"), Head: "feature", Base: "main",
	}); err != nil {
		t.Fatalf("create PR: %v", err)
	}
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	inst := env.InstallApp(t, app, "acme", nil, nil)
	jwtClient := env.Client(t, ghfaketest.AppJWT(app, time.Now()))
	tokResp, _, err := jwtClient.Apps.CreateInstallationToken(context.Background(), inst.ID, &github.InstallationTokenOptions{
		Permissions: &github.InstallationPermissions{Checks: github.String("write"), Contents: github.String("read")},
	})
	if err != nil {
		t.Fatalf("mint installation token: %v", err)
	}
	instToken := tokResp.GetToken()
	run, _, err := env.Client(t, instToken).Checks.CreateCheckRun(context.Background(), "acme", "r1", github.CreateCheckRunOptions{
		Name: "merge-checkers", HeadSHA: featureSHA, Status: github.String("completed"), Conclusion: github.String("success"),
	})
	if err != nil {
		t.Fatalf("create check run: %v", err)
	}
	runID := run.GetID()

	stateInfo, err := os.Stat(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("stat state.json: %v", err)
	}
	if stateInfo.Mode().Perm() != 0o600 {
		t.Errorf("state.json mode = %o, want 0600", stateInfo.Mode().Perm())
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Errorf("state dir mode = %o, want 0700", dirInfo.Mode().Perm())
	}

	env.Server.Close()
	if err := env.Fake.Close(); err != nil {
		t.Fatalf("close first fake: %v", err)
	}

	env2 := ghfaketest.StartWithConfig(t, ghfake.Config{StateDir: dir})
	client2 := env2.Client(t, aliceToken)
	repo, _, err := client2.Repositories.Get(context.Background(), "acme", "r1")
	if err != nil || repo.GetFullName() != "acme/r1" {
		t.Fatalf("repo after reopen: repo=%v err=%v", repo, err)
	}
	pr2, _, err := client2.PullRequests.Get(context.Background(), "acme", "r1", 1)
	if err != nil || pr2.GetTitle() != "Persist me" || pr2.GetHead().GetSHA() != featureSHA {
		t.Fatalf("PR after reopen: pr=%v err=%v", pr2, err)
	}
	instClient2 := env2.Client(t, instToken)
	run2, _, err := instClient2.Checks.GetCheckRun(context.Background(), "acme", "r1", runID)
	if err != nil || run2.GetID() != runID || run2.GetName() != "merge-checkers" || run2.GetConclusion() != "success" {
		t.Fatalf("check run after reopen: run=%v err=%v", run2, err)
	}
	// The installation token still works until it expires.
	if _, _, err := instClient2.Repositories.Get(context.Background(), "acme", "r1"); err != nil {
		t.Fatalf("installation token after reopen: %v", err)
	}
	// New control operations after reopen can still mint tokens for the same app.
	if _, err := env2.Fake.Install(app.ID, "acme", nil, nil); err != nil {
		t.Fatalf("new install after reopen: %v", err)
	}
}

func TestS_12_5_NoPlaintextTokensInState(t *testing.T) {
	dir := t.TempDir()
	controlToken := "ctl_plaintext_control_token_for_test_9f3a"
	env := startEnvConfig(t, ghfake.Config{StateDir: dir, ControlToken: controlToken})
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	aliceToken := env.Token(t, "alice")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	inst := env.InstallApp(t, app, "acme", nil, nil)
	jwtClient := env.Client(t, ghfaketest.AppJWT(app, time.Now()))
	tokResp, _, err := jwtClient.Apps.CreateInstallationToken(context.Background(), inst.ID, nil)
	if err != nil {
		t.Fatalf("mint installation token: %v", err)
	}
	installationToken := tokResp.GetToken()
	tokens := []string{aliceToken, installationToken, controlToken}
	err = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, tok := range tokens {
			if bytes.Contains(data, []byte(tok)) {
				t.Errorf("plaintext token %q found in %s", tok, path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk state dir: %v", err)
	}
	statePath := filepath.Join(dir, "state.json")
	stateData, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	// The state holds hashes, not the tokens themselves.
	var parsed map[string]any
	if err := json.Unmarshal(stateData, &parsed); err != nil {
		t.Fatalf("state.json not JSON: %v", err)
	}
	if _, ok := parsed["tokens"]; !ok {
		t.Errorf("state.json missing tokens map")
	}
}

func TestS_12_5_OpenRequiresStateDirAndGit(t *testing.T) {
	if _, err := ghfake.Open(ghfake.Config{}); err == nil {
		t.Error("Open without StateDir succeeded, want error")
	}
	dir := t.TempDir()
	if _, err := ghfake.Open(ghfake.Config{StateDir: dir, GitPath: filepath.Join(dir, "no-such-git")}); err == nil {
		t.Error("Open with missing GitPath succeeded, want error")
	}
	t.Setenv("PATH", "")
	if _, err := ghfake.Open(ghfake.Config{StateDir: t.TempDir()}); err == nil {
		t.Error("Open without git on PATH succeeded, want error")
	}
}

func TestS_12_5_StateDirLocked(t *testing.T) {
	dir := t.TempDir()
	fake1, err := ghfake.Open(ghfake.Config{StateDir: dir})
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	fake2, err := ghfake.Open(ghfake.Config{StateDir: dir})
	if err == nil {
		_ = fake2.Close()
		t.Fatal("second Open on same state dir succeeded, want refused")
	}
	if err := fake1.Close(); err != nil {
		t.Fatalf("Close first: %v", err)
	}
	fake3, err := ghfake.Open(ghfake.Config{StateDir: dir})
	if err != nil {
		t.Fatalf("Open after Close: %v", err)
	}
	if err := fake3.Close(); err != nil {
		t.Fatalf("Close third: %v", err)
	}
}
