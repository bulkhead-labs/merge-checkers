package play_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	github "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/modelcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/demo"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/models"
	"github.com/bulkhead-labs/merge-checkers/internal/models/fakemodel"
	"github.com/bulkhead-labs/merge-checkers/internal/play"
)

func testPRDiff(path, oldContent, newContent string) string {
	lines := func(s string) []string {
		s = strings.TrimSuffix(s, "\n")
		if s == "" {
			return nil
		}
		return strings.Split(s, "\n")
	}
	oldLines := lines(oldContent)
	newLines := lines(newContent)
	var b strings.Builder
	fmt.Fprintf(&b, "diff --git a/%s b/%s\n", path, path)
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", path, path)
	fmt.Fprintf(&b, "@@ -1,%d +1,%d @@\n", len(oldLines), len(newLines))
	for _, line := range oldLines {
		b.WriteString("-" + line + "\n")
	}
	for _, line := range newLines {
		b.WriteString("+" + line + "\n")
	}
	return b.String()
}

func TestS_275_1_LoginFindingAnchored(t *testing.T) {
	script, err := fakemodel.ParseScript([]byte(play.ModelScript()))
	if err != nil {
		t.Fatalf("ParseScript(play.ModelScript()): %v", err)
	}
	server, err := fakemodel.NewServer(script)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	hs := httptest.NewServer(server.Handler())
	defer hs.Close()
	runner := modelcheck.NewRunner(modelcheck.Options{
		KeySource: models.KeySourceFunc(func(string, string) (models.Secret, error) {
			return models.NewSecret([]byte("test-worker-key")), nil
		}),
		Sleep: func(context.Context, time.Duration) error { return nil },
	})

	first := firstcheck.FirstCheck(play.ModelRef)
	if first.LLM == nil || first.LLM.Prompt != firstcheck.PromptText() {
		t.Fatal("first-check check does not carry the production prompt")
	}
	endpoint := engine.ModelEndpoint{
		Provider: engine.ProviderOpenAICompatible,
		Model:    play.ModelName,
		BaseURL:  hs.URL + "/v1",
		KeyName:  play.ModelKeyName,
		Price:    engine.TokenPrice{InputMicrosPerMTok: 1000, OutputMicrosPerMTok: 2000},
		Limits:   engine.ModelLimits{ContextTokens: 128000, MaxOutputTokens: 4096},
		Capability: engine.CapabilityProfile{
			V: 1, StructuredOutputTier: 1, Refusals: "error",
		},
	}
	baseFiles := play.StorefrontBaseFiles()
	prs := play.StorefrontPRs()
	if len(prs) != 4 {
		t.Fatalf("StorefrontPRs = %d, want 4", len(prs))
	}

	// The match text must appear in PR #3's file and in no base file or other
	// PR file.
	for path, content := range baseFiles {
		if strings.Contains(content, play.LoginBypassLine) {
			t.Errorf("base file %s contains the match text", path)
		}
	}
	for _, pr := range prs {
		for path, content := range pr.Files {
			if strings.Contains(content, play.LoginBypassLine) && pr.Number != 3 {
				t.Errorf("PR #%d file %s contains the match text", pr.Number, path)
			}
		}
	}
	loginPR := prs[2]
	if !strings.Contains(loginPR.Files["src/auth/login.ts"], play.LoginBypassLine) {
		t.Fatal("PR #3 login file is missing the match text")
	}

	// The summaries' match texts pick one PR each in the same way. None needs
	// JSON escaping, because the fake model compares it with the JSON payload.
	for number, match := range map[int]string{2: play.ReadmeMatch, 3: play.LoginBypassLine, 4: play.DeployMatch} {
		if raw, err := json.Marshal(match); err != nil || string(raw) != `"`+match+`"` {
			t.Errorf("match text %q needs JSON escaping", match)
		}
		for path, content := range baseFiles {
			if strings.Contains(content, match) {
				t.Errorf("base file %s contains %q", path, match)
			}
		}
		for _, pr := range prs {
			found := strings.Contains(pr.Title, match)
			for _, content := range pr.Files {
				found = found || strings.Contains(content, match)
			}
			if found != (pr.Number == number) {
				t.Errorf("PR #%d contains %q = %v, want it in PR #%d only", pr.Number, match, found, number)
			}
		}
	}

	finding := play.LoginFinding()
	if finding.Path != "src/auth/login.ts" || finding.Line <= 0 || finding.Message == "" {
		t.Fatalf("LoginFinding = %+v, want path, a 1-based line and a message", finding)
	}
	loginLines := strings.Split(loginPR.Files["src/auth/login.ts"], "\n")
	if int(finding.Line) > len(loginLines) || strings.TrimSpace(loginLines[finding.Line-1]) != play.LoginBypassLine {
		t.Fatalf("LoginFinding line %d = %q, want the match line", finding.Line, lineAt(loginLines, int(finding.Line)))
	}

	for _, pr := range prs {
		for path, content := range pr.Files {
			base := baseFiles[path]
			in := checks.ModelInput{
				CheckID:    "first-check",
				Check:      *first.LLM,
				ModelRef:   play.ModelRef,
				Model:      endpoint,
				DecisionID: strings.Repeat("d", 64),
				Repo:       play.Repo,
				PR:         int64(pr.Number),
				Head:       strings.Repeat("1", 40),
				Base:       strings.Repeat("2", 40),
				InputHash:  strings.Repeat("a", 64),
				Title:      pr.Title,
				Diff:       testPRDiff(path, base, content),
				BaseFiles:  []checks.BaseFile{{Path: path, Content: base}},
			}
			res, err := runner.RunModel(context.Background(), in)
			if err != nil {
				t.Fatalf("PR #%d RunModel: %v", pr.Number, err)
			}
			rec, err := llmcheck.DecodeOutputRecord(res.Output)
			if err != nil {
				t.Fatalf("PR #%d DecodeOutputRecord: %v", pr.Number, err)
			}
			if pr.Number != 3 {
				if res.Outcome != engine.VerdictPass || rec.Verdict == nil || rec.Verdict.Verdict != "pass" || len(rec.Verdict.Findings) != 0 {
					t.Errorf("PR #%d outcome = %v verdict=%+v, want pass with no findings", pr.Number, res.Outcome, rec.Verdict)
				}
				continue
			}
			if res.Outcome != engine.VerdictDeny || rec.Verdict == nil || rec.Verdict.Verdict != "deny" {
				t.Fatalf("PR #3 outcome = %v verdict=%+v, want deny", res.Outcome, rec.Verdict)
			}
			if len(rec.Verdict.Findings) != 1 {
				t.Fatalf("PR #3 findings = %+v, want one", rec.Verdict.Findings)
			}
			f := rec.Verdict.Findings[0]
			if f.Path != finding.Path || f.Line != finding.Line || f.Message != finding.Message {
				t.Errorf("PR #3 finding = %+v, want %+v", f, finding)
			}
			if int(f.Line) > len(loginLines) || strings.TrimSpace(loginLines[f.Line-1]) != play.LoginBypassLine {
				t.Errorf("PR #3 finding line %d = %q, want the match line", f.Line, lineAt(loginLines, int(f.Line)))
			}
		}
	}
	if got := server.RequestCount(); got != len(prs) {
		t.Errorf("model requests = %d, want %d (one per PR)", got, len(prs))
	}
}

func lineAt(lines []string, n int) string {
	if n < 1 || n > len(lines) {
		return ""
	}
	return lines[n-1]
}

func TestS_275_3_MergeAttempts(t *testing.T) {
	const controlToken = "s275-test-control-token"
	env := ghfaketest.StartWithConfig(t, ghfake.Config{ControlToken: controlToken})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	secrets := demo.NewSecretSet()
	world, err := demo.SetupWorld(ctx, demo.WorldConfig{
		GhfakeAPIURL: env.APIURL,
		GhfakeGitURL: env.GitURL,
		ControlToken: controlToken,
		AppID:        strconv.FormatInt(app.ID, 10),
		WorkRoot:     filepath.Join(t.TempDir(), "play-work"),
		Secrets:      secrets,
		Org:          play.Org,
		Repo:         play.Repo,
		Users: []demo.WorldUser{
			{Login: play.OwnerLogin, Role: "owner"},
			{Login: play.AuthorLogin, Role: "write"},
			{Login: play.SecondReviewerLogin, Role: "write"},
		},
	})
	if err != nil {
		t.Fatalf("SetupWorld: %v", err)
	}
	bob := world.Persons[play.AuthorLogin]
	bobGit := world.Gits[play.AuthorLogin]
	alice := world.Persons[play.OwnerLogin]
	baseSHA, err := bobGit.Push(ctx, play.Org, play.Repo, "main", play.StorefrontBaseFiles(), "initial commit")
	if err != nil {
		t.Fatalf("push base: %v", err)
	}
	rulesetID, err := alice.CreateRuleset(ctx, play.Org, play.Repo, app.ID)
	if err != nil || rulesetID <= 0 {
		t.Fatalf("CreateRuleset = %d, %v", rulesetID, err)
	}
	aliceTok, err := env.Fake.IssueUserToken(play.OwnerLogin)
	if err != nil {
		t.Fatalf("IssueUserToken alice: %v", err)
	}
	aliceGH := env.Client(t, aliceTok)
	rs, _, err := aliceGH.Repositories.GetRuleset(ctx, play.Org, play.Repo, rulesetID, false)
	if err != nil {
		t.Fatalf("GetRuleset: %v", err)
	}
	if rs.Rules == nil || rs.Rules.Deletion == nil || rs.Rules.NonFastForward == nil || rs.Rules.RequiredStatusChecks == nil {
		t.Errorf("ruleset rules = %+v, want deletion, non_fast_forward and required_status_checks", rs.Rules)
	}

	prs := play.StorefrontPRs()
	heads := map[int]string{}
	for _, pr := range prs {
		head, err := bobGit.Push(ctx, play.Org, play.Repo, pr.Branch, pr.Files, pr.Commit)
		if err != nil {
			t.Fatalf("push PR #%d branch: %v", pr.Number, err)
		}
		num, err := bob.CreatePR(ctx, play.Org, play.Repo, pr.Title, pr.Branch, "main")
		if err != nil {
			t.Fatalf("create PR #%d: %v", pr.Number, err)
		}
		if num != pr.Number {
			t.Fatalf("PR number = %d, want %d", num, pr.Number)
		}
		heads[pr.Number] = head
	}
	if len(prs) != 4 || prs[0].Files[".github/workflows/ci.yml"] == "" || prs[3].Files[".github/workflows/deploy.yml"] == "" {
		t.Fatal("storefront PRs do not hold the expected four changes")
	}

	bobTok, err := env.Fake.IssueUserToken(play.AuthorLogin)
	if err != nil {
		t.Fatalf("IssueUserToken: %v", err)
	}
	gh := env.Client(t, bobTok)
	for _, pr := range prs {
		got, _, err := gh.PullRequests.Get(ctx, play.Org, play.Repo, pr.Number)
		if err != nil {
			t.Fatalf("get PR #%d: %v", pr.Number, err)
		}
		if got.GetTitle() != pr.Title {
			t.Errorf("PR #%d title = %q, want %q", pr.Number, got.GetTitle(), pr.Title)
		}
		if len(pr.Files) != 1 {
			t.Fatalf("PR #%d changes %d files, want 1", pr.Number, len(pr.Files))
		}
		for path, content := range pr.Files {
			file, _, _, err := gh.Repositories.GetContents(ctx, play.Org, play.Repo, path, &github.RepositoryContentGetOptions{Ref: pr.Branch})
			if err != nil || file == nil {
				t.Fatalf("get %s on PR #%d: %v", path, pr.Number, err)
			}
			gotText, err := file.GetContent()
			if err != nil {
				t.Fatalf("decode content %s: %v", path, err)
			}
			if gotText != content {
				t.Errorf("PR #%d %s differs from the expected contents", pr.Number, path)
			}
		}
	}
	if _, ok := prs[0].Files[".github/workflows/ci.yml"]; !ok {
		t.Fatal("PR #1 must change .github/workflows/ci.yml")
	}
	if _, ok := prs[3].Files[".github/workflows/deploy.yml"]; !ok {
		t.Fatal("PR #4 must change .github/workflows/deploy.yml")
	}

	// While PR #1 is held, merging is refused with 405 and main is unchanged.
	status, sha, body, err := bob.MergePR(ctx, play.Org, play.Repo, 1)
	if err != nil {
		t.Fatalf("MergePR #1 held: %v", err)
	}
	if status != http.StatusMethodNotAllowed || sha != "" || !strings.Contains(body, "Repository rule violations found") {
		t.Fatalf("held merge = %d sha=%q body=%s, want 405 rule refusal", status, sha, body)
	}
	mainSHA, err := bob.GetBranchSHA(ctx, play.Org, play.Repo, "main")
	if err != nil {
		t.Fatal(err)
	}
	if mainSHA != baseSHA {
		t.Fatalf("main = %s after refused merge, want %s", mainSHA, baseSHA)
	}

	// Post the required check run as the dev App so the merge succeeds.
	inst, err := env.Fake.Install(app.ID, play.Org, []string{play.Org + "/" + play.Repo}, nil)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	instTok := env.InstallationToken(t, app, inst.ID, &github.InstallationTokenOptions{
		Permissions: &github.InstallationPermissions{Checks: github.String("write")},
	})
	checkClient := env.Client(t, instTok.GetToken())
	postPassingCheck := func(head string) {
		t.Helper()
		st, ok := "completed", "success"
		if _, _, err := checkClient.Checks.CreateCheckRun(ctx, play.Org, play.Repo, github.CreateCheckRunOptions{
			Name:       checkname.ContextFor("main"),
			HeadSHA:    head,
			Status:     &st,
			Conclusion: &ok,
			Output:     &github.CheckRunOutput{Title: github.String("pass"), Summary: github.String("ok")},
		}); err != nil {
			t.Fatalf("create passing check run: %v", err)
		}
	}
	postPassingCheck(heads[1])
	status, mergeSHA, body, err := bob.MergePR(ctx, play.Org, play.Repo, 1)
	if err != nil {
		t.Fatalf("MergePR #1 after check: %v", err)
	}
	if status != http.StatusOK || mergeSHA == "" {
		t.Fatalf("merge PR #1 = %d sha=%q body=%s, want 200", status, mergeSHA, body)
	}
	mainSHA, err = bob.GetBranchSHA(ctx, play.Org, play.Repo, "main")
	if err != nil {
		t.Fatal(err)
	}
	if mainSHA != mergeSHA {
		t.Fatalf("main = %s after merge, want merge commit %s", mainSHA, mergeSHA)
	}

	// The already-merged resume path reads the PR before merging.
	info, err := bob.GetPR(ctx, play.Org, play.Repo, 1)
	if err != nil {
		t.Fatalf("GetPR #1: %v", err)
	}
	if !info.Merged || info.MergeCommitSHA != mergeSHA || info.State != "closed" || info.Title != prs[0].Title {
		t.Fatalf("GetPR #1 = %+v, want merged at %s", info, mergeSHA)
	}
	status, _, _, err = bob.MergePR(ctx, play.Org, play.Repo, 1)
	if err != nil {
		t.Fatalf("second MergePR #1: %v", err)
	}
	if status != http.StatusMethodNotAllowed {
		t.Errorf("second MergePR #1 status = %d, want 405 so resuming uses GetPR", status)
	}

	// PR #4 changes a different file from PR #1, so it merges cleanly after
	// PR #1 without a conflict.
	postPassingCheck(heads[4])
	status, pr4SHA, body, err := bob.MergePR(ctx, play.Org, play.Repo, 4)
	if err != nil {
		t.Fatalf("MergePR #4: %v", err)
	}
	if status != http.StatusOK || pr4SHA == "" {
		t.Fatalf("merge PR #4 after PR #1 = %d sha=%q body=%s, want 200 without conflict", status, pr4SHA, body)
	}
	for path, want := range map[string]string{
		".github/workflows/ci.yml":     prs[0].Files[".github/workflows/ci.yml"],
		".github/workflows/deploy.yml": prs[3].Files[".github/workflows/deploy.yml"],
	} {
		file, _, _, err := gh.Repositories.GetContents(ctx, play.Org, play.Repo, path, &github.RepositoryContentGetOptions{Ref: "main"})
		if err != nil || file == nil {
			t.Fatalf("get %s on main: %v", path, err)
		}
		got, err := file.GetContent()
		if err != nil || got != want {
			t.Errorf("main %s = %q (%v), want the merged PR content", path, got, err)
		}
	}
}

func TestS_275_4_StateAndOutput(t *testing.T) {
	dir := t.TempDir()
	state := &play.State{
		V:             play.StateVersion,
		Stage:         play.StagePR3Settled,
		Org:           "acme",
		Repo:          "storefront",
		WorldReady:    true,
		BaseSHA:       strings.Repeat("a", 40),
		RulesetID:     7,
		PersonID:      testAlice,
		StarterHash:   strings.Repeat("0", 64),
		PolicyHash:    strings.Repeat("b", 64),
		AIProposalID:  "prp_0123456789abcdef0123456789abcdef",
		AIProposalURL: "http://localhost:20001/proposals/prp_0123456789abcdef0123456789abcdef",
		PR1:           1, PR1Head: strings.Repeat("c", 40), PR1DecisionID: strings.Repeat("d", 64),
		PR2: 2, PR2Head: strings.Repeat("e", 40), PR2DecisionID: strings.Repeat("f", 64),
		PR3: 3, PR3Head: strings.Repeat("1", 40), PR3DecisionID: strings.Repeat("2", 64),
		PR1MergeSHA: strings.Repeat("3", 40),
	}
	if play.StateVersion != 3 {
		t.Fatalf("StateVersion = %d, want 3", play.StateVersion)
	}
	if err := play.SaveState(dir, state); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	loaded, err := play.LoadState(dir)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	got, _ := json.Marshal(loaded)
	want, _ := json.Marshal(state)
	if !bytes.Equal(got, want) {
		t.Errorf("v3 state round-trip mismatch\n got %s\nwant %s", got, want)
	}
	raw, err := os.ReadFile(play.StatePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"mct_", "ghp_", "ghs_", "token=", "Bearer ", "invite"} {
		if bytes.Contains(raw, []byte(banned)) {
			t.Errorf("state contains forbidden secret marker %q", banned)
		}
	}

	oldStates := []struct {
		name string
		raw  string
		org  string
		repo string
	}{
		{"version 1 local/app", `{"v":1,"stage":"world","org":"local","repo":"app","world_ready":true}`, "local", "app"},
		{"version 1 empty org", `{"v":1,"stage":"world"}`, "local", "app"},
		{"version 2 acme/storefront", `{"v":2,"stage":"ready","org":"acme","repo":"storefront","world_ready":true}`, "acme", "storefront"},
		{"version 3 other org", `{"v":3,"stage":"world","org":"other","repo":"shop","world_ready":true}`, "other", "shop"},
	}
	for _, tc := range oldStates {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(play.StatePath(d), []byte(tc.raw+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := play.LoadState(d)
			if !errors.Is(err, play.ErrOldState) {
				t.Fatalf("LoadState = %v, want ErrOldState", err)
			}
			var old *play.OldStateError
			if !errors.As(err, &old) {
				t.Fatalf("LoadState error %v is not *OldStateError", err)
			}
			if old.Org != tc.org || old.Repo != tc.repo {
				t.Errorf("OldStateError = %s/%s, want %s/%s", old.Org, old.Repo, tc.org, tc.repo)
			}
		})
	}
	missingOrg := t.TempDir()
	if err := os.WriteFile(play.StatePath(missingOrg), []byte(`{"v":3,"stage":"world","world_ready":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := play.LoadState(missingOrg); err == nil || errors.Is(err, play.ErrOldState) || errors.Is(err, play.ErrNoState) {
		t.Errorf("LoadState missing org = %v, want a state error", err)
	}

	// Output carries the new world, the ssh command on every start and no
	// secrets.
	appURL := "http://127.0.0.1:21001"
	ghfakeAPI := "http://127.0.0.1:21002/api/v3/"
	sshLine := "ssh -N -L 21001:127.0.0.1:21001 -L 21002:127.0.0.1:21002 YOU@THIS-COMPUTER"
	fresh := play.Render(play.Output{
		Name:            "play",
		StackDir:        "/work/.mc/play",
		AppOrigin:       "http://localhost:21001",
		AppURL:          appURL,
		GhfakeAPIURL:    ghfakeAPI,
		GhfakeGitURL:    "http://127.0.0.1:21002/",
		InviteURL:       "http://localhost:21001/create-organization#code=ABCD-EFGH-JKMN-PQRS-TVWX",
		ModelScriptPath: "/work/.mc/play/play-model-script.json",
	})
	for _, want := range []string{
		"carol", "a second GitHub user", "releases PR #4",
		"PR #1", "PR #2", "PR #3",
		"starter rules", "Setup", "AI review check",
		"ssh -N -L", sshLine,
		"passes everything except the login PR",
		"If it expires first, press Ctrl-C and run mc play --name play again",
	} {
		if !strings.Contains(fresh, want) {
			t.Errorf("fresh output missing %q\n%s", want, fresh)
		}
	}
	for _, secret := range []string{"mct_", "ghp_", "ghs_"} {
		if strings.Contains(fresh, secret) {
			t.Errorf("fresh output leaked token pattern %q", secret)
		}
	}
	resumed := play.Render(play.Output{
		Name:         "play",
		StackDir:     "/work/.mc/play",
		AppOrigin:    "http://localhost:21001",
		AppURL:       appURL,
		GhfakeAPIURL: ghfakeAPI,
		GhfakeGitURL: "http://127.0.0.1:21002/",
		Resumed:      true,
		Stage:        play.StagePR3Settled,
	})
	for _, want := range []string{"Playground status", "PR #1 was released and merged", "PR #2 was approved", "PR #3 was held by first-check", "carol", sshLine} {
		if !strings.Contains(resumed, want) {
			t.Errorf("resumed output missing %q\n%s", want, resumed)
		}
	}
	if strings.Contains(resumed, "Next steps:") {
		t.Errorf("resumed output printed next steps\n%s", resumed)
	}
	mid := play.Render(play.Output{
		Name:         "play",
		StackDir:     "/work/.mc/play",
		AppOrigin:    "http://localhost:21001",
		AppURL:       appURL,
		GhfakeAPIURL: ghfakeAPI,
		GhfakeGitURL: "http://127.0.0.1:21002/",
		Resumed:      true,
		Stage:        play.StagePR1Merged,
	})
	if !strings.Contains(mid, "PR #1 is released and merged") || !strings.Contains(mid, sshLine) {
		t.Errorf("resumed mid-journey output missing status or ssh line\n%s", mid)
	}
	noSeed := play.Render(play.Output{
		Name:         "play",
		StackDir:     "/work/.mc/play",
		AppOrigin:    "http://localhost:21001",
		AppURL:       appURL,
		GhfakeAPIURL: ghfakeAPI,
		GhfakeGitURL: "http://127.0.0.1:21002/",
		NoSeed:       true,
	})
	if !strings.Contains(noSeed, sshLine) || !strings.Contains(noSeed, "--no-seed") {
		t.Errorf("--no-seed output missing the ssh command\n%s", noSeed)
	}
}

func TestS_275_6_SSHForward(t *testing.T) {
	appURL := "http://127.0.0.1:23101"
	ghfakeAPI := "http://127.0.0.1:23102/api/v3/"
	got, err := play.SSHForward(appURL, ghfakeAPI)
	if err != nil {
		t.Fatalf("SSHForward: %v", err)
	}
	want := "Showing this from another computer? Run this there, then open the App address above:\n" +
		"  ssh -N -L 23101:127.0.0.1:23101 -L 23102:127.0.0.1:23102 YOU@THIS-COMPUTER"
	if got != want {
		t.Errorf("SSHForward =\n%s\nwant\n%s", got, want)
	}
	for _, banned := range []string{"-g", "0.0.0.0", "3000", "5432", "23103"} {
		if strings.Contains(got, banned) {
			t.Errorf("ssh command contains %q: %s", banned, got)
		}
	}
	lines := strings.Split(got, "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "  ssh ") {
		t.Fatalf("ssh command lines = %q", lines)
	}
	fields := strings.Fields(lines[1])
	for i, field := range fields {
		if field == "-L" {
			if i+1 >= len(fields) {
				t.Fatal("-L has no argument")
			}
			parts := strings.Split(fields[i+1], ":")
			if len(parts) != 3 || parts[0] != parts[2] || parts[1] != "127.0.0.1" {
				t.Errorf("-L %s must forward the same port to 127.0.0.1", fields[i+1])
			}
		}
	}
	if count := strings.Count(got, " -L "); count != 2 {
		t.Errorf("ssh command has %d -L forwards, want 2", count)
	}
	if _, err := play.SSHForward("http://localhost:23101", "http://localhost:23102/api/v3/"); err != nil {
		t.Errorf("SSHForward localhost: %v", err)
	}
	for _, bad := range [][2]string{
		{"http://example.com:23101", ghfakeAPI},
		{appURL, "http://192.168.1.5:23102/api/v3/"},
		{"http://127.0.0.1:23101", "https://127.0.0.1:23102/api/v3/"},
		{"http://127.0.0.1", ghfakeAPI},
		{"", ghfakeAPI},
		{appURL, "http://127.0.0.1:70000/api/v3/"},
	} {
		if _, err := play.SSHForward(bad[0], bad[1]); err == nil {
			t.Errorf("SSHForward(%q, %q) succeeded, want error", bad[0], bad[1])
		}
	}
}
