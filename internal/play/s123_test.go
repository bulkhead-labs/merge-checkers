package play_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/demo"
	"github.com/bulkhead-labs/merge-checkers/internal/models/fakemodel"
	"github.com/bulkhead-labs/merge-checkers/internal/play"
)

const testAlice = "per_0102030405060708090a0b0c0d0e0f10"

func TestS_123_2_ModelScriptAndStateRoundTrip(t *testing.T) {
	stackDir := filepath.Join(t.TempDir(), ".mc", "play")
	scriptPath, err := play.WriteModelScript(stackDir)
	if err != nil {
		t.Fatalf("WriteModelScript: %v", err)
	}
	if scriptPath != filepath.Join(stackDir, play.ModelScriptFileName) {
		t.Errorf("script path = %q", scriptPath)
	}
	info, err := os.Stat(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("model script mode = %o, want 0600", info.Mode().Perm())
	}
	script, err := fakemodel.LoadScript(scriptPath)
	if err != nil {
		t.Fatalf("fakemodel.LoadScript: %v", err)
	}
	if script.V != 1 || script.Default == nil || script.Default.Kind != "ok" || script.Default.Verdict != "pass" || len(script.Default.Findings) != 0 {
		t.Errorf("parsed script = %+v default=%+v, want v1 ok/pass no findings", script, script.Default)
	}
	if len(script.Match) != 3 || script.Match[0].Contains != play.LoginBypassLine || script.Match[0].Response.Verdict != "deny" ||
		len(script.Match[0].Response.Findings) != 1 || script.Match[0].Response.Findings[0].Path != "src/auth/login.ts" {
		t.Errorf("parsed script match = %+v, want three with the login bypass denied first", script.Match)
	} else {
		for i, contains := range []string{play.ReadmeMatch, play.DeployMatch} {
			kind := map[string]string{play.ReadmeMatch: "ok", play.DeployMatch: "delay"}[contains]
			m := script.Match[i+1]
			if m.Contains != contains || m.Response.Kind != kind || m.Response.Verdict != "pass" || len(m.Response.Findings) != 0 {
				t.Errorf("parsed script match %d = %+v, want a pass with no findings on %q", i+1, m, contains)
			}
		}
	}

	if play.StateVersion != 3 {
		t.Fatalf("StateVersion = %d, want 3", play.StateVersion)
	}
	state := &play.State{
		V:                play.StateVersion,
		Stage:            play.StagePR3Settled,
		Org:              "acme",
		Repo:             "storefront",
		WorldReady:       true,
		BaseSHA:          strings.Repeat("a", 40),
		RulesetID:        1,
		PersonID:         testAlice,
		StarterHash:      strings.Repeat("0", 64),
		PolicyHash:       strings.Repeat("b", 64),
		AIProposalID:     "prp_0123456789abcdef0123456789abcdef",
		AIProposalURL:    "http://localhost:20001/proposals/prp_0123456789abcdef0123456789abcdef",
		AIProposalExpiry: "2027-01-01T00:00:00Z",
		PR1:              1,
		PR1Head:          strings.Repeat("c", 40),
		PR1DecisionID:    strings.Repeat("d", 64),
		PR2:              2,
		PR2Head:          strings.Repeat("e", 40),
		PR2DecisionID:    strings.Repeat("f", 64),
		PR3:              3,
		PR3Head:          strings.Repeat("1", 40),
		PR3DecisionID:    strings.Repeat("2", 64),
		PR1MergeSHA:      strings.Repeat("3", 40),
	}
	if err := play.SaveState(stackDir, state); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	statePath := play.StatePath(stackDir)
	info, err = os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("state mode = %o, want 0600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("state is not JSON: %v", err)
	}
	for key := range decoded {
		lower := strings.ToLower(key)
		for _, banned := range []string{"secret", "token", "invite", "password", "key"} {
			if strings.Contains(lower, banned) {
				t.Errorf("state has secret-looking field %q", key)
			}
		}
	}
	for _, banned := range []string{"mct_", "ghp_", "ghs_", "token=", "/enroll#", "Bearer "} {
		if bytes.Contains(raw, []byte(banned)) {
			t.Errorf("state contains forbidden secret marker %q", banned)
		}
	}
	loaded, err := play.LoadState(stackDir)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	got, _ := json.Marshal(loaded)
	want, _ := json.Marshal(state)
	if !bytes.Equal(got, want) {
		t.Errorf("state round-trip mismatch\n got %s\nwant %s", got, want)
	}
	if _, err := play.LoadState(filepath.Join(stackDir, "missing")); !errors.Is(err, play.ErrNoState) {
		t.Errorf("LoadState missing = %v, want ErrNoState", err)
	}
}

func TestS_123_2_OutputAndRedaction(t *testing.T) {
	inviteToken := "ABCD-EFGH-JKMN-PQRS-TVWX"
	inviteURL := "http://localhost:20001/create-organization#code=" + inviteToken
	const appOrigin = "http://localhost:20001"
	controlToken := "planted-control-token-1234567890"
	readToken := "mct_" + strings.Repeat("R", 40)
	proposeToken := "mct_" + strings.Repeat("P", 40)
	userToken := "ghp_" + strings.Repeat("U", 36)
	checkToken := "ghs_" + strings.Repeat("C", 36)
	secrets := demo.NewSecretSet()
	if err := play.RegisterInviteSecrets(secrets, inviteURL); err != nil {
		t.Fatalf("RegisterInviteSecrets: %v", err)
	}
	for _, s := range []string{controlToken, readToken, proposeToken, userToken, checkToken} {
		secrets.Add(s)
	}
	if got := secrets.Values(); len(got) < 6 {
		t.Errorf("secrets registered = %d, want at least 6", len(got))
	}
	if err := play.RegisterInviteSecrets(secrets, "http://localhost:20001/enroll#bad"); err == nil {
		t.Error("RegisterInviteSecrets accepted a malformed invite URL")
	}
	if origin, err := play.LocalOrigin("http://127.0.0.1:20001"); err != nil || origin != appOrigin {
		t.Errorf("LocalOrigin = %q, %v", origin, err)
	}
	if _, err := play.LocalOrigin("http://example.com:20001"); err == nil {
		t.Error("LocalOrigin accepted a non-loopback host")
	}
	if got, err := play.ResolveApproveURL(appOrigin, "/proposals/prp_0123456789abcdef0123456789abcdef"); err != nil || got != appOrigin+"/proposals/prp_0123456789abcdef0123456789abcdef" {
		t.Errorf("ResolveApproveURL = %q, %v", got, err)
	}
	if _, err := play.ResolveApproveURL(appOrigin, "http://example.com/proposals/x"); err == nil {
		t.Error("ResolveApproveURL accepted another origin")
	}

	out := play.Render(play.Output{
		Name:            "play",
		StackDir:        "/work/.mc/play",
		AppOrigin:       appOrigin,
		AppURL:          "http://127.0.0.1:20001",
		GhfakeAPIURL:    "http://127.0.0.1:20002/api/v3/",
		GhfakeGitURL:    "http://127.0.0.1:20002/",
		InviteURL:       inviteURL,
		ModelScriptPath: "/work/.mc/play/play-model-script.json",
	})
	if count := strings.Count(out, inviteURL); count != 1 {
		t.Errorf("setup link appears %d times, want exactly 1", count)
	}
	if count := strings.Count(out, inviteToken); count < 2 {
		t.Errorf("setup code appears %d times, want once on its own line and once in the link", count)
	}
	for _, want := range []string{
		appOrigin,
		"alice", "bob", "ghfake",
		"Next steps (steps 1 to 12; merges show in this terminal):",
		"GitHub refusing and accepting merges shows in this terminal",
		"setup link", "confirm the organization acme",
		"Setup", "storefront", "starter rules",
		"PR #1", "PR #2", "PR #3", "PR #4",
		"People", "Allow to release", "Activity log", "Status",
		"Pull requests -> PR #1", "Home -> Needs you", "AI review check",
		"Stop and keep state", "Ctrl-C", "mc dev stop --name play",
		"Reset", "mc play --name play --fresh",
		"Delete all state", "mc dev stop --name play --remove",
		"fake model", "not a real model", "play-model-script.json",
		"does not open a browser",
		"carol", "a second GitHub user", "releases PR #4",
		"passes everything except the login PR",
		"ssh -N -L 20001:127.0.0.1:20001 -L 20002:127.0.0.1:20002 YOU@THIS-COMPUTER",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered output missing %q\n%s", want, out)
		}
	}
	for _, secret := range []string{readToken, proposeToken, controlToken, userToken, checkToken} {
		if strings.Contains(out, secret) {
			t.Errorf("rendered output leaked token %q", secret)
		}
	}

	resumed := play.Render(play.Output{
		Name:         "play",
		StackDir:     "/work/.mc/play",
		AppOrigin:    appOrigin,
		GhfakeAPIURL: "http://127.0.0.1:20002/api/v3/",
		GhfakeGitURL: "http://127.0.0.1:20002/",
	})
	if strings.Contains(resumed, "/create-organization#code=") {
		t.Error("resumed output printed a setup link")
	}
	for _, want := range []string{"No new setup code", "Sign in at " + appOrigin + " with an existing key", "mc play --name play --fresh", "Stop and keep state", "Playground status"} {
		if !strings.Contains(resumed, want) {
			t.Errorf("resumed output missing %q", want)
		}
	}
	for _, banned := range []string{"Next steps:", "Open the App URL", "Open the invite URL"} {
		if strings.Contains(resumed, banned) {
			t.Errorf("resumed output should not print %q\n%s", banned, resumed)
		}
	}
	done := play.Render(play.Output{
		Name:         "play",
		StackDir:     "/work/.mc/play",
		AppOrigin:    appOrigin,
		GhfakeAPIURL: "http://127.0.0.1:20002/api/v3/",
		GhfakeGitURL: "http://127.0.0.1:20002/",
		Resumed:      true,
		Stage:        play.StagePR3Settled,
	})
	for _, want := range []string{"Playground status", "PR #1 was released and merged", "PR #2 was approved", "PR #3 was held by first-check", "Stop and keep state"} {
		if !strings.Contains(done, want) {
			t.Errorf("resumed output missing %q", want)
		}
	}
	if strings.Contains(done, "Next steps:") {
		t.Errorf("resumed output should not print next steps\n%s", done)
	}
	noSeed := play.Render(play.Output{
		Name:            "play",
		StackDir:        "/work/.mc/play",
		AppOrigin:       appOrigin,
		GhfakeAPIURL:    "http://127.0.0.1:20002/api/v3/",
		GhfakeGitURL:    "http://127.0.0.1:20002/",
		InviteURL:       inviteURL,
		ModelScriptPath: "/work/.mc/play/play-model-script.json",
		SetupCode:       "ABCD-EFGH-JKMN-PQRS-TVWX",
		NoSeed:          true,
	})
	if !strings.Contains(noSeed, "run mc play --name play --no-seed again for a new code and link") {
		t.Errorf("--no-seed output does not say how to replace an expired code\n%s", noSeed)
	}
	if !strings.Contains(noSeed, "--no-seed") || !strings.Contains(noSeed, "Next steps (--no-seed):") {
		t.Error("--no-seed output missing note or next steps")
	}
	noSeedResumed := play.Render(play.Output{
		Name:         "play",
		StackDir:     "/work/.mc/play",
		AppOrigin:    appOrigin,
		GhfakeAPIURL: "http://127.0.0.1:20002/api/v3/",
		GhfakeGitURL: "http://127.0.0.1:20002/",
		Resumed:      true,
		NoSeed:       true,
	})
	for _, want := range []string{"Resumed --no-seed stack", "No new setup code", "Sign in at " + appOrigin + " with an existing key", "Stop and keep state"} {
		if !strings.Contains(noSeedResumed, want) {
			t.Errorf("resumed --no-seed output missing %q", want)
		}
	}
	if strings.Contains(noSeedResumed, "Next steps") || strings.Contains(noSeedResumed, "Open the invite URL") {
		t.Errorf("resumed --no-seed output should not print next steps\n%s", noSeedResumed)
	}

	failure := &demo.Failure{
		Program:       "mc play",
		Step:          "wait for starter rules signed",
		Err:           errors.New("planted error with " + readToken + " and " + inviteURL + " and " + userToken),
		StackDir:      filepath.Join(t.TempDir(), ".mc", "play"),
		SupervisorLog: "ready line with invite " + inviteURL + " token " + inviteToken + " compact ABCDEFGHJKMNPQRSTVWX and " + controlToken + " and " + checkToken,
		Secrets:       secrets.Values(),
	}
	text := failure.Format()
	if !strings.Contains(text, "mc play failed at step: wait for starter rules signed") {
		t.Errorf("failure format missing play step line:\n%s", text)
	}
	for _, secret := range []string{inviteURL, inviteToken, "ABCDEFGHJKMNPQRSTVWX", controlToken, readToken, proposeToken, userToken, checkToken} {
		if strings.Contains(text, secret) {
			t.Errorf("failure format leaked %q:\n%s", secret, text)
		}
	}
	for _, pattern := range []string{"mct_", "ghp_", "ghs_"} {
		if strings.Contains(text, pattern) {
			t.Errorf("failure format leaked token pattern %q:\n%s", pattern, text)
		}
	}
	if !strings.Contains(text, "[REDACTED]") {
		t.Errorf("failure format missing redaction marker:\n%s", text)
	}
}
