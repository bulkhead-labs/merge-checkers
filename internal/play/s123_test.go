package play_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/demo"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/models/fakemodel"
	"github.com/bulkhead-labs/merge-checkers/internal/play"
)

const testAlice = "per_0102030405060708090a0b0c0d0e0f10"

func bootstrapBasePolicy() engine.Policy {
	// Bootstrap seeds the rule-only M1 policy with governance admins.
	rule := engine.Policy{
		Checks: []engine.Check{{
			ID:     "ci-workflow-edits",
			Mode:   engine.ModeRequired,
			Weight: 1,
		}},
		Thresholds: map[engine.ChangeClass]engine.Thresholds{
			engine.ClassOrdinary:   {Hold: 1, Pass: 1},
			engine.ClassSensitive:  {Hold: 1, Pass: 1},
			engine.ClassPrivileged: {Hold: 1, Pass: 1},
		},
		ClassPaths: map[engine.ChangeClass][]string{
			engine.ClassPrivileged: {".github/workflows"},
		},
		Release: engine.ReleaseRule{
			Required:  1,
			Approvers: []string{testAlice},
			AAGUIDs:   []string{},
		},
	}
	quorum := 1
	rule.Governance = &engine.Governance{Admins: []string{testAlice}, AdminQuorum: &quorum}
	return rule
}

func TestS_123_2_SetupPolicyFromBootstrapBase(t *testing.T) {
	base := bootstrapBasePolicy()
	if err := engine.ValidatePolicy(base); err != nil {
		t.Fatalf("bootstrap base invalid: %v", err)
	}
	baseHash := engine.HashPolicy(base)
	modelBase, err := play.ModelBaseURL("http://127.0.0.1:24567")
	if err != nil {
		t.Fatalf("ModelBaseURL: %v", err)
	}
	if modelBase != "http://127.0.0.1:24567/v1" {
		t.Fatalf("modelBase = %q", modelBase)
	}
	if _, err := play.ModelBaseURL("https://example.com"); err == nil {
		t.Fatal("ModelBaseURL accepted a non-loopback URL")
	}
	if _, err := play.ModelBaseURL(""); err == nil {
		t.Fatal("ModelBaseURL accepted an empty URL")
	}

	policy, err := play.BuildSetupPolicy(base, modelBase, testAlice)
	if err != nil {
		t.Fatalf("BuildSetupPolicy: %v", err)
	}
	if err := engine.ValidatePolicy(policy); err != nil {
		t.Fatalf("setup policy invalid: %v", err)
	}
	if got := engine.HashPolicy(policy); got == "" || got == baseHash {
		t.Errorf("setup policy hash = %q, want changed non-empty hash (base %q)", got, baseHash)
	}
	if len(policy.Checks) != 2 {
		t.Fatalf("checks = %d, want 2", len(policy.Checks))
	}
	if policy.Checks[0].ID != "ci-workflow-edits" || policy.Checks[0].Mode != engine.ModeRequired || policy.Checks[0].Weight != 1 {
		t.Errorf("check[0] = %+v, want required weight-1 ci-workflow-edits", policy.Checks[0])
	}
	first := policy.Checks[1]
	if first.ID != "first-check" || first.Mode != engine.ModeRequired || first.Weight != 1 || first.Kind != engine.CheckKindLLM {
		t.Errorf("check[1] = %+v, want required weight-1 first-check llm", first)
	}
	if first.LLM == nil {
		t.Fatal("first-check has no llm config")
	}
	if first.LLM.Prompt != firstcheck.PromptText() {
		t.Error("first-check prompt is not the production prompt")
	}
	if first.LLM.Model != play.ModelRef {
		t.Errorf("first-check model ref = %q, want %q", first.LLM.Model, play.ModelRef)
	}
	for _, class := range []engine.ChangeClass{engine.ClassOrdinary, engine.ClassSensitive, engine.ClassPrivileged} {
		th := policy.Thresholds[class]
		if th.Hold != 1 || th.Pass != 2 {
			t.Errorf("%s thresholds = %+v, want hold 1 pass 2", class, th)
		}
	}
	if got := policy.ClassPaths[engine.ClassPrivileged]; len(got) != 1 || got[0] != ".github/workflows" {
		t.Errorf("privileged class paths = %v, want [.github/workflows]", got)
	}
	if got := policy.Repos; len(got) != 1 || got[0] != "acme/storefront" {
		t.Errorf("repos = %v, want [acme/storefront]", got)
	}
	rel := policy.Release
	if rel.Required != 1 || len(rel.Approvers) != 1 || rel.Approvers[0] != testAlice {
		t.Errorf("release = %+v, want required 1 approvers [alice]", rel)
	}
	if rel.AllowInitiators {
		t.Error("release.allow_initiators = true, want false")
	}
	if !rel.AllowSyncedPasskeys {
		t.Error("release.allow_synced_passkeys = false, want true")
	}
	if rel.AAGUIDs == nil || len(rel.AAGUIDs) != 0 {
		t.Errorf("release.aaguids = %#v, want empty []", rel.AAGUIDs)
	}
	gov := policy.Governance
	if gov == nil || len(gov.Admins) != 1 || gov.Admins[0] != testAlice {
		t.Fatalf("governance = %+v, want admins [alice]", gov)
	}
	if gov.AdminQuorum == nil || *gov.AdminQuorum != 1 {
		t.Errorf("governance.admin_quorum = %v, want 1", gov.AdminQuorum)
	}
	if gov.EnrollmentDelaySeconds == nil || *gov.EnrollmentDelaySeconds != 0 {
		t.Errorf("governance.enrollment_delay_seconds = %v, want 0", gov.EnrollmentDelaySeconds)
	}
	if gov.ChangeDelaySeconds == nil || *gov.ChangeDelaySeconds != 0 {
		t.Errorf("governance.change_delay_seconds = %v, want 0", gov.ChangeDelaySeconds)
	}
	ep, ok := policy.Models[play.ModelRef]
	if !ok {
		t.Fatalf("models missing %q: %v", play.ModelRef, policy.Models)
	}
	if ep.Provider != engine.ProviderOpenAICompatible || ep.Model != play.ModelName {
		t.Errorf("model endpoint provider/model = %q/%q, want openai-compatible/fake-model", ep.Provider, ep.Model)
	}
	if ep.BaseURL != modelBase {
		t.Errorf("model base_url = %q, want %q", ep.BaseURL, modelBase)
	}
	if ep.KeyName != "model_api_key" {
		t.Errorf("model key_name = %q, want model_api_key", ep.KeyName)
	}
	if ep.Price.InputMicrosPerMTok != 0 || ep.Price.OutputMicrosPerMTok != 0 {
		t.Errorf("model price = %+v, want zero", ep.Price)
	}
	if ep.Limits.ContextTokens != 128000 || ep.Limits.MaxOutputTokens != 4096 {
		t.Errorf("model limits = %+v, want 128000/4096", ep.Limits)
	}
	if ep.Capability.V != 1 || ep.Capability.StructuredOutputTier != 1 || ep.Capability.Refusals != "error" {
		t.Errorf("model capability = %+v, want v1 tier1 refusals error", ep.Capability)
	}
	if _, err := play.BuildSetupPolicy(base, modelBase, ""); err == nil {
		t.Error("BuildSetupPolicy accepted an empty person id")
	}
}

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
	if len(script.Match) != 1 || script.Match[0].Contains != play.LoginBypassLine || script.Match[0].Response.Verdict != "deny" ||
		len(script.Match[0].Response.Findings) != 1 || script.Match[0].Response.Findings[0].Path != "src/auth/login.ts" {
		t.Errorf("parsed script match = %+v, want one deny match for the login bypass", script.Match)
	}

	state := &play.State{
		V:                  play.StateVersion,
		Stage:              play.StageReady,
		Org:                "acme",
		Repo:               "storefront",
		WorldReady:         true,
		BaseSHA:            strings.Repeat("a", 40),
		RulesetID:          1,
		PersonID:           testAlice,
		PolicyHash:         strings.Repeat("b", 64),
		ProposalID:         "prp_0123456789abcdef0123456789abcdef",
		ProposalApproveURL: "http://localhost:20001/proposals/prp_0123456789abcdef0123456789abcdef",
		PR1:                1,
		PR1Head:            strings.Repeat("c", 40),
		PR1DecisionID:      strings.Repeat("d", 64),
		PR2:                2,
		PR2Head:            strings.Repeat("e", 40),
		PR2DecisionID:      strings.Repeat("f", 64),
		PR3:                3,
		PR3Head:            strings.Repeat("1", 40),
		PR3DecisionID:      strings.Repeat("2", 64),
		ReleaseRequestID:   "rrq_0123456789abcdef0123456789abcdef",
		ReleaseApproveURL:  "http://localhost:20001/release-requests/rrq_0123456789abcdef0123456789abcdef",
		PR1MergeSHA:        strings.Repeat("3", 40),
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
		"Next steps:",
		"approve_url",
		"Stop and keep state", "Ctrl-C", "mc dev stop --name play",
		"Reset", "mc play --name play --fresh",
		"Delete all state", "mc dev stop --name play --remove",
		"fake model", "not a real model", "play-model-script.json",
		"does not open a browser",
		"carol", "PR #3", "passes everything except the login PR", "not from a setup page",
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
	if strings.Contains(resumed, "printed on the first start") {
		t.Errorf("resumed output still points at an old setup code\n%s", resumed)
	}
	for _, banned := range []string{"Next steps:", "Open the App URL", "Open the invite URL", "approve_url"} {
		if strings.Contains(resumed, banned) {
			t.Errorf("resumed output should not print %q\n%s", banned, resumed)
		}
	}
	released := play.Render(play.Output{
		Name:         "play",
		StackDir:     "/work/.mc/play",
		AppOrigin:    appOrigin,
		GhfakeAPIURL: "http://127.0.0.1:20002/api/v3/",
		GhfakeGitURL: "http://127.0.0.1:20002/",
		Resumed:      true,
		Stage:        play.StageReady,
	})
	for _, want := range []string{"Playground status", "PR #1 was released", "PR #2 was approved", "PR #3 was held", "Stop and keep state"} {
		if !strings.Contains(released, want) {
			t.Errorf("released output missing %q", want)
		}
	}
	if strings.Contains(released, "Next steps:") {
		t.Errorf("released output should not print next steps\n%s", released)
	}
	noSeed := play.Render(play.Output{
		Name:            "play",
		StackDir:        "/work/.mc/play",
		AppOrigin:       appOrigin,
		GhfakeAPIURL:    "http://127.0.0.1:20002/api/v3/",
		GhfakeGitURL:    "http://127.0.0.1:20002/",
		InviteURL:       inviteURL,
		ModelScriptPath: "/work/.mc/play/play-model-script.json",
		NoSeed:          true,
	})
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
	if strings.Contains(noSeedResumed, "printed on the first start") {
		t.Errorf("resumed --no-seed output still points at an old setup code\n%s", noSeedResumed)
	}
	if strings.Contains(noSeedResumed, "Next steps") || strings.Contains(noSeedResumed, "Open the invite URL") {
		t.Errorf("resumed --no-seed output should not print next steps\n%s", noSeedResumed)
	}

	failure := &demo.Failure{
		Program:       "mc play",
		Step:          "wait for setup policy approval",
		Err:           errors.New("planted error with " + readToken + " and " + inviteURL + " and " + userToken),
		StackDir:      filepath.Join(t.TempDir(), ".mc", "play"),
		SupervisorLog: "ready line with invite " + inviteURL + " token " + inviteToken + " compact ABCDEFGHJKMNPQRSTVWX and " + controlToken + " and " + checkToken,
		Secrets:       secrets.Values(),
	}
	text := failure.Format()
	if !strings.Contains(text, "mc play failed at step: wait for setup policy approval") {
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
