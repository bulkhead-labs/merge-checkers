package api_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_160_4_ExplainHoldMatchesVerifiedDecisionAndPolicy(t *testing.T) {
	db, admin, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	policy, policyHash := seedAPIPolicy(t, ctx, app, "acme")
	decisionID, _, _, _ := seedDecision(t, ctx, app, signer, decisionSeed{
		Org: "acme", Repo: "app", PR: 1, Policy: policy, PolicyHash: policyHash,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)
	_, proposeP := issueAndAuth(t, ctx, app, "acme", api.ScopePropose)
	svc := api.NewService(app)

	out, err := svc.ExplainHold(ctx, readP, api.ExplainHoldParams{Owner: "acme", Repo: "app", Number: 1})
	if err != nil {
		t.Fatalf("ExplainHold: %v", err)
	}
	if out.Repo != "app" || out.Number != 1 || out.DecisionId != decisionID || out.Outcome != apigen.ExplainHoldOutcomeHeld ||
		!out.Held || out.Passes || !out.RequiresPerson {
		t.Errorf("ExplainHold = %+v", out)
	}
	if len(out.Reasons) != 1 || out.Reasons[0].CheckId != "ci-workflow-edits" ||
		out.Reasons[0].Verdict != apigen.ExplainHoldReasonVerdictDeny || out.Reasons[0].Weight != 1 {
		t.Errorf("ExplainHold reasons = %+v", out.Reasons)
	}
	if len(out.PendingChecks) != 0 {
		t.Errorf("PendingChecks = %v, want empty", out.PendingChecks)
	}
	if !out.Release.Allowed || out.Release.RequiredApprovals != policy.Release.Required ||
		out.Release.InitiatorRule != apigen.InitiatorsExcluded || out.Release.ApproveUrl != nil {
		t.Errorf("ExplainHold release = %+v", out.Release)
	}
	if !strings.Contains(out.Summary, "Held:") || !strings.Contains(out.Summary, "release") {
		t.Errorf("Summary = %q", out.Summary)
	}

	// Propose scope includes read.
	if _, err := svc.ExplainHold(ctx, proposeP, api.ExplainHoldParams{Owner: "acme", Repo: "app", Number: 1}); err != nil {
		t.Errorf("propose principal ExplainHold: %v", err)
	}

	// An existing open release request exposes its approve_url.
	req, _, err := svc.CreateReleaseRequest(ctx, proposeP, decisionID, "")
	if err != nil {
		t.Fatalf("CreateReleaseRequest: %v", err)
	}
	out, err = svc.ExplainHold(ctx, readP, api.ExplainHoldParams{Owner: "acme", Repo: "app", Number: 1})
	if err != nil {
		t.Fatalf("ExplainHold after release request: %v", err)
	}
	if out.Release.ApproveUrl == nil || *out.Release.ApproveUrl != req.ApproveUrl {
		t.Errorf("release approve_url = %v, want %q", out.Release.ApproveUrl, req.ApproveUrl)
	}
	if !out.Release.Allowed || !out.RequiresPerson {
		t.Errorf("release after request = %+v", out.Release)
	}

	// Unknown/other-org/malformed parameters.
	if _, err := svc.ExplainHold(ctx, readP, api.ExplainHoldParams{Owner: "acme", Repo: "app", Number: 999}); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("unknown PR err = %v, want ErrNotFound", err)
	}
	if _, err := svc.ExplainHold(ctx, readP, api.ExplainHoldParams{Owner: "other", Repo: "app", Number: 1}); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("other owner err = %v, want ErrNotFound", err)
	}
	if _, err := svc.ExplainHold(ctx, readP, api.ExplainHoldParams{Owner: "acme", Repo: "bad repo", Number: 1}); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("bad repo err = %v, want ErrInvalidParameter", err)
	}
	if _, err := svc.ExplainHold(ctx, readP, api.ExplainHoldParams{Owner: "acme", Repo: "app", Number: 0}); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("bad number err = %v, want ErrInvalidParameter", err)
	}

	// A newer policy makes the decision stale: a release is not allowed and
	// the old request is not advertised as open.
	newPolicy := policy
	newPolicy.Repos = []string{"acme/app", "acme/other", "acme/third"}
	if err := engine.ValidatePolicy(newPolicy); err != nil {
		t.Fatalf("newPolicy invalid: %v", err)
	}
	newHash := engine.HashPolicy(newPolicy)
	appendAPIApp(t, ctx, app, "acme", events.Draft{
		Type: facts.TypePolicyVersion, Actor: "init", Subject: newHash,
		Payload: facts.PolicyVersion{Policy: newPolicy},
	})
	stale, err := svc.ExplainHold(ctx, readP, api.ExplainHoldParams{Owner: "acme", Repo: "app", Number: 1})
	if err != nil {
		t.Fatalf("stale ExplainHold: %v", err)
	}
	if stale.Release.Allowed || stale.Release.ApproveUrl != nil || !stale.RequiresPerson {
		t.Errorf("stale release = %+v requires_person=%v", stale.Release, stale.RequiresPerson)
	}
	if !strings.Contains(stale.Summary, "stale") {
		t.Errorf("stale summary = %q", stale.Summary)
	}

	// A tampered decision.recorded fact fails closed chain_invalid.
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `UPDATE public.events SET body = body || ' ' WHERE org_id='acme' AND type=$1 AND subject=$2`,
		facts.TypeDecisionRecorded, decisionID); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ExplainHold(ctx, readP, api.ExplainHoldParams{Owner: "acme", Repo: "app", Number: 1}); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered decision.recorded err = %v, want ErrChainInvalid", err)
	}
}

type gpDoctorTokenSource struct {
	mint func(ctx context.Context, repo string) (doctor.Token, error)
}

func (g gpDoctorTokenSource) MintDoctorToken(ctx context.Context, repo string) (doctor.Token, error) {
	if g.mint == nil {
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenUnavailable, Detail: "signer is unavailable"}
	}
	return g.mint(ctx, repo)
}

func ghfakeDoctorTokenSource(t *testing.T, client *gh.Client, app *ghfaketest.App) doctor.TokenSource {
	t.Helper()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(app.PrivateKey)})
	signer, err := appkey.FromPEM(pemBytes)
	if err != nil {
		t.Fatalf("appkey.FromPEM: %v", err)
	}
	appClient, err := client.NewAppClient(signer, strconv.FormatInt(app.ID, 10))
	if err != nil {
		t.Fatalf("NewAppClient: %v", err)
	}
	perms := map[string]string{
		"contents": "read", "pull_requests": "read", "members": "read",
		"administration": "read", "organization_administration": "read",
		"organization_rulesets": "read",
	}
	return gpDoctorTokenSource{mint: func(ctx context.Context, repo string) (doctor.Token, error) {
		owner, name, _ := strings.Cut(repo, "/")
		inst, err := appClient.RepoInstallation(ctx, owner, name)
		if err != nil {
			if gh.IsNotFound(err) {
				return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenNotFound}
			}
			return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenUnavailable}
		}
		tok, err := appClient.CreateInstallationToken(ctx, inst.GetID(), perms, []string{name})
		if err != nil {
			return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenRefused}
		}
		return doctor.Token{Value: tok.GetToken(), Permissions: tok.GetPermissions(), Repository: repo}, nil
	}}
}

func newGithubFakeDoctorEnv(t *testing.T) (*ghfaketest.Env, *gh.Client, *ghfaketest.App) {
	t.Helper()
	env := ghfaketest.Start(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "app", true)
	env.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	env.InstallApp(t, app, "acme", nil, nil)
	client, err := gh.New(env.APIURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	return env, client, app
}

func createDoctorRulesetWithBypass(t *testing.T, env *ghfaketest.Env, token string) {
	t.Helper()
	body := map[string]any{
		"name": "merge-checkers", "target": "branch", "enforcement": "active",
		"bypass_actors": []any{map[string]any{"actor_type": "OrganizationAdmin", "bypass_mode": "always"}},
		"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"~DEFAULT_BRANCH"}}},
		"rules": []any{
			map[string]any{"type": "deletion"},
			map[string]any{"type": "non_fast_forward"},
		},
	}
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, env.APIURL+"repos/acme/app/rulesets", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create ruleset: %d %s", resp.StatusCode, out)
	}
}

func doctorFindingByID(report apigen.DoctorReport, id string) (apigen.DoctorFinding, bool) {
	for _, f := range report.Findings {
		if f.Id == id {
			return f, true
		}
	}
	return apigen.DoctorFinding{}, false
}

func TestS_160_4_RunDoctorServiceAgainstGithubFake(t *testing.T) {
	_, admin, appPool, ctx := testDB(t)
	fakeEnv, client, fakeApp := newGithubFakeDoctorEnv(t)
	createDoctorRulesetWithBypass(t, fakeEnv, fakeEnv.Token(t, "alice"))
	_, readP := issueAndAuth(t, ctx, appPool, "acme", api.ScopeRead)
	tokens := ghfakeDoctorTokenSource(t, client, fakeApp)
	svc := api.NewServiceWithOptions(appPool, api.Options{
		DoctorClient: client, DoctorTokens: tokens, DoctorAppID: fakeApp.ID,
	})
	countEvents := func() int {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme'`).Scan(&n); err != nil {
			t.Fatalf("count events: %v", err)
		}
		return n
	}
	before := countEvents()

	fiftyBranches := make([]string, 0, api.MaxDoctorBranches)
	for i := 0; i < api.MaxDoctorBranches; i++ {
		fiftyBranches = append(fiftyBranches, "b"+strconv.Itoa(i))
	}
	overCapBranches := append(append([]string(nil), fiftyBranches...), "b-over")
	for name, params := range map[string]api.RunDoctorParams{
		"org mismatch":   {Repo: "other/app"},
		"bad repo":       {Repo: "acme"},
		"bad repo slash": {Repo: "acme/app/x"},
		"bad branch":     {Repo: "acme/app", Branches: []string{"../main"}},
		"bad branch chr": {Repo: "acme/app", Branches: []string{"a b"}},
		"dup branch":     {Repo: "acme/app", Branches: []string{"main", "main"}},
		"over cap":       {Repo: "acme/app", Branches: overCapBranches},
	} {
		if _, err := svc.RunDoctor(ctx, readP, params); !errors.Is(err, api.ErrInvalidParameter) {
			t.Errorf("%s err = %v, want ErrInvalidParameter", name, err)
		}
	}

	report, err := svc.RunDoctor(ctx, readP, api.RunDoctorParams{Repo: "acme/app", Branches: []string{"main"}})
	if err != nil {
		t.Fatalf("RunDoctor known finding: %v", err)
	}
	if report.Schema != apigen.McDoctorReportV1 || len(report.Findings) == 0 {
		t.Fatalf("report = %+v", report)
	}
	branchFinding, ok := doctorFindingByID(report, "MC-D-002")
	if !ok || branchFinding.Status != "finding" || branchFinding.PersonOnly || branchFinding.Fix == "" {
		t.Errorf("MC-D-002 = %+v ok=%v, want fixable finding", branchFinding, ok)
	}
	personOnly, ok := doctorFindingByID(report, "MC-D-004")
	if !ok || personOnly.Status != "finding" || !personOnly.PersonOnly {
		t.Errorf("MC-D-004 = %+v ok=%v, want person_only finding", personOnly, ok)
	}

	// Org-only report is unknown MC-D-012.
	orgOnly, err := svc.RunDoctor(ctx, readP, api.RunDoctorParams{})
	if err != nil {
		t.Fatalf("RunDoctor org-only: %v", err)
	}
	if f, ok := doctorFindingByID(orgOnly, "MC-D-012"); !ok || f.Status != "unknown" {
		t.Errorf("org-only MC-D-012 = %+v ok=%v, want unknown", f, ok)
	}

	// Signer unavailable reports unknown, never a false ok.
	unknownSvc := api.NewServiceWithOptions(appPool, api.Options{
		DoctorClient: client, DoctorTokens: gpDoctorTokenSource{}, DoctorAppID: fakeApp.ID,
	})
	unknownReport, err := unknownSvc.RunDoctor(ctx, readP, api.RunDoctorParams{Repo: "acme/app", Branches: []string{"main"}})
	if err != nil {
		t.Fatalf("RunDoctor signer unavailable: %v", err)
	}
	if f, ok := doctorFindingByID(unknownReport, "MC-D-010"); !ok || f.Status != "unknown" {
		t.Errorf("signer unavailable MC-D-010 = %+v ok=%v, want unknown", f, ok)
	}
	if f, ok := doctorFindingByID(unknownReport, "MC-D-001"); !ok || f.Status != "unknown" {
		t.Errorf("signer unavailable MC-D-001 = %+v ok=%v, want unknown", f, ok)
	}
	for _, f := range unknownReport.Findings {
		if f.Status == "ok" {
			t.Errorf("signer unavailable report has false ok: %+v", f)
		}
	}

	// The branch cap allows exactly MaxDoctorBranches and bounds the report
	// size even in the worst case (every branch probe unknown).
	largeReport, err := unknownSvc.RunDoctor(ctx, readP, api.RunDoctorParams{Repo: "acme/app", Branches: fiftyBranches})
	if err != nil {
		t.Fatalf("RunDoctor at branch cap: %v", err)
	}
	largeJSON, err := json.Marshal(largeReport)
	if err != nil {
		t.Fatal(err)
	}
	if len(largeJSON) > api.MaxDoctorReportBytes {
		t.Errorf("max branch report %d bytes exceeds %d", len(largeJSON), api.MaxDoctorReportBytes)
	}
	if len(largeReport.Findings) != api.MaxDoctorFindings {
		t.Errorf("max branch findings = %d, want %d", len(largeReport.Findings), api.MaxDoctorFindings)
	}

	// Missing doctor dependencies fail closed; over-cap branches are refused
	// before dependency checks.
	noDeps := api.NewService(appPool)
	if _, err := noDeps.RunDoctor(ctx, readP, api.RunDoctorParams{Repo: "acme/app"}); !errors.Is(err, api.ErrInternal) {
		t.Errorf("missing deps err = %v, want ErrInternal", err)
	}
	if _, err := noDeps.RunDoctor(ctx, readP, api.RunDoctorParams{Repo: "acme/app", Branches: fiftyBranches}); !errors.Is(err, api.ErrInternal) {
		t.Errorf("at-cap branches no-deps err = %v, want ErrInternal", err)
	}
	if _, err := noDeps.RunDoctor(ctx, readP, api.RunDoctorParams{Repo: "acme/app", Branches: overCapBranches}); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("over-cap no-deps err = %v, want ErrInvalidParameter", err)
	}

	if after := countEvents(); after != before {
		t.Errorf("runDoctor appended events: before=%d after=%d", before, after)
	}
}

func TestS_160_4_ExplainHoldReleasedDecisionSummary(t *testing.T) {
	db, _, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	world := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{GitHubLogin: "alice", GitHubID: 42, CounterStep: 1})
	policy := checks.M1Policy([]string{world.personID}, []string{"acme/app", "acme/other"})
	policy.Release.AllowInitiators = true
	policyHash := engine.HashPolicy(policy)
	appendAPIApp(t, ctx, app, "acme", events.Draft{
		Type: facts.TypePolicyVersion, Actor: "init", Subject: policyHash,
		Payload: facts.PolicyVersion{Policy: policy},
	})
	clock := newTestClock(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	producer, err := queue.NewProducer(app)
	if err != nil {
		t.Fatal(err)
	}
	flowSvc, err := flow.NewService(flow.Options{
		Pool: app, Producer: producer,
		Log:   events.NewLog(append(flow.Projectors(), release.Projectors()...)...),
		Clock: clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := api.NewServiceWithOptions(app, api.Options{Now: clock.Now, Producer: producer})
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)
	_, proposeP := issueAndAuth(t, ctx, app, "acme", api.ScopePropose)
	auth := api.NewAuthenticatorWithClock(app, clock.Now)
	signIn := api.NewSignInService(app, api.SignInOptions{Now: clock.Now})
	signInRes := beginAndSignIn(t, ctx, app, signIn, world)
	sessionP, err := auth.AuthenticateSession(ctx, signInRes.Token)
	if err != nil {
		t.Fatal(err)
	}

	type releaseCase struct {
		pr          int64
		verdict     engine.VerdictKind
		outcome     engine.Outcome
		wantOutcome apigen.ExplainHoldOutcome
		wantHeld    bool
	}
	cases := []*releaseCase{
		{pr: 1, verdict: engine.VerdictDeny, outcome: engine.OutcomeHeld, wantOutcome: apigen.ExplainHoldOutcomeHeld, wantHeld: true},
		{pr: 2, verdict: engine.VerdictGrey, outcome: engine.OutcomePending, wantOutcome: apigen.ExplainHoldOutcomePending, wantHeld: false},
	}
	for _, tc := range cases {
		decisionID, _, _, _ := seedDecision(t, ctx, app, signer, decisionSeed{
			Org: "acme", Repo: "app", PR: tc.pr, Policy: policy, PolicyHash: policyHash,
			Outcome: tc.outcome, VerdictKind: tc.verdict,
		})
		before, err := svc.ExplainHold(ctx, readP, api.ExplainHoldParams{Owner: "acme", Repo: "app", Number: tc.pr})
		if err != nil {
			t.Fatalf("before release ExplainHold PR %d: %v", tc.pr, err)
		}
		if before.Outcome != tc.wantOutcome || before.Passes || !before.RequiresPerson ||
			!before.Release.Allowed || strings.HasPrefix(before.Summary, "Released:") {
			t.Errorf("before release PR %d = %+v", tc.pr, before)
		}
		request, created, err := svc.CreateReleaseRequest(ctx, proposeP, decisionID, "")
		if err != nil || !created {
			t.Fatalf("CreateReleaseRequest PR %d = %+v created=%v err=%v", tc.pr, request, created, err)
		}
		digest, err := base64.RawURLEncoding.DecodeString(request.Digest)
		if err != nil {
			t.Fatal(err)
		}
		assertion, err := world.auth.GetAssertion(world.rpID, world.origin, digest, webauthntest.Mutate{})
		if err != nil {
			t.Fatalf("GetAssertion PR %d: %v", tc.pr, err)
		}
		b64 := base64.RawURLEncoding.EncodeToString
		wire := facts.ReleaseAssertion{
			CredentialID:      b64(assertion.CredentialID),
			AuthenticatorData: b64(assertion.AuthenticatorData),
			ClientDataJSON:    b64(assertion.ClientDataJSON),
			Signature:         b64(assertion.Signature),
		}
		if _, err := svc.ApproveReleaseRequest(ctx, sessionP, request.ReleaseRequestId, wire, ""); err != nil {
			t.Fatalf("ApproveReleaseRequest PR %d: %v", tc.pr, err)
		}
		if err := flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: "acme", DecisionID: decisionID, Trigger: "test"}); err != nil {
			t.Fatalf("flow Combine PR %d: %v", tc.pr, err)
		}
		out, err := svc.ExplainHold(ctx, readP, api.ExplainHoldParams{Owner: "acme", Repo: "app", Number: tc.pr})
		if err != nil {
			t.Fatalf("released ExplainHold PR %d: %v", tc.pr, err)
		}
		if out.Outcome != tc.wantOutcome || out.Held != tc.wantHeld || !out.Passes ||
			out.RequiresPerson || out.Release.Allowed || out.Release.ApproveUrl != nil {
			t.Errorf("released PR %d = %+v", tc.pr, out)
		}
		if !strings.HasPrefix(out.Summary, "Released:") ||
			!strings.Contains(out.Summary, world.personID) ||
			!strings.Contains(out.Summary, "2026-12-20T12:00:00Z") {
			t.Errorf("released PR %d summary = %q, want Released with person and time", tc.pr, out.Summary)
		}
	}

	// A newer policy makes the released decisions stale for release purposes,
	// but their released facts still pass; release.allowed stays false and the
	// summary still reports Released rather than Held/Pending.
	stalePolicy := policy
	stalePolicy.Repos = []string{"acme/app", "acme/other", "acme/third"}
	staleHash := engine.HashPolicy(stalePolicy)
	appendAPIApp(t, ctx, app, "acme", events.Draft{
		Type: facts.TypePolicyVersion, Actor: "init", Subject: staleHash,
		Payload: facts.PolicyVersion{Policy: stalePolicy},
	})
	for _, tc := range cases {
		out, err := svc.ExplainHold(ctx, readP, api.ExplainHoldParams{Owner: "acme", Repo: "app", Number: tc.pr})
		if err != nil {
			t.Fatalf("stale released ExplainHold PR %d: %v", tc.pr, err)
		}
		if out.Outcome != tc.wantOutcome || out.Held != tc.wantHeld || !out.Passes ||
			out.RequiresPerson || out.Release.Allowed || out.Release.ApproveUrl != nil {
			t.Errorf("stale released PR %d = %+v", tc.pr, out)
		}
		if !strings.HasPrefix(out.Summary, "Released:") {
			t.Errorf("stale released PR %d summary = %q, want Released", tc.pr, out.Summary)
		}
	}
}
