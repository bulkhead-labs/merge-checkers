package api_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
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
		return doctor.Token{Value: tok.GetToken(), Permissions: gh.PermissionMap(tok.GetPermissions()), Repository: repo}, nil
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

	for name, params := range map[string]api.RunDoctorParams{
		"org mismatch":   {Repo: "other/app"},
		"bad repo":       {Repo: "acme"},
		"bad repo slash": {Repo: "acme/app/x"},
		"bad branch":     {Repo: "acme/app", Branches: []string{"../main"}},
		"bad branch chr": {Repo: "acme/app", Branches: []string{"a b"}},
		"dup branch":     {Repo: "acme/app", Branches: []string{"main", "main"}},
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

	// Missing doctor dependencies fail closed.
	noDeps := api.NewService(appPool)
	if _, err := noDeps.RunDoctor(ctx, readP, api.RunDoctorParams{Repo: "acme/app"}); !errors.Is(err, api.ErrInternal) {
		t.Errorf("missing deps err = %v, want ErrInternal", err)
	}

	if after := countEvents(); after != before {
		t.Errorf("runDoctor appended events: before=%d after=%d", before, after)
	}
}
