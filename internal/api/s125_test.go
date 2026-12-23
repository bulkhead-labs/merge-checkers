package api_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func intPtrAPI125(v int) *int { return &v }

func TestS_125_1_GetPolicyServiceVerifiedReadOnly(t *testing.T) {
	_, admin, app, ctx := testDB(t)

	policy := checks.M1Policy([]string{"alice"}, []string{"acme/app"})
	policy.Checks = append(policy.Checks, engine.Check{
		ID:           "llm-review",
		Mode:         engine.ModeAdvisory,
		Weight:       2,
		ClassWeights: map[engine.ChangeClass]int{engine.ClassPrivileged: 3},
		Kind:         engine.CheckKindLLM,
		LLM: &engine.LLMCheck{
			Prompt:          "Review this diff.\n<script>alert(1)</script>",
			Model:           "m",
			MaxInputBytes:   4096,
			MaxOutputTokens: 512,
			MaxCostMicros:   5000,
			TimeoutSeconds:  30,
			RateLimit:       engine.RateLimit{Runs: 2, WindowSeconds: 60},
			SpendCap:        engine.SpendCap{Micros: 100000, WindowSeconds: 3600},
			Fallback:        true,
		},
	})
	policy.Governance = &engine.Governance{
		Admins:                 []string{"per_" + strings.Repeat("a", 32)},
		AdminQuorum:            intPtrAPI125(1),
		EnrollmentDelaySeconds: intPtrAPI125(0),
	}
	policy.Models = map[string]engine.ModelEndpoint{
		"m": {
			Provider: engine.ProviderAnthropic,
			Model:    "claude-example",
			BaseURL:  "https://api.example.com/v1",
			KeyName:  "worker_key",
			Price:    engine.TokenPrice{InputMicrosPerMTok: 3, OutputMicrosPerMTok: 15},
			Limits:   engine.ModelLimits{ContextTokens: 200000, MaxOutputTokens: 8192},
			Capability: engine.CapabilityProfile{
				V:                    1,
				StructuredOutputTier: 2,
				ReasoningOutput:      engine.ReasoningOutput{ThinkTags: true, ReasoningContent: true},
				Refusals:             "error",
			},
		},
	}
	policyHash := engine.HashPolicy(policy)
	if policyHash == "" {
		t.Fatal("HashPolicy returned empty")
	}
	appendAPIApp(t, ctx, app, "acme", events.Draft{
		Type:    facts.TypePolicyVersion,
		Actor:   "init",
		Subject: policyHash,
		Payload: facts.PolicyVersion{Policy: policy},
	})

	clock := newTestClock(time.Now().UTC().Add(time.Minute).Truncate(time.Second))
	svc := api.NewServiceWithClock(app, clock.Now)
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)
	_, proposeP := issueAndAuth(t, ctx, app, "acme", api.ScopePropose)
	revokedToken, err := apitest.IssueToken(ctx, app, "acme", api.ScopeRead, "revoked", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	revokedP, err := api.NewAuthenticator(app).Authenticate(ctx, revokedToken)
	if err != nil {
		t.Fatal(err)
	}
	if err := apitest.RevokeToken(ctx, app, "acme", revokedToken); err != nil {
		t.Fatal(err)
	}

	world := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{GitHubLogin: "alice", GitHubID: 42, CounterStep: 1})
	signIn := api.NewSignInService(app, api.SignInOptions{Now: clock.Now})
	auth := api.NewAuthenticatorWithClock(app, clock.Now)
	sessionP, err := auth.AuthenticateSession(ctx, beginAndSignIn(t, ctx, app, signIn, world).Token)
	if err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}

	var beforeCount int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events`).Scan(&beforeCount); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		p    api.Principal
	}{
		{"read bearer", readP},
		{"propose bearer", proposeP},
		{"session", sessionP},
	} {
		view, err := svc.GetPolicy(ctx, tc.p)
		if err != nil {
			t.Fatalf("%s GetPolicy: %v", tc.name, err)
		}
		if view.PolicyHash != policyHash || view.PolicySeq != 1 {
			t.Errorf("%s hash/seq = %q/%d, want %q/1", tc.name, view.PolicyHash, view.PolicySeq, policyHash)
		}
		if len(view.Policy.Checks) != 2 || view.Policy.Checks[0].Id != "ci-workflow-edits" ||
			view.Policy.Checks[1].Id != "llm-review" || view.Policy.Checks[1].Llm == nil ||
			view.Policy.Checks[1].Llm.Prompt != policy.Checks[1].LLM.Prompt ||
			view.Policy.Checks[1].Llm.Model != "m" ||
			view.Policy.Checks[1].ClassWeights == nil ||
			(*view.Policy.Checks[1].ClassWeights)["privileged"] != 3 {
			t.Errorf("%s policy checks = %+v", tc.name, view.Policy.Checks)
		}
		if view.Policy.Checks[0].ClassWeights != nil {
			t.Errorf("%s rule class_weights = %v, want nil pointer for null", tc.name, view.Policy.Checks[0].ClassWeights)
		}
		if view.Policy.Release.Aaguids != nil {
			t.Errorf("%s release.aaguids = %v, want nil pointer for null", tc.name, view.Policy.Release.Aaguids)
		}
		if view.Policy.Governance == nil || view.Policy.Governance.AdminQuorum == nil ||
			*view.Policy.Governance.AdminQuorum != 1 || view.Policy.Governance.EnrollmentDelaySeconds == nil ||
			*view.Policy.Governance.EnrollmentDelaySeconds != 0 {
			t.Errorf("%s governance = %+v", tc.name, view.Policy.Governance)
		}
		models := view.Policy.Models
		if models == nil {
			t.Fatalf("%s models is nil", tc.name)
		}
		endpoint, ok := (*models)["m"]
		if !ok || endpoint.BaseUrl != "https://api.example.com/v1" || endpoint.KeyName != "worker_key" ||
			endpoint.Price.OutputMicrosPerMtok != 15 || endpoint.Limits.ContextTokens != 200000 ||
			!endpoint.Capability.ReasoningOutput.ThinkTags {
			t.Errorf("%s model endpoint = %+v", tc.name, endpoint)
		}
		raw, err := json.Marshal(view)
		if err != nil {
			t.Fatalf("%s marshal view: %v", tc.name, err)
		}
		if !strings.Contains(string(raw), `"aaguids":null`) {
			t.Errorf("%s JSON missing nullable aaguids: %s", tc.name, raw)
		}
	}
	var afterCount int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events`).Scan(&afterCount); err != nil {
		t.Fatal(err)
	}
	if afterCount != beforeCount {
		t.Errorf("GetPolicy appended events: before=%d after=%d", beforeCount, afterCount)
	}

	// Missing policy is ErrNotFound; other orgs only see their own policy.
	_, otherReadP := issueAndAuth(t, ctx, app, "other", api.ScopeRead)
	if _, err := svc.GetPolicy(ctx, otherReadP); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("other org GetPolicy = %v, want ErrNotFound", err)
	}
	_, otherProposeP := issueAndAuth(t, ctx, app, "other", api.ScopePropose)
	if _, err := svc.GetPolicy(ctx, otherProposeP); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("other org propose GetPolicy = %v, want ErrNotFound", err)
	}
	otherPolicy := checks.M1Policy([]string{"bob"}, []string{"other/app"})
	otherHash := engine.HashPolicy(otherPolicy)
	appendAPIApp(t, ctx, app, "other", events.Draft{
		Type:    facts.TypePolicyVersion,
		Actor:   "init",
		Subject: otherHash,
		Payload: facts.PolicyVersion{Policy: otherPolicy},
	})
	otherView, err := svc.GetPolicy(ctx, otherReadP)
	if err != nil {
		t.Fatalf("other org GetPolicy after seed: %v", err)
	}
	if otherView.PolicyHash != otherHash {
		t.Errorf("other org policy hash = %q, want %q", otherView.PolicyHash, otherHash)
	}
	if acmeView, err := svc.GetPolicy(ctx, readP); err != nil || acmeView.PolicyHash != policyHash {
		t.Errorf("acme policy changed by other org: %v %q", err, acmeView.PolicyHash)
	}

	// Bad, revoked and zero principals are refused before reading anything.
	for label, p := range map[string]api.Principal{
		"zero":    {},
		"revoked": revokedP,
	} {
		if _, err := svc.GetPolicy(ctx, p); !errors.Is(err, api.ErrUnauthenticated) {
			t.Errorf("%s principal = %v, want ErrUnauthenticated", label, err)
		}
	}

	// A tampered policy fact fails closed as ErrChainInvalid.
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	var body []byte
	if err := admin.QueryRow(ctx, `SELECT body FROM public.events WHERE org_id='acme' AND type='policy.version' ORDER BY seq DESC LIMIT 1`).Scan(&body); err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), body...)
	tampered[0] = ' '
	if _, err := admin.Exec(ctx, `UPDATE public.events SET body=$1 WHERE org_id='acme' AND type='policy.version'`, tampered); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GetPolicy(ctx, readP); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered GetPolicy = %v, want ErrChainInvalid", err)
	}
}
