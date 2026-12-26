package api_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
)

func s195ClonePolicy(t *testing.T, p engine.Policy) engine.Policy {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var out engine.Policy
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func s195ModelEndpoint() engine.ModelEndpoint {
	return engine.ModelEndpoint{
		Provider: engine.ProviderAnthropic,
		Model:    "claude-example",
		BaseURL:  "https://api.example.com/v1",
		KeyName:  "worker_key",
		Price:    engine.TokenPrice{InputMicrosPerMTok: 3, OutputMicrosPerMTok: 15},
		Limits:   engine.ModelLimits{ContextTokens: 200000, MaxOutputTokens: 8192},
		Capability: engine.CapabilityProfile{
			V: 1, StructuredOutputTier: 2, Refusals: "error",
		},
	}
}

func s195EgressPolicy(t *testing.T, base engine.Policy) engine.Policy {
	t.Helper()
	next := s195ClonePolicy(t, base)
	next.Models = map[string]engine.ModelEndpoint{"m2": s195ModelEndpoint()}
	next.Checks = append(next.Checks, engine.Check{
		ID: "llm-review", Mode: engine.ModeRequired, Weight: 1, Kind: engine.CheckKindLLM,
		LLM: &engine.LLMCheck{
			Prompt: "Review this diff.", Model: "m2", MaxInputBytes: 4096, MaxOutputTokens: 512,
			MaxCostMicros: 5000, TimeoutSeconds: 30,
			RateLimit: engine.RateLimit{Runs: 2, WindowSeconds: 60},
			SpendCap:  engine.SpendCap{Micros: 100000, WindowSeconds: 3600},
		},
	})
	if err := engine.ValidatePolicy(next); err != nil {
		t.Fatalf("egress policy invalid: %v", err)
	}
	return next
}

func s195NeutralPolicy(t *testing.T, base engine.Policy) engine.Policy {
	t.Helper()
	next := s195ClonePolicy(t, base)
	next.Models = map[string]engine.ModelEndpoint{"unused": s195ModelEndpoint()}
	if err := engine.ValidatePolicy(next); err != nil {
		t.Fatalf("neutral policy invalid: %v", err)
	}
	return next
}

func TestS_195_5_ServiceProposalEffectPolicyDiffAndPolicyEndpoint(t *testing.T) {
	env := newS58Env(t, s58Options{
		policy: func(e *s58Env) engine.Policy {
			p := s58Policy([]string{e.admin.personID}, nil)
			p.Repos = []string{"acme/app"}
			return p
		},
	})

	// No waiting by default: a loosening change has waits=false and delay 0
	// (this differs from policydiff.Result.Waits, which is true for a
	// loosening change on a policy with a gated repo).
	loosen := s195ClonePolicy(t, env.policy)
	loosen.Repos = nil
	loosenView, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &loosen}, "")
	if err != nil || !created {
		t.Fatalf("create loosening policy.change = %+v created=%v err=%v", loosenView, created, err)
	}
	if loosenView.Effect.Kind != apigen.Loosening || loosenView.Effect.Egress ||
		loosenView.Effect.Waits || loosenView.Effect.DelaySeconds != 0 {
		t.Errorf("loosening effect = %+v, want loosening, no egress, waits false, delay 0", loosenView.Effect)
	}
	if loosenView.PolicyDiff == nil {
		t.Fatal("policy.change response missing policy_diff")
	}
	pd := loosenView.PolicyDiff
	loosenAction, err := loosenView.Action.AsPolicyChangeAction()
	if err != nil {
		t.Fatalf("loosening action is not policy.change: %v", err)
	}
	if pd.BasePolicyHash != loosenView.BasePolicyHash || pd.PolicyHash != loosenAction.PolicyHash {
		t.Errorf("policy_diff hashes = %s/%s, want base/proposed", pd.BasePolicyHash, pd.PolicyHash)
	}
	if pd.TotalChanges != len(pd.Changes) || len(pd.Changes) == 0 || pd.Omitted != (apigen.PolicyDiffOmitted{}) {
		t.Errorf("policy_diff counts = total %d changes %d omitted %+v", pd.TotalChanges, len(pd.Changes), pd.Omitted)
	}
	foundRepos := false
	for _, c := range pd.Changes {
		if c.Path == "repos" {
			foundRepos = true
			if c.Effect != apigen.Loosening || c.Egress {
				t.Errorf("repos change = %+v, want loosening non-egress", c)
			}
		}
		for _, s := range []string{c.Path, c.Area, c.Summary, c.Before, c.After} {
			for _, r := range s {
				if r < 0x20 || r == 0x7f || r > 0x7e {
					t.Errorf("raw control/non-ASCII char U+%04X in %+v", r, c)
				}
			}
		}
	}
	if !foundRepos {
		t.Errorf("policy_diff missing repos removal: %+v", pd.Changes)
	}

	// Egress policy.change carries loosening + egress and the new destination.
	egressPolicy := s195EgressPolicy(t, env.policy)
	egressView, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &egressPolicy}, "")
	if err != nil || !created {
		t.Fatalf("create egress policy.change = %+v created=%v err=%v", egressView, created, err)
	}
	if egressView.Effect.Kind != apigen.Loosening || !egressView.Effect.Egress ||
		egressView.Effect.Waits || egressView.Effect.DelaySeconds != 0 {
		t.Errorf("egress effect = %+v", egressView.Effect)
	}
	if egressView.PolicyDiff == nil || egressView.PolicyDiff.Changes[0].Effect != apigen.Loosening || !egressView.PolicyDiff.Changes[0].Egress {
		t.Errorf("egress policy_diff first change = %+v", egressView.PolicyDiff)
	}

	// Tightening and neutral actions have their effect and no policy_diff.
	tighten := s195ClonePolicy(t, env.policy)
	tighten.Repos = []string{"acme/app", "acme/other"}
	tightenView, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &tighten}, "")
	if err != nil || !created || tightenView.Effect.Kind != apigen.Tightening {
		t.Errorf("tightening policy.change = %+v created=%v err=%v", tightenView.Effect, created, err)
	}
	neutral := s195NeutralPolicy(t, env.policy)
	neutralView, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &neutral}, "")
	if err != nil || !created || neutralView.Effect.Kind != apigen.Neutral {
		t.Errorf("neutral policy.change = %+v created=%v err=%v", neutralView.Effect, created, err)
	}

	// Effect on every action type; policy_diff only on policy.change.
	memberAdd, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "person.add", GitHubLogin: "bob", Roles: []string{"member"}}, "")
	if err != nil || !created {
		t.Fatalf("person.add member = %+v created=%v err=%v", memberAdd, created, err)
	}
	if memberAdd.Effect.Kind != apigen.Neutral || memberAdd.PolicyDiff != nil {
		t.Errorf("person.add member effect = %+v policy_diff = %+v", memberAdd.Effect, memberAdd.PolicyDiff)
	}
	adminAdd, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "person.add", GitHubLogin: "carol", Roles: []string{"admin"}}, "")
	if err != nil || !created {
		t.Fatalf("person.add admin = %+v created=%v err=%v", adminAdd, created, err)
	}
	if adminAdd.Effect.Kind != apigen.Loosening || adminAdd.PolicyDiff != nil {
		t.Errorf("person.add admin effect = %+v policy_diff = %+v", adminAdd.Effect, adminAdd.PolicyDiff)
	}
	enroll, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "")
	if err != nil || !created || enroll.Effect.Kind != apigen.Tightening || enroll.PolicyDiff != nil {
		t.Errorf("key.enroll = %+v created=%v err=%v", enroll.Effect, created, err)
	}
	revoke, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.revoke", CredentialID: env.admin.credentialID}, "")
	if err != nil || !created || revoke.Effect.Kind != apigen.Tightening || revoke.PolicyDiff != nil {
		t.Errorf("key.revoke = %+v created=%v err=%v", revoke.Effect, created, err)
	}

	// Summaries carry effect and never policy_diff.
	page, err := env.svc.ListProposals(env.ctx, env.readP, api.ListProposalsParams{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]apigen.ProposalEffect{}
	for _, item := range page.Items {
		byID[item.ProposalId] = item.Effect
		raw, err := json.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if _, ok := m["policy_diff"]; ok {
			t.Errorf("ProposalSummary %s includes policy_diff", item.ProposalId)
		}
	}
	if byID[loosenView.ProposalId] != loosenView.Effect || byID[enroll.ProposalId] != enroll.Effect ||
		byID[adminAdd.ProposalId] != adminAdd.Effect || byID[memberAdd.ProposalId] != memberAdd.Effect {
		t.Errorf("summary effects = %+v", byID)
	}

	// Delayed proposals: waits and delay_seconds come from signed
	// applies_at - created_at, regardless of classification (key.enroll is
	// tightening and Result.Waits is false, but the signed proposal waits).
	delayedEnv := newS58Env(t, s58Options{
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Repos = []string{"acme/app"}
				p.Governance = &engine.Governance{
					Admins: []string{e.admin.personID}, AdminQuorum: intPtrAPI(1), ChangeDelaySeconds: intPtrAPI(600),
				}
			})
		},
	})
	delayed, created, err := delayedEnv.svc.CreateProposal(delayedEnv.ctx, delayedEnv.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: delayedEnv.admin.personID}, "")
	if err != nil || !created {
		t.Fatalf("delayed key.enroll = %+v created=%v err=%v", delayed, created, err)
	}
	if delayed.Effect.Kind != apigen.Tightening || !delayed.Effect.Waits || delayed.Effect.DelaySeconds != 600 {
		t.Errorf("delayed tightening effect = %+v, want tightening waits=true delay=600", delayed.Effect)
	}
	delayedAgain, err := delayedEnv.svc.GetProposal(delayedEnv.ctx, delayedEnv.readP, delayed.ProposalId)
	if err != nil || delayedAgain.Effect != delayed.Effect {
		t.Errorf("delayed GET effect = %+v err=%v, want %+v", delayedAgain.Effect, err, delayed.Effect)
	}

	// getProposalPolicy authorization, 200, not-latest stability, 404 and 400.
	if _, err := env.svc.GetProposalPolicy(env.ctx, api.Principal{}, loosenView.ProposalId); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("zero principal GetProposalPolicy = %v, want ErrUnauthenticated", err)
	}
	if _, err := env.svc.GetProposalPolicy(env.ctx, env.readP, "bad"); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("bad id GetProposalPolicy = %v, want ErrInvalidParameter", err)
	}
	if _, err := env.svc.GetProposalPolicy(env.ctx, env.readP, enroll.ProposalId); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("non-policy GetProposalPolicy = %v, want ErrNotFound", err)
	}
	if _, err := env.svc.GetProposalPolicy(env.ctx, env.readP, "prp_"+repeatHex("0", 32)); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("unknown GetProposalPolicy = %v, want ErrNotFound", err)
	}
	// Seed a newer policy: getProposalPolicy and policy_diff must still show
	// the signed base and proposed policies, never the latest policy.
	newer := s195ClonePolicy(t, env.policy)
	newer.Repos = []string{"acme/another"}
	s58SeedPolicy(t, env.ctx, env.appPool, "acme", newer)
	for _, tc := range []struct {
		name string
		p    api.Principal
	}{
		{"read", env.readP}, {"propose", env.proposeP}, {"session", env.sessionP},
	} {
		pp, err := env.svc.GetProposalPolicy(env.ctx, tc.p, loosenView.ProposalId)
		if err != nil {
			t.Fatalf("%s GetProposalPolicy: %v", tc.name, err)
		}
		if pp.BasePolicyHash != env.baseHash || pp.PolicyHash != engine.HashPolicy(loosen) {
			t.Errorf("%s hashes = %s/%s", tc.name, pp.BasePolicyHash, pp.PolicyHash)
		}
		baseRaw, err := policyDocJSON(env.policy)
		if err != nil {
			t.Fatal(err)
		}
		wantRaw, err := policyDocJSON(loosen)
		if err != nil {
			t.Fatal(err)
		}
		gotBase, _ := json.Marshal(pp.Base)
		gotNext, _ := json.Marshal(pp.Proposed)
		if string(gotBase) != string(baseRaw) || string(gotNext) != string(wantRaw) {
			t.Errorf("%s policy documents do not match signed base/proposed", tc.name)
		}
	}
	stillOld, err := env.svc.GetProposal(env.ctx, env.readP, loosenView.ProposalId)
	if err != nil || stillOld.PolicyDiff == nil || stillOld.PolicyDiff.BasePolicyHash != env.baseHash {
		t.Errorf("policy_diff after newer policy = %+v err=%v", stillOld.PolicyDiff, err)
	}

	// Tampered proposal.created fact fails closed chain_invalid.
	tamperEnv := newS58Env(t, s58Options{
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, nil)
		},
	})
	tamperNext := s195ClonePolicy(t, tamperEnv.policy)
	tamperNext.Repos = []string{"acme/app", "acme/other"}
	tamperProp, _, err := tamperEnv.svc.CreateProposal(tamperEnv.ctx, tamperEnv.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &tamperNext}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tamperEnv.adminPool.Exec(tamperEnv.ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := tamperEnv.adminPool.Exec(tamperEnv.ctx,
		`UPDATE public.events SET body = body || ' ' WHERE org_id='acme' AND type=$1 AND subject=$2`,
		facts.TypeProposalCreated, tamperProp.ProposalId); err != nil {
		t.Fatal(err)
	}
	if _, err := tamperEnv.adminPool.Exec(tamperEnv.ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := tamperEnv.svc.GetProposalPolicy(tamperEnv.ctx, tamperEnv.readP, tamperProp.ProposalId); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered GetProposalPolicy = %v, want ErrChainInvalid", err)
	}
}

func repeatHex(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}

func policyDocJSON(p engine.Policy) ([]byte, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	var doc apigen.PolicyDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}
