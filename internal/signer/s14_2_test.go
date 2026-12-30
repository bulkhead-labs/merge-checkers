package signer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_14_2_ApprovedGetsSuccessAndSettledFact(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	ph := env.seedPolicy(p)
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	if k.PolicyHash != ph {
		t.Fatalf("policy hash mismatch")
	}
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictPass, 100))

	req := settleReq(k, id, 1)
	resp, apiErr := env.httpClient.Settle(context.Background(), req)
	if apiErr != nil {
		t.Fatalf("settle: %v", apiErr)
	}
	if resp.DecisionID != id || resp.Conclusion != "success" || resp.CheckRunID <= 0 {
		t.Fatalf("settle response = %+v", resp)
	}
	if !hasReasonCode(resp.Reasons, "pass_threshold") {
		t.Errorf("response reasons = %v, want pass_threshold", resp.Reasons)
	}
	run := env.latestRun(env.head)
	if run.GetName() != checkname.ContextFor("main") || run.GetConclusion() != "success" || run.GetExternalID() != id {
		t.Errorf("check run name=%q conclusion=%q external_id=%q", run.GetName(), run.GetConclusion(), run.GetExternalID())
	}
	if run.GetStatus() != "completed" {
		t.Errorf("check run status = %q", run.GetStatus())
	}
	if got := run.GetOutput().GetTitle(); !titleMatches(got, "Approved") {
		t.Errorf("check run title = %q, want Approved", got)
	}
	summary := run.GetOutput().GetSummary()
	if !strings.Contains(summary, id) || !strings.Contains(summary, "pass_threshold") {
		t.Errorf("check run summary = %q", summary)
	}

	// signer.settled is written by mc_signer and visible in signer_facts.
	settled := env.signerSettledFacts()
	if len(settled) != 1 {
		t.Fatalf("signer.settled facts = %d, want 1", len(settled))
	}
	f := settled[0]
	if f["decision_id"] != id || f["conclusion"] != "success" || f["passes"] != true ||
		f["class"] != "ordinary" || f["outcome"] != "approved" || int(f["check_run_id"].(float64)) != int(resp.CheckRunID) {
		t.Errorf("signer.settled payload = %v", f)
	}
	if f["_writer"] != facts.WriterSigner || f["_subject"] != id {
		t.Errorf("signer.settled writer/subject = %v/%v", f["_writer"], f["_subject"])
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var viewCount int
	if err := env.adminPool.QueryRow(ctx, `SELECT count(*) FROM public.signer_facts WHERE subject = $1`, id).Scan(&viewCount); err != nil {
		t.Fatalf("query signer_facts: %v", err)
	}
	if viewCount != 1 {
		t.Errorf("signer_facts rows for decision = %d, want 1", viewCount)
	}
}

func TestS_14_2_DenyAndMissingVerdictPostFailure(t *testing.T) {
	t.Run("deny", func(t *testing.T) {
		env := newTestEnv(t, nil)
		p := basePolicy()
		env.seedPolicy(p)
		k, id := decisionFor(p, "app", 1, env.head, env.base)
		env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
		env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictDeny, 100))

		resp, apiErr := env.httpClient.Settle(context.Background(), settleReq(k, id, 1))
		if apiErr != nil {
			t.Fatalf("settle: %v", apiErr)
		}
		if resp.Conclusion != "failure" {
			t.Errorf("conclusion = %q, want failure", resp.Conclusion)
		}
		if !hasReasonCode(resp.Reasons, "deny_threshold") {
			t.Errorf("reasons = %v, want deny_threshold", resp.Reasons)
		}
		run := env.latestRun(env.head)
		if run.GetConclusion() != "failure" || !titleMatches(run.GetOutput().GetTitle(), "Held") {
			t.Errorf("latest check conclusion=%q title=%q, want failure/Held", run.GetConclusion(), run.GetOutput().GetTitle())
		}
		if strings.Contains(run.GetOutput().GetSummary(), id) == false {
			t.Errorf("summary %q missing decision id", run.GetOutput().GetSummary())
		}
		env.assertNoSuccessEver(env.head)
	})
	t.Run("missing verdict is pending and failure", func(t *testing.T) {
		env := newTestEnv(t, nil)
		p := basePolicy()
		env.seedPolicy(p)
		k, id := decisionFor(p, "app", 1, env.head, env.base)
		env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
		resp, apiErr := env.httpClient.Settle(context.Background(), settleReq(k, id, 1))
		if apiErr != nil {
			t.Fatalf("settle: %v", apiErr)
		}
		if resp.Conclusion != "failure" {
			t.Errorf("conclusion = %q, want failure", resp.Conclusion)
		}
		if !hasReasonCode(resp.Reasons, "waiting_for_verdict") {
			t.Errorf("reasons = %v, want waiting_for_verdict", resp.Reasons)
		}
		run := env.latestRun(env.head)
		if run.GetConclusion() != "failure" || !titleMatches(run.GetOutput().GetTitle(), "Pending") {
			t.Errorf("latest check conclusion=%q title=%q, want failure/Pending", run.GetConclusion(), run.GetOutput().GetTitle())
		}
		env.assertNoSuccessEver(env.head)
	})
}

func stricterClassPolicy() engine.Policy {
	p := engine.DefaultPolicy([]engine.Check{
		{ID: "review", Mode: engine.ModeRequired},
		{ID: "tests", Mode: engine.ModeRequired},
	})
	p.Thresholds = map[engine.ChangeClass]engine.Thresholds{
		engine.ClassOrdinary:   {Hold: 1, Pass: 1},
		engine.ClassSensitive:  {Hold: 1, Pass: 1},
		engine.ClassPrivileged: {Hold: 1, Pass: 2},
	}
	p.Release.Approvers = []string{"alice"}
	p.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {".github/workflows"},
	}
	return p
}

func TestS_14_2_ChangeClassRecomputedFromPaths(t *testing.T) {
	runCase := func(t *testing.T, path string, complete bool, wantConclusion, wantTitle, wantClass string) {
		t.Helper()
		env := newTestEnv(t, nil)
		p := stricterClassPolicy()
		env.seedPolicy(p)
		k, id := decisionFor(p, "app", 1, env.head, env.base)
		snap := defaultSnapshot("app", 1, env.head, env.base)
		snap.Entries = []facts.SnapshotEntry{{Status: "modified", Path: path}}
		snap.Complete = complete
		env.seedSnapshot(snap)
		env.seedVerdicts(id,
			makeVerdict(id, "review", engine.VerdictPass, 100),
			makeVerdict(id, "tests", engine.VerdictGrey, 100),
		)
		resp, apiErr := env.httpClient.Settle(context.Background(), settleReq(k, id, 1))
		if apiErr != nil {
			t.Fatalf("settle: %v", apiErr)
		}
		if resp.Conclusion != wantConclusion {
			t.Errorf("conclusion = %q, want %q (reasons %v)", resp.Conclusion, wantConclusion, resp.Reasons)
		}
		run := env.latestRun(env.head)
		if run.GetConclusion() != wantConclusion || !titleMatches(run.GetOutput().GetTitle(), wantTitle) {
			t.Errorf("check conclusion=%q title=%q, want %q/%q", run.GetConclusion(), run.GetOutput().GetTitle(), wantConclusion, wantTitle)
		}
		settled := env.signerSettledFacts()
		if len(settled) == 0 || settled[len(settled)-1]["class"] != wantClass {
			t.Errorf("settled class = %v, want %q", settled, wantClass)
		}
		if wantConclusion != "success" {
			env.assertNoSuccessEver(env.head)
		}
	}
	t.Run("docs readme ordinary passes", func(t *testing.T) {
		runCase(t, "docs/readme.md", true, "success", "Approved", "ordinary")
	})
	t.Run("workflow privileged is held for a person", func(t *testing.T) {
		runCase(t, ".github/workflows/ci.yml", true, "failure", "Needs a person", "privileged")
	})
	t.Run("incomplete snapshot is privileged", func(t *testing.T) {
		runCase(t, "docs/readme.md", false, "failure", "Needs a person", "privileged")
	})
}

func TestS_14_2_PinnedConclusionMapping(t *testing.T) {
	p := engine.DefaultPolicy([]engine.Check{{ID: "review", Mode: engine.ModeRequired}})
	p.Release.Approvers = []string{"alice"}
	key := engine.Key{Org: "acme", Repo: "app", Head: "0123456789abcdef0123456789abcdef01234567", Base: "fedcba9876543210fedcba9876543210fedcba98", BaseRef: "main", PolicyHash: engine.HashPolicy(p)}
	id := engine.DecisionID(key)
	subj := engine.Subject{Key: key, PR: 1, Class: engine.ClassOrdinary, Initiators: []int64{101}, InitiatorsComplete: true, DeniesKnown: true}
	verdict := func(kind engine.VerdictKind) []engine.Verdict {
		return []engine.Verdict{makeVerdict(id, "review", kind, 100)}
	}

	approved := engine.Decide(p, verdict(engine.VerdictPass), nil, subj)
	heldDeny := engine.Decide(p, verdict(engine.VerdictDeny), nil, subj)
	heldError := engine.Decide(p, verdict(engine.VerdictError), nil, subj)
	pendingMissing := engine.Decide(p, nil, nil, subj)

	needsPolicy := engine.DefaultPolicy([]engine.Check{
		{ID: "review", Mode: engine.ModeRequired},
		{ID: "tests", Mode: engine.ModeRequired},
	})
	needsPolicy.Thresholds = map[engine.ChangeClass]engine.Thresholds{
		engine.ClassOrdinary:   {Hold: 1, Pass: 2},
		engine.ClassSensitive:  {Hold: 1, Pass: 2},
		engine.ClassPrivileged: {Hold: 1, Pass: 2},
	}
	needsPolicy.Release.Approvers = []string{"alice"}
	needsKey := engine.Key{Org: "acme", Repo: "app", Head: key.Head, Base: key.Base, BaseRef: "main", PolicyHash: engine.HashPolicy(needsPolicy)}
	needsID := engine.DecisionID(needsKey)
	needsSubj := engine.Subject{Key: needsKey, PR: 1, Class: engine.ClassOrdinary, Initiators: []int64{101}, InitiatorsComplete: true, DeniesKnown: true}
	needsPerson := engine.Decide(needsPolicy, []engine.Verdict{
		makeVerdict(needsID, "review", engine.VerdictPass, 100),
		makeVerdict(needsID, "tests", engine.VerdictGrey, 100),
	}, nil, needsSubj)

	releasedPolicy := p
	action := engine.ReleaseAction{
		Action: "release", Org: key.Org, Repo: key.Repo, PR: 1,
		Head: key.Head, Base: key.Base, BaseRef: key.BaseRef, Decision: id, PolicyHash: key.PolicyHash,
		Nonce: "nonce-1", Expires: 300,
	}
	digest, err := action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	released := engine.Decide(releasedPolicy, verdict(engine.VerdictDeny), []engine.Release{{
		Action: action,
		Signatures: []engine.Signature{{
			Person: "alice", GitHubID: 999, Credential: "cred", Digest: digest,
			UserVerified: true, AAGUID: "aaguid", UsableAfter: 0, SignedAt: 200,
		}},
	}}, subj)
	if !released.Passes() || !released.Released {
		t.Fatalf("released fixture does not pass: %+v", released)
	}

	invalid := engine.Decide(engine.Policy{}, verdict(engine.VerdictPass), nil, subj)

	cases := []struct {
		name       string
		d          engine.Decision
		reqID      string
		conclusion string
		title      string
	}{
		{"approved", approved, id, "success", "Approved"},
		{"held by deny", heldDeny, id, "failure", "Held"},
		{"held by error", heldError, id, "failure", "Held"},
		{"pending missing", pendingMissing, id, "failure", "Pending"},
		{"needs a person", needsPerson, needsID, "failure", "Needs a person"},
		{"released", released, id, "success", "Released"},
		{"invalid", invalid, engine.DecisionID(key), "failure", "Error"},
		{"id mismatch", approved, "0000000000000000000000000000000000000000000000000000000000000000", "failure", "Error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conclusion, title := conclusionFor(tc.d, tc.reqID)
			if conclusion != tc.conclusion || title != tc.title {
				t.Errorf("conclusionFor = %s/%s, want %s/%s", conclusion, title, tc.conclusion, tc.title)
			}
			if conclusion == "neutral" {
				t.Error("conclusion is neutral")
			}
			wantPass := tc.d.Passes() && tc.d.ID == tc.reqID
			if (conclusion == "success") != wantPass {
				t.Errorf("success=%v but passes/idmatch=%v", conclusion == "success", wantPass)
			}
		})
	}
}
