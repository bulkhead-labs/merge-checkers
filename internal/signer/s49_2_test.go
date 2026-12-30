package signer

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

type stubReleaseVerifier struct {
	releases []engine.Release
}

func (s stubReleaseVerifier) VerifyReleases(_ context.Context, _ pgx.Tx, _, _ string, _ []facts.ReleaseRecord) ([]engine.Release, error) {
	return s.releases, nil
}

func makeRelease(t *testing.T, k engine.Key, id string) engine.Release {
	t.Helper()
	action := engine.ReleaseAction{
		Action:     "release",
		Org:        k.Org,
		Repo:       k.Repo,
		PR:         1,
		Head:       k.Head,
		Base:       k.Base,
		BaseRef:    k.BaseRef,
		Decision:   id,
		PolicyHash: k.PolicyHash,
		Nonce:      "nonce-1",
		Expires:    300,
	}
	digest, err := action.Digest()
	if err != nil {
		t.Fatalf("action.Digest: %v", err)
	}
	return engine.Release{
		Action: action,
		Signatures: []engine.Signature{{
			Person:       "alice",
			GitHubID:     999, // not in Initiators
			Credential:   "cred-alice",
			Digest:       digest,
			UserVerified: true,
			AAGUID:       "aaguid-test",
			UsableAfter:  0,
			SignedAt:     200,
		}},
	}
}

func seedPRInput(t *testing.T, env *testEnv, reasons []string) {
	t.Helper()
	if reasons == nil {
		reasons = []string{}
	}
	env.appendDrafts(events.Draft{
		Type:    facts.TypePRInput,
		Actor:   "ingest",
		Subject: "app#1",
		Payload: facts.PRInput{
			Repo:      "app",
			PR:        1,
			Head:      env.head,
			Base:      env.base,
			InputHash: strings.Repeat("a", 64),
			Complete:  true,
			Readable:  true,
			Reasons:   reasons,
		},
	})
}

func TestS_49_2_SignerUsesSnapshotInitiatorsComplete(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	snap := defaultSnapshot("app", 1, env.head, env.base)
	snap.InitiatorsComplete = true
	env.seedSnapshot(snap)
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictDeny, 100))

	rel := makeRelease(t, k, id)
	env.seedRelease(id, facts.ReleaseRecord{Action: rel.Action, Assertions: []json.RawMessage{json.RawMessage(`{"opaque":true}`)}})
	env.service.verifier = stubReleaseVerifier{releases: []engine.Release{rel}}

	// pr.input says the opposite of the snapshot: the signer never reads it.
	seedPRInput(t, env, []string{facts.ReasonInitiatorsTruncated})
	req := settleReq(k, id, 1)
	resp, apiErr := env.httpClient.Settle(context.Background(), req)
	if apiErr != nil {
		t.Fatalf("settle complete snapshot: %v", apiErr)
	}
	if resp.Conclusion != "success" {
		t.Fatalf("complete snapshot conclusion = %q, want success (reasons %v)", resp.Conclusion, resp.Reasons)
	}
	run := env.latestRun(env.head)
	if run.GetConclusion() != "success" || !titleMatches(run.GetOutput().GetTitle(), "Released") {
		t.Errorf("complete snapshot check run = %s/%s, want success/Released", run.GetConclusion(), run.GetOutput().GetTitle())
	}
	settled := env.signerSettledFacts()
	if len(settled) != 1 || settled[0]["passes"] != true || settled[0]["conclusion"] != "success" ||
		settled[0]["outcome"] != "held" {
		t.Errorf("complete snapshot signer.settled = %v, want passes=true success held", settled)
	}

	// Same key and release, but the latest snapshot says incomplete while
	// pr.input says complete: release must be refused.
	snap.InitiatorsComplete = false
	env.seedSnapshot(snap)
	seedPRInput(t, env, []string{})
	resp, apiErr = env.httpClient.Settle(context.Background(), req)
	if apiErr != nil {
		t.Fatalf("settle incomplete snapshot: %v", apiErr)
	}
	if resp.Conclusion != "failure" {
		t.Fatalf("incomplete snapshot conclusion = %q, want failure (reasons %v)", resp.Conclusion, resp.Reasons)
	}
	run = env.latestRun(env.head)
	if run.GetConclusion() != "failure" || !titleMatches(run.GetOutput().GetTitle(), "Held") {
		t.Errorf("incomplete snapshot check run = %s/%s, want failure/Held", run.GetConclusion(), run.GetOutput().GetTitle())
	}
	settled = env.signerSettledFacts()
	last := settled[len(settled)-1]
	if last["passes"] != false || last["conclusion"] != "failure" || last["outcome"] != "held" {
		t.Errorf("incomplete snapshot signer.settled = %v, want passes=false failure held", last)
	}
}

func TestS_49_2_NewSubjectCopiesInitiatorsAndComplete(t *testing.T) {
	k := engine.Key{
		Org:        "acme",
		Repo:       "app",
		Head:       strings.Repeat("a", 40),
		Base:       strings.Repeat("b", 40),
		BaseRef:    "main",
		PolicyHash: strings.Repeat("c", 64),
	}
	for _, complete := range []bool{true, false} {
		snap := facts.PRSnapshot{
			Repo:               "app",
			PR:                 7,
			Head:               k.Head,
			Base:               k.Base,
			Initiators:         []int64{101, 102},
			InitiatorsComplete: complete,
		}
		subj := facts.NewSubject(k, 7, engine.ClassSensitive, snap, []engine.Deny{})
		if subj.Key != k || subj.PR != 7 || subj.Class != engine.ClassSensitive {
			t.Errorf("subject identity = %+v, want key/pr/class copied", subj)
		}
		if len(subj.Initiators) != 2 || subj.Initiators[0] != 101 || subj.Initiators[1] != 102 {
			t.Errorf("subject initiators = %v, want [101 102]", subj.Initiators)
		}
		if subj.InitiatorsComplete != complete {
			t.Errorf("subject InitiatorsComplete = %v, want %v", subj.InitiatorsComplete, complete)
		}
		snap.Initiators[0] = 999
		if subj.Initiators[0] != 101 {
			t.Error("NewSubject aliased the snapshot initiators slice")
		}
	}
}
