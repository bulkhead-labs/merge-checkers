package flow_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
	"github.com/bulkhead-labs/merge-checkers/internal/tokenadmin"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const (
	flowReleaseRPID   = "gate.example.com"
	flowReleaseOrigin = "https://gate.example.com"
)

type flowKeyPerson struct {
	PersonID     string
	CredentialID string
	Auth         *webauthntest.Authenticator
	GitHubID     int64
}

func seedFlowKeyPeople(t *testing.T, e *flowEnv, n int) []flowKeyPerson {
	t.Helper()
	log := events.NewLog(append(keys.Projectors(), release.Projectors()...)...)
	kw := keys.NewWriter(log)
	ctx := context.Background()
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := kw.ConfigureRP(ctx, tx, e.org, "init", flowReleaseRPID, flowReleaseOrigin); err != nil {
		t.Fatalf("ConfigureRP: %v", err)
	}
	people := make([]flowKeyPerson, 0, n)
	for i := 0; i < n; i++ {
		auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1})
		if err != nil {
			t.Fatalf("webauthntest.New: %v", err)
		}
		reg, err := auth.MakeCredential(flowReleaseRPID, flowReleaseOrigin, []byte("01234567890123456789012345678901"), []byte("user"))
		if err != nil {
			t.Fatalf("MakeCredential: %v", err)
		}
		personID, err := keys.NewPersonID()
		if err != nil {
			t.Fatal(err)
		}
		ghID := int64(700 + i)
		if _, err := kw.AddPerson(ctx, tx, e.org, "init", personID, []string{facts.RoleAdmin}); err != nil {
			t.Fatalf("AddPerson: %v", err)
		}
		if _, err := kw.LinkGitHub(ctx, tx, e.org, "init", personID, fmt.Sprintf("approver%d", i), ghID); err != nil {
			t.Fatalf("LinkGitHub: %v", err)
		}
		credID := base64.RawURLEncoding.EncodeToString(reg.CredentialID)
		if _, err := kw.EnrollCredential(ctx, tx, e.org, "init", facts.CredentialEnrolled{
			CredentialID:   credID,
			PersonID:       personID,
			Alg:            facts.AlgES256,
			PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
			AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
			BackupEligible: false,
			UsableAfter:    0,
		}); err != nil {
			t.Fatalf("EnrollCredential: %v", err)
		}
		people = append(people, flowKeyPerson{
			PersonID: personID, CredentialID: credID, Auth: auth, GitHubID: ghID,
		})
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return people
}

type flowDecisionRow struct {
	ID          string
	Org         string
	Repo        string
	PR          int64
	Head        string
	Base        string
	BaseRef     string
	PolicyHash  string
	SnapshotSeq int64
}

func loadFlowDecision(t *testing.T, e *flowEnv, decisionID string) flowDecisionRow {
	t.Helper()
	var d flowDecisionRow
	if err := e.adminPool.QueryRow(context.Background(), `
		SELECT decision_id, org_id, repo, pr, head_sha, base_sha, base_ref, policy_hash, snapshot_seq
		FROM public.decisions WHERE org_id=$1 AND decision_id=$2`, e.org, decisionID).
		Scan(&d.ID, &d.Org, &d.Repo, &d.PR, &d.Head, &d.Base, &d.BaseRef, &d.PolicyHash, &d.SnapshotSeq); err != nil {
		t.Fatalf("load decision row: %v", err)
	}
	return d
}

func seedFlowReleaseRequest(t *testing.T, e *flowEnv, d flowDecisionRow, nonce string, expires int64, at time.Time) (string, engine.ReleaseAction) {
	t.Helper()
	requestID, err := release.NewReleaseRequestID()
	if err != nil {
		t.Fatal(err)
	}
	action := engine.ReleaseAction{
		Action: "release", Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef,
		Decision: d.ID, PolicyHash: d.PolicyHash, Nonce: nonce, Expires: expires,
	}
	ctx := context.Background()
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	log := events.NewLog(append(keys.Projectors(), release.Projectors()...)...)
	if _, err := release.NewWriter(log).AppendReleaseRequested(ctx, tx, d.Org, "app",
		facts.ReleaseRequested{ReleaseRequestID: requestID, Action: action}, at); err != nil {
		t.Fatalf("append release.requested: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return requestID, action
}

func seedFlowReleaseApproval(t *testing.T, e *flowEnv, p flowKeyPerson, action engine.ReleaseAction, signedAt time.Time) {
	t.Helper()
	digest, err := action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.Auth.GetAssertion(flowReleaseRPID, flowReleaseOrigin, digest[:], webauthntest.Mutate{})
	if err != nil {
		t.Fatalf("GetAssertion: %v", err)
	}
	count, err := webauthn.SignCountFromAuthenticatorData(a.AuthenticatorData)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire := facts.ReleaseAssertion{
		CredentialID:      b64(a.CredentialID),
		AuthenticatorData: b64(a.AuthenticatorData),
		ClientDataJSON:    b64(a.ClientDataJSON),
		Signature:         b64(a.Signature),
	}
	if len(a.UserHandle) > 0 {
		wire.UserHandle = b64(a.UserHandle)
	}
	ctx := context.Background()
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	log := events.NewLog(append(keys.Projectors(), release.Projectors()...)...)
	if _, err := keys.NewWriter(log).RecordAssertion(ctx, tx, e.org, "app", facts.CredentialAsserted{
		CredentialID: p.CredentialID,
		PersonID:     p.PersonID,
		Nonce:        action.Nonce,
		SignCount:    int64(count),
		Purpose:      facts.PurposeRelease,
		Action:       action.Decision,
	}); err != nil {
		t.Fatalf("RecordAssertion: %v", err)
	}
	if _, err := release.NewWriter(log).AppendReleaseRecorded(ctx, tx, e.org, "app",
		action.Decision, action, wire, signedAt); err != nil {
		t.Fatalf("AppendReleaseRecorded: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func flowReleaseRequestView(t *testing.T, e *flowEnv, requestID string) apigen.ReleaseRequest {
	t.Helper()
	ctx := context.Background()
	admin, err := tokenadmin.New(e.appPool, tokenadmin.ActorTest)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := admin.Issue(ctx, e.org, api.ScopeRead, "flow-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p, err := api.NewAuthenticator(e.appPool).Authenticate(ctx, issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	svc := api.NewServiceWithClock(e.appPool, time.Now)
	view, err := svc.GetReleaseRequest(ctx, p, requestID)
	if err != nil {
		t.Fatalf("GetReleaseRequest: %v", err)
	}
	return view
}

func flowDecide(t *testing.T, e *flowEnv, decisionID string) engine.Decision {
	t.Helper()
	d := loadFlowDecision(t, e, decisionID)
	ctx := context.Background()
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	in, err := facts.LoadInput(ctx, tx, e.org, facts.Request{
		Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef, PolicyHash: d.PolicyHash, DecisionID: d.ID,
	})
	if err != nil {
		t.Fatalf("LoadInput: %v", err)
	}
	verified, err := release.Verify(ctx, tx, e.org, d.ID, in.Releases, time.Now())
	if err != nil {
		t.Fatalf("release.Verify: %v", err)
	}
	class := changeclass.Classify(in.Policy, in.Snapshot)
	return engine.Decide(in.Policy, in.Verdicts, verified.Releases, facts.NewSubject(engine.Key{
		Org: d.Org, Repo: d.Repo, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef, PolicyHash: d.PolicyHash,
	}, d.PR, class, in.Snapshot, []engine.Deny{}))
}

func flowSeedPersonPolicy(t *testing.T, e *flowEnv, people []flowKeyPerson, mutate func(*engine.Policy)) engine.Policy {
	t.Helper()
	approvers := make([]string, 0, len(people))
	for _, p := range people {
		approvers = append(approvers, p.PersonID)
	}
	p := checks.M1Policy(approvers, []string{e.org + "/" + e.repo})
	if mutate != nil {
		mutate(&p)
	}
	e.appendPolicy(p)
	return p
}

func createWorkflowPR(t *testing.T, e *flowEnv, title string) (int, string, string) {
	t.Helper()
	return e.createPR(map[string]any{".github/workflows/ci.yml": "name: evil\non: push\njobs: {}\n"}, title)
}

func waitHeldSettle(t *testing.T, e *flowEnv, minOpened int, seen map[string]bool) (string, []eventRow) {
	t.Helper()
	var newID string
	evs := e.waitEvents("new held decision settled", func(evs []eventRow) bool {
		opened := map[string]bool{}
		for _, ev := range evs {
			if ev.Type == facts.TypeDecisionOpened {
				opened[ev.Subject] = true
			}
		}
		if len(opened) < minOpened {
			return false
		}
		// Find a decision id not previously seen.
		newID = ""
		for id := range opened {
			if !seen[id] {
				newID = id
			}
		}
		if newID == "" {
			return false
		}
		var recorded, settled bool
		for _, ev := range evs {
			if ev.Subject != newID {
				continue
			}
			if ev.Type == facts.TypeDecisionRecorded && ev.Payload["passes"] == false {
				recorded = true
			}
			if ev.Type == facts.TypeSignerSettled && ev.Payload["conclusion"] == "failure" {
				settled = true
			}
		}
		return recorded && settled
	})
	seen[newID] = true
	return newID, evs
}

func TestS_56_3_CombineUsesReleasesAndSettlesOnPassesFlip(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true})
	people := seedFlowKeyPeople(t, e, 2)
	p := flowSeedPersonPolicy(t, e, people, func(p *engine.Policy) { p.Release.Required = 2 })
	_ = p
	pr, head, _ := createWorkflowPR(t, e, "release combine")
	seen := map[string]bool{}
	decisionID, _ := waitHeldSettle(t, e, 1, seen)
	d := loadFlowDecision(t, e, decisionID)
	if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind='settle' AND args->>'decision_id'=$1 AND args->>'passes'='false'`, decisionID); got != 1 {
		t.Fatalf("held settle jobs = %d, want 1", got)
	}
	now := time.Now().UTC()
	signedAt := time.Unix(now.Unix(), 0).UTC()
	nonce, err := release.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	requestID, action := seedFlowReleaseRequest(t, e, d, nonce, signedAt.Unix()+3600, now)
	seedFlowReleaseApproval(t, e, people[0], action, signedAt)

	// One of two people: combine leaves the recorded decision and settle alone.
	if err := e.flowSvc.Combine(context.Background(), flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("combine after first approval: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3`, e.org, facts.TypeDecisionRecorded, decisionID); n != 1 {
		t.Fatalf("decision.recorded after one-of-two = %d, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind='settle' AND args->>'decision_id'=$1`, decisionID); n != 1 {
		t.Fatalf("settle jobs after one-of-two = %d, want 1", n)
	}
	view := flowReleaseRequestView(t, e, requestID)
	if view.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) || view.Status != apigen.ReleaseRequestStatusOpen {
		t.Errorf("one-of-two view = %+v", view)
	}

	// Second approval meets quorum: combine appends a second decision.recorded
	// with passes=true (outcome held), enqueues one settle job with passes=true
	// and the signer posts success via the shared verifier.
	now2 := time.Now().UTC()
	signedAt2 := time.Unix(now2.Unix(), 0).UTC()
	seedFlowReleaseApproval(t, e, people[1], action, signedAt2)
	if err := e.flowSvc.Combine(context.Background(), flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("combine after quorum: %v", err)
	}
	evs := e.waitEvents("released settle success", func(evs []eventRow) bool {
		var recorded, settled int
		for _, ev := range evs {
			if ev.Subject != decisionID {
				continue
			}
			if ev.Type == facts.TypeDecisionRecorded {
				recorded++
			}
			if ev.Type == facts.TypeSignerSettled && ev.Payload["conclusion"] == "success" {
				settled++
			}
		}
		return recorded == 2 && settled == 1
	})
	var secondRec *eventRow
	for i := range evs {
		if evs[i].Type == facts.TypeDecisionRecorded && evs[i].Subject == decisionID && evs[i].Payload["passes"] == true {
			secondRec = &evs[i]
		}
	}
	if secondRec == nil || secondRec.Payload["outcome"] != "held" {
		t.Errorf("second decision.recorded = %+v, want held/passes=true", secondRec)
	}
	for _, ev := range evs {
		if ev.Subject == decisionID && ev.Type == facts.TypeSignerSettled && ev.Payload["conclusion"] == "success" {
			if ev.Payload["passes"] != true || ev.Payload["outcome"] != "held" {
				t.Errorf("released signer.settled = %v", ev.Payload)
			}
		}
	}
	var recordedSeq int64
	if err := e.adminPool.QueryRow(context.Background(), `SELECT recorded_seq FROM public.decisions WHERE org_id=$1 AND decision_id=$2`, e.org, decisionID).Scan(&recordedSeq); err != nil {
		t.Fatal(err)
	}
	if recordedSeq != secondRec.Seq {
		t.Errorf("decision recorded_seq = %d, want %d", recordedSeq, secondRec.Seq)
	}
	if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind='settle' AND args->>'decision_id'=$1 AND args->>'passes'='true'`, decisionID); got != 1 {
		t.Fatalf("released settle jobs = %d, want 1", got)
	}
	if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind='settle' AND args->>'decision_id'=$1`, decisionID); got != 2 {
		t.Fatalf("total settle jobs = %d, want 2", got)
	}
	e.waitRun("released check run", head, func(runs []*gogithub.CheckRun) bool {
		for _, r := range runs {
			if r.GetName() == checkname.ContextFor("main") && r.GetConclusion() == "success" && titleMatches(r.GetOutput().GetTitle(), "Released") {
				return true
			}
		}
		return false
	})
	if _, _, err := e.merge("alice", pr); err != nil {
		t.Fatalf("merge after release refused: %v", err)
	}

	// Repeated combine is a no-op; uniqueness prevents duplicate settle jobs.
	if err := e.flowSvc.Combine(context.Background(), flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("repeated combine: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3`, e.org, facts.TypeDecisionRecorded, decisionID); n != 2 {
		t.Errorf("decision.recorded after repeated combine = %d, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind='settle' AND args->>'decision_id'=$1`, decisionID); n != 2 {
		t.Errorf("settle jobs after repeated combine = %d, want 2", n)
	}
}

func TestS_56_3_NewPushMovedBaseNewPolicyVoidsRelease(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true})
	people := seedFlowKeyPeople(t, e, 1)
	flowSeedPersonPolicy(t, e, people, nil)
	pr, head, branch := createWorkflowPR(t, e, "void release")
	seen := map[string]bool{}
	decisionID, _ := waitHeldSettle(t, e, 1, seen)
	d := loadFlowDecision(t, e, decisionID)
	now := time.Now().UTC()
	signedAt := time.Unix(now.Unix(), 0).UTC()
	nonce, _ := release.NewNonce()
	requestID, action := seedFlowReleaseRequest(t, e, d, nonce, signedAt.Unix()+3600, now)
	seedFlowReleaseApproval(t, e, people[0], action, signedAt)
	if err := e.flowSvc.Combine(context.Background(), flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("combine release: %v", err)
	}
	e.waitEvents("released settled", func(evs []eventRow) bool {
		for _, ev := range evs {
			if ev.Subject == decisionID && ev.Type == facts.TypeSignerSettled && ev.Payload["conclusion"] == "success" {
				return true
			}
		}
		return false
	})
	if view := flowReleaseRequestView(t, e, requestID); view.Status != apigen.ReleaseRequestStatusReleased {
		t.Errorf("old request status before new push = %q, want released", view.Status)
	}

	// New push: fresh decision, held again, old release not counted, signer
	// failure, merge refused and the old request becomes superseded.
	e.fake.Push(t, "alice", "acme", "app", branch, map[string]any{".github/workflows/ci.yml": "name: evil2\non: push\njobs: {}\n"}, "new push")
	id2, _ := waitHeldSettle(t, e, 2, seen)
	if id2 == decisionID {
		t.Fatalf("new push reused decision id %s", id2)
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind='settle' AND args->>'decision_id'=$1 AND args->>'passes'='true'`, id2); n != 0 {
		t.Errorf("new push decision got released settle jobs = %d, want 0", n)
	}
	if _, _, err := e.merge("alice", pr); err == nil {
		t.Error("merge succeeded after new push with old release")
	}
	if view := flowReleaseRequestView(t, e, requestID); view.Status != apigen.ReleaseRequestStatusSuperseded {
		t.Errorf("old request status after new push = %q, want superseded", view.Status)
	}
	_ = head

	// Moved base and new policy in an env without the required-check ruleset
	// (so main can be pushed directly): each fresh decision is held, the old
	// release is not counted and the old request is superseded.
	t.Run("moved base and new policy", func(t *testing.T) {
		e2 := newEnv(t, flowOptions{startQueues: true, noRuleset: true})
		people2 := seedFlowKeyPeople(t, e2, 1)
		flowSeedPersonPolicy(t, e2, people2, nil)
		pr2, _, _ := createWorkflowPR(t, e2, "void release base")
		seen2 := map[string]bool{}
		decision1, _ := waitHeldSettle(t, e2, 1, seen2)
		d1 := loadFlowDecision(t, e2, decision1)
		nowM := time.Now().UTC()
		signedAtM := time.Unix(nowM.Unix(), 0).UTC()
		nonceM, _ := release.NewNonce()
		requestM, actionM := seedFlowReleaseRequest(t, e2, d1, nonceM, signedAtM.Unix()+3600, nowM)
		seedFlowReleaseApproval(t, e2, people2[0], actionM, signedAtM)
		if err := e2.flowSvc.Combine(context.Background(), flow.DecisionCombineArgs{Org: e2.org, DecisionID: decision1}); err != nil {
			t.Fatalf("combine release: %v", err)
		}
		e2.waitEvents("released settled", func(evs []eventRow) bool {
			for _, ev := range evs {
				if ev.Subject == decision1 && ev.Type == facts.TypeSignerSettled && ev.Payload["conclusion"] == "success" {
					return true
				}
			}
			return false
		})
		if view := flowReleaseRequestView(t, e2, requestM); view.Status != apigen.ReleaseRequestStatusReleased {
			t.Errorf("request status before moved base = %q, want released", view.Status)
		}
		e2.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"docs/main.md": "main move\n"}, "move base")
		if err := e2.ingestSvc.IngestPR(context.Background(), "acme/app", int64(pr2)); err != nil {
			t.Fatalf("re-ingest moved base: %v", err)
		}
		id3, _ := waitHeldSettle(t, e2, 2, seen2)
		if id3 == decision1 {
			t.Fatalf("moved base reused decision id %s", id3)
		}
		if n := e2.count(`SELECT count(*) FROM public.river_job WHERE kind='settle' AND args->>'decision_id'=$1 AND args->>'passes'='true'`, id3); n != 0 {
			t.Errorf("moved base decision got released settle jobs = %d, want 0", n)
		}
		if view := flowReleaseRequestView(t, e2, requestM); view.Status != apigen.ReleaseRequestStatusSuperseded {
			t.Errorf("request status after moved base = %q, want superseded", view.Status)
		}

		// New policy version: fresh decision held again; old request stays
		// superseded.
		flowSeedPersonPolicy(t, e2, people2, func(p *engine.Policy) { p.Release.RequestTTLSeconds = 120 })
		if err := e2.ingestSvc.IngestPR(context.Background(), "acme/app", int64(pr2)); err != nil {
			t.Fatalf("re-ingest new policy: %v", err)
		}
		id4, _ := waitHeldSettle(t, e2, 3, seen2)
		if id4 == decision1 || id4 == id3 {
			t.Fatalf("new policy reused decision id %s", id4)
		}
		if n := e2.count(`SELECT count(*) FROM public.river_job WHERE kind='settle' AND args->>'decision_id'=$1 AND args->>'passes'='true'`, id4); n != 0 {
			t.Errorf("new policy decision got released settle jobs = %d, want 0", n)
		}
		if view := flowReleaseRequestView(t, e2, requestM); view.Status != apigen.ReleaseRequestStatusSuperseded {
			t.Errorf("request status after new policy = %q, want superseded", view.Status)
		}
	})
}

func TestS_56_3_FailsClosedAndIncompleteInitiators(t *testing.T) {
	t.Run("malformed release.recorded fails closed", func(t *testing.T) {
		e := newEnv(t, flowOptions{startQueues: true})
		people := seedFlowKeyPeople(t, e, 1)
		flowSeedPersonPolicy(t, e, people, nil)
		_, head, _ := createWorkflowPR(t, e, "malformed release")
		seen := map[string]bool{}
		decisionID, _ := waitHeldSettle(t, e, 1, seen)
		d := loadFlowDecision(t, e, decisionID)
		nonce, _ := release.NewNonce()
		action := engine.ReleaseAction{
			Action: "release", Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef,
			Decision: d.ID, PolicyHash: d.PolicyHash, Nonce: nonce, Expires: time.Now().Unix() + 3600,
		}
		ctx := context.Background()
		tx, err := e.appPool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := events.NewLog().Append(ctx, tx, e.org, events.Draft{
			Type: facts.TypeReleaseRecorded, Actor: "app", Subject: decisionID,
			Payload: facts.ReleaseRecorded{Action: action, Assertions: []json.RawMessage{json.RawMessage(`{"opaque":true}`)}},
		}); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err == nil {
			t.Fatal("combine accepted a malformed release.recorded assertion")
		}
		if n := e.count(`SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3`, e.org, facts.TypeDecisionRecorded, decisionID); n != 1 {
			t.Errorf("decision.recorded after failed combine = %d, want 1", n)
		}
		if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind='settle' AND args->>'decision_id'=$1`, decisionID); n != 1 {
			t.Errorf("settle jobs after failed combine = %d, want 1", n)
		}
		_, settleErr := e.signerClient.Settle(ctx, signer.SettleRequest{
			Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef, PolicyHash: d.PolicyHash, DecisionID: d.ID,
		})
		var apiErr *signer.APIError
		if !errors.As(settleErr, &apiErr) || apiErr.Code != "recompute_error" {
			t.Errorf("signer settle malformed release error = %v, want recompute_error", settleErr)
		}
		e.waitRun("error check run", head, func(runs []*gogithub.CheckRun) bool {
			for _, r := range runs {
				if r.GetName() == checkname.ContextFor("main") && r.GetConclusion() == "failure" && titleMatches(r.GetOutput().GetTitle(), "Error") {
					return true
				}
			}
			return false
		})
	})

	t.Run("tampered release.recorded fails closed", func(t *testing.T) {
		e := newEnv(t, flowOptions{startQueues: true})
		people := seedFlowKeyPeople(t, e, 1)
		flowSeedPersonPolicy(t, e, people, nil)
		createWorkflowPR(t, e, "tampered release")
		seen := map[string]bool{}
		decisionID, _ := waitHeldSettle(t, e, 1, seen)
		d := loadFlowDecision(t, e, decisionID)
		now := time.Now().UTC()
		signedAt := time.Unix(now.Unix(), 0).UTC()
		nonce, _ := release.NewNonce()
		_, action := seedFlowReleaseRequest(t, e, d, nonce, signedAt.Unix()+3600, now)
		seedFlowReleaseApproval(t, e, people[0], action, signedAt)
		ctx := context.Background()
		if _, err := e.adminPool.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
		var seq int64
		if err := e.adminPool.QueryRow(ctx, `SELECT seq FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3 ORDER BY seq DESC LIMIT 1`,
			e.org, facts.TypeReleaseRecorded, decisionID).Scan(&seq); err != nil {
			t.Fatal(err)
		}
		if _, err := e.adminPool.Exec(ctx, `UPDATE public.events SET body = body || ' ' WHERE org_id=$1 AND seq=$2`, e.org, seq); err != nil {
			t.Fatal(err)
		}
		if _, err := e.adminPool.Exec(ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
		if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err == nil {
			t.Fatal("combine accepted a tampered release.recorded event")
		}
		if n := e.count(`SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3`, e.org, facts.TypeDecisionRecorded, decisionID); n != 1 {
			t.Errorf("decision.recorded after tampered combine = %d, want 1", n)
		}
	})

	t.Run("initiators incomplete refuses then allow_initiators releases", func(t *testing.T) {
		e := newEnv(t, flowOptions{startQueues: true, maxCommits: 1})
		people := seedFlowKeyPeople(t, e, 1)
		flowSeedPersonPolicy(t, e, people, nil)
		e.fake.Push(t, "alice", "acme", "app", "many-commits", map[string]any{"docs/a.md": "a\n"}, "first")
		e.fake.Push(t, "alice", "acme", "app", "many-commits", map[string]any{".github/workflows/ci.yml": "name: x\n"}, "second")
		pr := e.fake.CreatePR(t, "alice", "acme", "app", "two commits", "", "many-commits", "main")
		seen := map[string]bool{}
		decisionID, _ := waitHeldSettle(t, e, 1, seen)
		d := loadFlowDecision(t, e, decisionID)
		now := time.Now().UTC()
		signedAt := time.Unix(now.Unix(), 0).UTC()
		nonce, _ := release.NewNonce()
		_, action := seedFlowReleaseRequest(t, e, d, nonce, signedAt.Unix()+3600, now)
		seedFlowReleaseApproval(t, e, people[0], action, signedAt)
		if err := e.flowSvc.Combine(context.Background(), flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
			t.Fatalf("combine incomplete initiators: %v", err)
		}
		if n := e.count(`SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3 AND (body::text LIKE '%"passes":true%')`, e.org, facts.TypeDecisionRecorded, decisionID); n != 0 {
			t.Errorf("incomplete initiators released with passes=true: %d", n)
		}
		_, apiErr := e.signerClient.Settle(context.Background(), signer.SettleRequest{
			Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef, PolicyHash: d.PolicyHash, DecisionID: d.ID,
		})
		if apiErr != nil {
			t.Fatalf("signer settle incomplete: %v", apiErr)
		}
		dec := flowDecide(t, e, decisionID)
		if dec.Passes() {
			t.Error("incomplete initiators decision passes")
		}
		foundIncomplete := false
		for _, rel := range dec.Releases {
			for _, reason := range rel.Reasons {
				if reason.Code == "initiators_incomplete" {
					foundIncomplete = true
				}
			}
		}
		if !foundIncomplete {
			t.Errorf("release results = %+v, want initiators_incomplete", dec.Releases)
		}

		// With allow_initiators:true a new policy version gets a fresh
		// decision that the same release can count once and settle success.
		flowSeedPersonPolicy(t, e, people, func(p *engine.Policy) { p.Release.AllowInitiators = true })
		if err := e.ingestSvc.IngestPR(context.Background(), "acme/app", int64(pr)); err != nil {
			t.Fatalf("re-ingest allow initiators: %v", err)
		}
		id2, _ := waitHeldSettle(t, e, 2, seen)
		d2 := loadFlowDecision(t, e, id2)
		now2 := time.Now().UTC()
		signedAt2 := time.Unix(now2.Unix(), 0).UTC()
		nonce2, _ := release.NewNonce()
		_, action2 := seedFlowReleaseRequest(t, e, d2, nonce2, signedAt2.Unix()+3600, now2)
		seedFlowReleaseApproval(t, e, people[0], action2, signedAt2)
		if err := e.flowSvc.Combine(context.Background(), flow.DecisionCombineArgs{Org: e.org, DecisionID: id2}); err != nil {
			t.Fatalf("combine allow initiators: %v", err)
		}
		e.waitEvents("initiators allowed released", func(evs []eventRow) bool {
			var ok bool
			for _, ev := range evs {
				if ev.Subject == id2 && ev.Type == facts.TypeSignerSettled && ev.Payload["conclusion"] == "success" {
					ok = true
				}
			}
			return ok
		})
		if _, _, err := e.merge("alice", pr); err != nil {
			t.Fatalf("merge after allow_initiators release refused: %v", err)
		}
	})
}

func TestS_56_3_SettleArgsUniquenessDiscriminator(t *testing.T) {
	tags := func(tp reflect.Type) []string {
		out := make([]string, 0, tp.NumField())
		for i := 0; i < tp.NumField(); i++ {
			out = append(out, tp.Field(i).Tag.Get("json"))
		}
		return out
	}
	wantTarget := []string{"org", "repo", "pr", "head", "base", "base_ref", "policy_hash", "decision_id"}
	if got := tags(reflect.TypeOf(flow.SettleTarget{})); !reflect.DeepEqual(got, wantTarget) {
		t.Errorf("SettleTarget tags = %v, want %v", got, wantTarget)
	}
	if got := tags(reflect.TypeOf(signer.SettleRequest{})); !reflect.DeepEqual(got, wantTarget) {
		t.Errorf("signer.SettleRequest tags = %v, want %v", got, wantTarget)
	}
	wantArgs := append(append([]string(nil), wantTarget...), "passes", "trigger,omitempty")
	if got := tags(reflect.TypeOf(flow.SettleArgs{})); !reflect.DeepEqual(got, wantArgs) {
		t.Errorf("SettleArgs tags = %v, want %v", got, wantArgs)
	}
	args := flow.SettleArgs{
		Org: "acme", Repo: "app", PR: 1, Head: strings.Repeat("a", 40), Base: strings.Repeat("b", 40), BaseRef: "main",
		PolicyHash: strings.Repeat("c", 64), DecisionID: strings.Repeat("d", 64), Passes: true,
	}
	target := args.Target()
	if target.Org != args.Org || target.Repo != args.Repo || target.PR != args.PR ||
		target.Head != args.Head || target.Base != args.Base || target.PolicyHash != args.PolicyHash ||
		target.DecisionID != args.DecisionID {
		t.Errorf("Target() = %+v, want identifiers from %+v", target, args)
	}
	rawArgs, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawArgs), `"passes":true`) {
		t.Errorf("SettleArgs JSON does not carry passes discriminator: %s", rawArgs)
	}
	rawTarget, err := json.Marshal(target)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawTarget), "passes") {
		t.Errorf("SettleTarget JSON carries passes: %s", rawTarget)
	}

	// The settle path posts only the eight identifiers; the app-only passes field
	// is rejected by the signer HTTP decoder when sent directly.
	e := newEnv(t, flowOptions{startQueues: false})
	body, _ := json.Marshal(map[string]any{
		"org": "acme", "repo": "app", "pr": 1, "head": strings.Repeat("a", 40),
		"base": strings.Repeat("b", 40), "policy_hash": strings.Repeat("c", 64),
		"decision_id": strings.Repeat("d", 64), "passes": true,
	})
	httpReq, err := http.NewRequest(http.MethodPost, e.signerURL+"/internal/v1/settle", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("signer accepted a settle request with passes: status %d, want 400", resp.StatusCode)
	}
}

func TestS_56_3_ExpiredReleaseNeverCountsOrSettles(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true})
	people := seedFlowKeyPeople(t, e, 2)
	flowSeedPersonPolicy(t, e, people, func(p *engine.Policy) { p.Release.Required = 2 })
	createWorkflowPR(t, e, "expired release")
	seen := map[string]bool{}
	decisionID, _ := waitHeldSettle(t, e, 1, seen)
	d := loadFlowDecision(t, e, decisionID)
	ctx := context.Background()
	settleReq := signer.SettleRequest{
		Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef, PolicyHash: d.PolicyHash, DecisionID: d.ID,
	}

	// An expired action with one pre-expiry approval never counts: the signer
	// fails closed (never success) and combine leaves the decision held.
	now := time.Now().UTC()
	expiredAt := now.Add(-time.Minute)
	oldNonce, err := release.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	oldRequest, oldAction := seedFlowReleaseRequest(t, e, d, oldNonce, expiredAt.Unix(), expiredAt.Add(-time.Minute))
	seedFlowReleaseApproval(t, e, people[0], oldAction, expiredAt.Add(-10*time.Second))
	if view := flowReleaseRequestView(t, e, oldRequest); view.Status != apigen.ReleaseRequestStatusExpired || len(view.Approvals) != 1 {
		t.Errorf("old request view = %+v, want expired with one approval", view)
	}
	resp, apiErr := e.signerClient.Settle(ctx, settleReq)
	if apiErr != nil {
		t.Fatalf("signer settle on expired action = %v", apiErr)
	}
	if resp.Conclusion == "success" {
		t.Fatalf("signer succeeded on expired action: %+v", resp)
	}
	if resp.Conclusion != "failure" {
		t.Errorf("signer conclusion on expired action = %q, want failure", resp.Conclusion)
	}
	if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("combine after expired approval: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3`, e.org, facts.TypeDecisionRecorded, decisionID); n != 1 {
		t.Fatalf("decision.recorded after expired approval = %d, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind='settle' AND args->>'decision_id'=$1`, decisionID); n != 1 {
		t.Fatalf("settle jobs after expired approval = %d, want 1", n)
	}

	// A fresh action with one person's signature does not add the expired
	// request's approval; combine still leaves the decision held.
	freshNonce, err := release.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	freshAt := time.Now().UTC()
	freshRequest, freshAction := seedFlowReleaseRequest(t, e, d, freshNonce, freshAt.Add(time.Hour).Unix(), freshAt)
	seedFlowReleaseApproval(t, e, people[1], freshAction, freshAt)
	if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("combine after one fresh approval: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3`, e.org, facts.TypeDecisionRecorded, decisionID); n != 1 {
		t.Fatalf("decision.recorded after one fresh approval = %d, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind='settle' AND args->>'decision_id'=$1 AND args->>'passes'='true'`, decisionID); n != 0 {
		t.Fatalf("released settle jobs after one fresh approval = %d, want 0", n)
	}
	if view := flowReleaseRequestView(t, e, freshRequest); view.Status != apigen.ReleaseRequestStatusOpen ||
		view.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
		t.Errorf("fresh request after one approval = %+v", view)
	}

	// Fresh quorum on the new action flips the decision and the signer
	// settles success.
	seedFlowReleaseApproval(t, e, people[0], freshAction, time.Now().UTC())
	if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("combine after fresh quorum: %v", err)
	}
	evs := e.waitEvents("expired release fresh quorum settle", func(evs []eventRow) bool {
		var recorded, settled int
		for _, ev := range evs {
			if ev.Subject != decisionID {
				continue
			}
			if ev.Type == facts.TypeDecisionRecorded {
				recorded++
			}
			if ev.Type == facts.TypeSignerSettled && ev.Payload["conclusion"] == "success" {
				settled++
			}
		}
		return recorded == 2 && settled == 1
	})
	var passed int
	for _, ev := range evs {
		if ev.Subject == decisionID && ev.Type == facts.TypeDecisionRecorded && ev.Payload["passes"] == true {
			passed++
		}
	}
	if passed != 1 {
		t.Errorf("decision.recorded passes=true events = %d, want 1", passed)
	}
	if got := flowReleaseRequestView(t, e, freshRequest); got.Status != apigen.ReleaseRequestStatusReleased ||
		got.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 2, Satisfied: true}) {
		t.Errorf("fresh request after fresh quorum = %+v", got)
	}
}
