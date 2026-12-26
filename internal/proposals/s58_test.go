package proposals_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func intPtr(v int) *int { return &v }

func snapshotJSON(t *testing.T, pool interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, query string, args ...any) []string {
	t.Helper()
	ctx := context.Background()
	rows, err := pool.Query(ctx, query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestS_58_1_ProposalCreatedProjectionDigestReplayAndTamper(t *testing.T) {
	e := newTestEnv(t)
	e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}})
	basePolicy := makePolicy(nil)
	baseHash := e.seedPolicy(basePolicy)
	newPolicy := basePolicy
	newPolicy.Release.Approvers = []string{"alice", "bob"}
	newHash := engine.HashPolicy(newPolicy)
	at := e.clock.Now().UTC().Truncate(time.Microsecond)
	action := testProposalAction("policy.change", e.org, baseHash, "", at)
	action.PolicyHash = newHash
	proposalID, payload := e.appendCreated(action, &newPolicy, "", "", at)
	action = payload.Action

	// Action, digest and display are deterministic and server-computed.
	digest, err := proposals.Digest(action)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := facts.DecodeCanonicalBase64URL(digest, 32, 32); err != nil || len(raw) != 32 {
		t.Fatalf("digest %q not canonical 32-byte base64url: %v", digest, err)
	}
	display := proposals.Display(action)
	for _, want := range []string{
		`action: "policy.change"`, `org: "acme"`,
		`base_policy_hash: "` + baseHash + `"`,
		`policy_hash: "` + newHash + `"`,
		`nonce: "` + action.Nonce + `"`,
		"applies_at: " + time.Unix(action.AppliesAt, 0).UTC().Format(time.RFC3339),
		"expires: " + time.Unix(action.Expires, 0).UTC().Format(time.RFC3339),
	} {
		if !strings.Contains(display, want) {
			t.Errorf("display missing %s:\n%s", want, display)
		}
	}
	hostile := action
	hostile.Org = "acme\nevil<script>"
	if got := proposals.Display(hostile); strings.Contains(got, "\nevil") || strings.Contains(got, "<script>") || !strings.Contains(got, `org: "acme\nevil\u003cscript\u003e"`) {
		t.Errorf("hostile org not quoted defensively:\n%s", got)
	}

	// Projection row matches the verified fact.
	var actionType, actionHash, digestStr, baseStr, policyStr, status string
	var actionBody []byte
	var appliesAt, expiresAt, createdSeq, quorum int64
	if err := e.ownerPool.QueryRow(e.ctx, `
		SELECT action_type, action_body, action_hash, digest, base_policy_hash, policy_hash,
		       applies_at, expires_at, created_seq, status, quorum_required
		FROM public.proposals WHERE org_id=$1 AND proposal_id=$2`, e.org, proposalID).
		Scan(&actionType, &actionBody, &actionHash, &digestStr, &baseStr, &policyStr,
			&appliesAt, &expiresAt, &createdSeq, &status, &quorum); err != nil {
		t.Fatalf("load proposal row: %v", err)
	}
	if actionType != "policy.change" || digestStr != digest || baseStr != baseHash ||
		policyStr != newHash || appliesAt != action.AppliesAt || expiresAt != action.Expires ||
		createdSeq < 1 || status != "pending" || quorum != 1 || actionHash == "" || len(actionBody) == 0 {
		t.Errorf("proposal row = type=%s digest=%s base=%s policy=%s applies=%d expires=%d seq=%d status=%s quorum=%d",
			actionType, digestStr, baseStr, policyStr, appliesAt, expiresAt, createdSeq, status, quorum)
	}
	v, err := e.load(proposalID)
	if err != nil {
		t.Fatalf("LoadVerified: %v", err)
	}
	if !reflect.DeepEqual(v.Action, action) || v.Digest != digest || v.Policy == nil || engine.HashPolicy(*v.Policy) != newHash ||
		v.BaseStale || v.ApprovedPeople != 0 || v.QuorumRequired != 1 || v.Created.ProposalID != proposalID {
		t.Errorf("verified = %+v", v)
	}
	if payload.Action.PolicyHash != newHash {
		t.Errorf("payload action = %+v", payload.Action)
	}

	// Replay rebuilds every projection table (keys, flow, release and
	// proposals) byte for byte from the event log.
	tables := []string{
		"gate_rp", "persons", "credentials", "nonce_uses", "sessions",
		"policy_versions", "decisions", "runs", "verdicts", "release_requests",
		"proposal_approvals", "proposals",
	}
	snapshotAll := func() map[string][]string {
		out := make(map[string][]string, len(tables))
		for _, table := range tables {
			out[table] = snapshotJSON(t, e.ownerPool, `SELECT row_to_json(t)::text FROM public.`+table+` t ORDER BY 1`)
		}
		return out
	}
	before := snapshotAll()
	if len(before["proposals"]) != 1 || len(before["policy_versions"]) != 1 || len(before["persons"]) != 1 {
		t.Fatalf("projection snapshot before replay incomplete: %v", before)
	}
	truncate := `TRUNCATE public.proposal_approvals, public.proposals, public.gate_rp, public.persons, public.credentials, public.nonce_uses, public.sessions, public.policy_versions, public.decisions, public.runs, public.verdicts, public.release_requests`
	if _, err := e.ownerPool.Exec(e.ctx, truncate); err != nil {
		t.Fatalf("truncate projections: %v", err)
	}
	tx, err := e.ownerPool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	allProjectors := append(append(append(flow.Projectors(), keys.Projectors()...), release.Projectors()...), proposals.Projectors()...)
	if err := events.Replay(e.ctx, tx, e.org, allProjectors...); err != nil {
		_ = tx.Rollback(e.ctx)
		t.Fatalf("Replay all projectors: %v", err)
	}
	if err := tx.Commit(e.ctx); err != nil {
		t.Fatal(err)
	}
	after := snapshotAll()
	for _, table := range tables {
		if !slices.Equal(before[table], after[table]) {
			t.Errorf("replayed table %s differs\nbefore=%v\nafter=%v", table, before[table], after[table])
		}
	}

	// Tampering the stored proposal.created event fails the verified loader
	// closed with ErrInvalid.
	e.tamperEvent(facts.TypeProposalCreated, createdSeq, func(body []byte) []byte {
		return append(append([]byte(nil), body...), ' ')
	})
	if _, err := e.load(proposalID); !errors.Is(err, facts.ErrInvalid) {
		t.Errorf("tampered proposal.created error = %v, want ErrInvalid", err)
	}

	// Tampering the projection row digest also fails closed.
	e2 := newTestEnv(t)
	p2 := e2.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}})
	base2 := makePolicy(nil)
	baseHash2 := e2.seedPolicy(base2)
	at2 := e2.clock.Now().UTC().Truncate(time.Microsecond)
	action2 := testProposalAction("key.enroll", e2.org, baseHash2, "", at2)
	action2.PersonID = p2[0].PersonID
	proposalID2, _ := e2.appendCreated(action2, nil, "", "", at2)
	if _, err := e2.ownerPool.Exec(e2.ctx, `UPDATE public.proposals SET digest=$1 WHERE org_id=$2 AND proposal_id=$3`,
		strings.Repeat("A", 43), e2.org, proposalID2); err != nil {
		t.Fatal(err)
	}
	if _, err := e2.load(proposalID2); !errors.Is(err, facts.ErrInvalid) {
		t.Errorf("tampered proposal row error = %v, want ErrInvalid", err)
	}
}

func TestS_58_2_SweepAppliesDelayedPolicyChangeAndSupersedesStale(t *testing.T) {
	e := newTestEnv(t)
	people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}})
	alice := people[0]
	delay := intPtr(int(3600))
	basePolicy := makePolicy(func(p *engine.Policy) {
		p.Governance = &engine.Governance{
			Admins:             []string{alice.PersonID},
			AdminQuorum:        intPtr(1),
			ChangeDelaySeconds: delay,
		}
	})
	baseHash := e.seedPolicy(basePolicy)
	if basePolicy.ChangeDelay() != 3600 {
		t.Fatalf("ChangeDelay = %d, want 3600", basePolicy.ChangeDelay())
	}
	newPolicy := basePolicy
	newPolicy.Release.Approvers = []string{"alice", "bob"}
	newHash := engine.HashPolicy(newPolicy)
	now := e.clock.Now().UTC().Truncate(time.Microsecond)
	action := testProposalAction("policy.change", e.org, baseHash, "", now)
	action.AppliesAt = now.Unix() + 3600
	action.PolicyHash = newHash
	proposalID, created := e.appendCreated(action, &newPolicy, "", "", now)
	action = created.Action
	// An unrelated open proposal against the same base must be superseded when
	// the new policy.version is applied.
	enrollAction := testProposalAction("key.enroll", e.org, baseHash, "", now)
	enrollAction.AppliesAt = now.Unix() + 3600
	enrollAction.PersonID = alice.PersonID
	otherID, _ := e.appendCreated(enrollAction, nil, "", "", now)

	wire, count := signProposalAction(t, alice.Creds[0], action, webauthntest.Mutate{})
	e.appendApproval(alice.Creds[0], proposalID, action, wire, count, now)
	v, err := e.load(proposalID)
	if err != nil {
		t.Fatalf("LoadVerified approved: %v", err)
	}
	if v.ApprovedPeople != 1 || v.Row.Status != "approved" || v.Applied != nil {
		t.Fatalf("before applies_at = %+v", v.Row)
	}
	if got := e.countEventType(facts.TypePolicyVersion); got != 1 {
		t.Errorf("policy.version events before applies_at = %d, want 1", got)
	}

	e.clock.Advance(3599 * time.Second)
	sweeper := proposals.NewSweeperWithClock(e.appPool, e.clock.Now)
	if err := sweeper.RunSweep(e.ctx); err != nil {
		t.Fatalf("early sweep: %v", err)
	}
	if got := e.countEventType(facts.TypePolicyVersion); got != 1 {
		t.Errorf("early sweep applied policy.version: %d events", got)
	}
	e.clock.Advance(time.Second)
	if err := sweeper.RunSweep(e.ctx); err != nil {
		t.Fatalf("due sweep: %v", err)
	}
	v, err = e.load(proposalID)
	if err != nil {
		t.Fatalf("LoadVerified applied: %v", err)
	}
	if v.Applied == nil || v.Row.Status != "applied" || v.Applied.Applied.PolicyHash != newHash {
		t.Fatalf("after due sweep = row=%+v applied=%+v", v.Row, v.Applied)
	}
	if got := e.countEventType(facts.TypePolicyVersion); got != 2 {
		t.Errorf("policy.version events after apply = %d, want 2", got)
	}
	_, latestHash, err := facts.LatestPolicy(e.ctx, mustTx(t, e), e.org)
	if err != nil || latestHash != newHash {
		t.Errorf("latest policy = %s err=%v, want %s", latestHash, err, newHash)
	}
	var versions int
	if err := e.ownerPool.QueryRow(e.ctx, `SELECT count(*) FROM public.policy_versions WHERE org_id=$1`, e.org).Scan(&versions); err != nil {
		t.Fatal(err)
	}
	if versions != 2 {
		t.Errorf("policy_versions rows = %d, want 2", versions)
	}
	other, err := e.load(otherID)
	if err != nil {
		t.Fatalf("LoadVerified superseded other: %v", err)
	}
	if other.Superseded == nil || other.Superseded.Superseded.Reason != facts.SupersededStaleBase || other.Row.Status != "superseded" {
		t.Errorf("other proposal = superseded=%+v row=%+v", other.Superseded, other.Row)
	}
	// A second sweep appends nothing.
	before := e.countEvents()
	if err := sweeper.RunSweep(e.ctx); err != nil {
		t.Fatalf("second sweep: %v", err)
	}
	if after := e.countEvents(); after != before {
		t.Errorf("second sweep appended %d events", after-before)
	}
}

func mustTx(t *testing.T, e *testEnv) pgx.Tx {
	t.Helper()
	tx, err := e.appPool.BeginTx(e.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx
}

func TestS_58_2_ApplyEffectsAndAtomicRollback(t *testing.T) {
	t.Run("person.add key.revoke key.enroll", func(t *testing.T) {
		e := newTestEnv(t)
		people := e.seedWorld(personSpec{
			Roles: []string{facts.RoleAdmin},
			Creds: []credSpec{{}, {}},
		})
		alice := people[0]
		basePolicy := makePolicy(func(p *engine.Policy) {
			p.Governance = &engine.Governance{
				Admins:      []string{alice.PersonID},
				AdminQuorum: intPtr(1),
			}
		})
		baseHash := e.seedPolicy(basePolicy)
		now := e.clock.Now().UTC().Truncate(time.Microsecond)

		personAction := testProposalAction("person.add", e.org, baseHash, "", now)
		personAction.GitHubLogin = "bob"
		personAction.Roles = []string{facts.RoleMember}
		personID, personCreated := e.appendCreated(personAction, nil, "", "", now)
		personAction = personCreated.Action

		revokeAction := testProposalAction("key.revoke", e.org, baseHash, "", now)
		revokeAction.CredentialID = alice.Creds[1].CredentialID
		revokeID, revokeCreated := e.appendCreated(revokeAction, nil, "", "", now)
		revokeAction = revokeCreated.Action

		enrollAction := testProposalAction("key.enroll", e.org, baseHash, "", now)
		enrollAction.PersonID = alice.PersonID
		enrollID, enrollCreated := e.appendCreated(enrollAction, nil, "", "", now)
		enrollAction = enrollCreated.Action

		for i, tc := range []struct {
			id     string
			action engine.ProposalAction
		}{{personID, personAction}, {revokeID, revokeAction}, {enrollID, enrollAction}} {
			wire, count := signProposalAction(t, alice.Creds[0], tc.action, webauthntest.Mutate{})
			e.appendApproval(alice.Creds[0], tc.id, tc.action, wire, count, now.Add(time.Duration(i)*time.Second))
		}
		e.clock.Advance(5 * time.Second)
		sweeper := proposals.NewSweeperWithClock(e.appPool, e.clock.Now)
		if err := sweeper.RunSweep(e.ctx); err != nil {
			t.Fatalf("sweep: %v", err)
		}

		pv, err := e.load(personID)
		if err != nil {
			t.Fatal(err)
		}
		if pv.Applied == nil || pv.Applied.Applied.PersonID == "" || pv.Applied.Applied.PolicyHash != "" {
			t.Fatalf("person.add applied = %+v", pv.Applied)
		}
		newPersonID := pv.Applied.Applied.PersonID
		added, err := facts.LatestPersonAdded(e.ctx, mustTx(t, e), e.org, newPersonID)
		if err != nil {
			t.Fatalf("new person.added: %v", err)
		}
		if !slices.Equal(added.Roles, []string{facts.RoleMember}) {
			t.Errorf("new person roles = %v, want [member]", added.Roles)
		}
		rv, err := e.load(revokeID)
		if err != nil {
			t.Fatal(err)
		}
		if rv.Applied == nil || rv.Applied.Applied.PolicyHash != "" || rv.Applied.Applied.PersonID != "" {
			t.Fatalf("key.revoke applied = %+v", rv.Applied)
		}
		state, err := facts.LoadCredentialState(e.ctx, mustTx(t, e), e.org, alice.Creds[1].CredentialID)
		if err != nil || !state.Revoked {
			t.Errorf("credential state after key.revoke = revoked %v err %v", state.Revoked, err)
		}
		ev, err := e.load(enrollID)
		if err != nil {
			t.Fatal(err)
		}
		if ev.Applied == nil || ev.Applied.Applied.PolicyHash != "" || ev.Applied.Applied.PersonID != "" {
			t.Fatalf("key.enroll applied = %+v", ev.Applied)
		}
		// key.enroll applies only the marker; no new credential was enrolled.
		if n := e.countEventType(facts.TypeCredentialEnrolled); n != 2 {
			t.Errorf("credential.enrolled events = %d, want 2", n)
		}
	})

	t.Run("historical policy reinstall A B A applies and later rows and orgs apply", func(t *testing.T) {
		e := newTestEnv(t)
		people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}})
		alice := people[0]
		policyA := makePolicy(func(p *engine.Policy) {
			p.Governance = &engine.Governance{Admins: []string{alice.PersonID}, AdminQuorum: intPtr(1)}
		})
		hashA := e.seedPolicy(policyA)
		policyB := policyA
		policyB.Release.Approvers = []string{"alice", "bob"}
		hashB := engine.HashPolicy(policyB)
		now := e.clock.Now().UTC().Truncate(time.Microsecond)
		actionB := testProposalAction("policy.change", e.org, hashA, "", now)
		actionB.PolicyHash = hashB
		idB, createdB := e.appendCreated(actionB, &policyB, "", "", now)
		actionB = createdB.Action
		wireB, countB := signProposalAction(t, alice.Creds[0], actionB, webauthntest.Mutate{})
		e.appendApproval(alice.Creds[0], idB, actionB, wireB, countB, now)
		sweeper := proposals.NewSweeperWithClock(e.appPool, e.clock.Now)
		if err := sweeper.RunSweep(e.ctx); err != nil {
			t.Fatalf("apply B: %v", err)
		}
		// Reinstall the historical policy A: a new policy.version event with
		// the same hash and a new seq; the projection admits both A rows.
		actionA := testProposalAction("policy.change", e.org, hashB, "", now)
		actionA.PolicyHash = hashA
		idA, createdA := e.appendCreated(actionA, &policyA, "", "", now)
		actionA = createdA.Action
		wireA, countA := signProposalAction(t, alice.Creds[0], actionA, webauthntest.Mutate{})
		e.appendApproval(alice.Creds[0], idA, actionA, wireA, countA, now.Add(time.Second))

		// A proposal created against base B before the reinstall is superseded
		// by the new policy A.
		later := testProposalAction("key.enroll", e.org, hashB, "", now.Add(2*time.Second))
		later.PersonID = alice.PersonID
		laterID, laterCreated := e.appendCreated(later, nil, "", "", now.Add(2*time.Second))
		later = laterCreated.Action
		wL, cL := signProposalAction(t, alice.Creds[0], later, webauthntest.Mutate{})
		e.appendApproval(alice.Creds[0], laterID, later, wL, cL, now.Add(2*time.Second))

		other := &testEnv{t: e.t, ctx: e.ctx, db: e.db, appPool: e.appPool, ownerPool: e.ownerPool, org: "globex", clock: e.clock}
		otherPeople := other.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}})
		otherAdmin := otherPeople[0]
		otherPolicy := makePolicy(func(p *engine.Policy) {
			p.Governance = &engine.Governance{Admins: []string{otherAdmin.PersonID}, AdminQuorum: intPtr(1)}
		})
		otherHash := other.seedPolicy(otherPolicy)
		otherAction := testProposalAction("key.enroll", other.org, otherHash, "", now)
		otherAction.PersonID = otherAdmin.PersonID
		otherID, otherCreated := other.appendCreated(otherAction, nil, "", "", now)
		otherAction = otherCreated.Action
		wO, cO := signProposalAction(t, otherAdmin.Creds[0], otherAction, webauthntest.Mutate{})
		other.appendApproval(otherAdmin.Creds[0], otherID, otherAction, wO, cO, now)

		e.clock.Advance(5 * time.Second)
		if err := sweeper.RunSweep(e.ctx); err != nil {
			t.Fatalf("sweep with historical policy reinstall: %v", err)
		}
		vA, err := e.load(idA)
		if err != nil {
			t.Fatalf("LoadVerified revert: %v", err)
		}
		if vA.Applied == nil || vA.Applied.Applied.PolicyHash != hashA || vA.Row.Status != "applied" {
			t.Errorf("revert after sweep = applied=%+v status=%s", vA.Applied, vA.Row.Status)
		}
		vB, err := e.load(idB)
		if err != nil {
			t.Fatalf("LoadVerified B: %v", err)
		}
		if vB.Applied == nil || vB.Applied.Applied.PolicyHash != hashB || vB.Row.Status != "applied" {
			t.Errorf("applied B = %+v status=%s", vB.Applied, vB.Row.Status)
		}
		vLater, err := e.load(laterID)
		if err != nil {
			t.Fatalf("LoadVerified later: %v", err)
		}
		if vLater.Applied != nil || vLater.Superseded == nil || vLater.Row.Status != "superseded" ||
			vLater.Superseded.Superseded.Reason != facts.SupersededStaleBase {
			t.Errorf("later same-org proposal = applied=%+v superseded=%+v status=%s",
				vLater.Applied, vLater.Superseded, vLater.Row.Status)
		}
		vOther, err := other.load(otherID)
		if err != nil {
			t.Fatalf("LoadVerified other org: %v", err)
		}
		if vOther.Applied == nil || vOther.Row.Status != "applied" {
			t.Errorf("other-org proposal = applied=%+v status=%s", vOther.Applied, vOther.Row.Status)
		}
		_, latestHash, err := facts.LatestPolicy(e.ctx, mustTx(t, e), e.org)
		if err != nil || latestHash != hashA {
			t.Errorf("latest policy = %s err=%v, want %s", latestHash, err, hashA)
		}
		if got := e.countEventType(facts.TypePolicyVersion); got != 3 {
			t.Errorf("policy.version events = %d, want 3", got)
		}
		var rows, aRows int
		if err := e.ownerPool.QueryRow(e.ctx,
			`SELECT count(*) FROM public.policy_versions WHERE org_id=$1`, e.org).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if err := e.ownerPool.QueryRow(e.ctx,
			`SELECT count(*) FROM public.policy_versions WHERE org_id=$1 AND policy_hash=$2`, e.org, hashA).Scan(&aRows); err != nil {
			t.Fatal(err)
		}
		if rows != 3 || aRows != 2 {
			t.Errorf("policy_versions rows = %d (A rows %d), want 3 (2)", rows, aRows)
		}
	})

	t.Run("sweep isolates a failing row and still applies later rows and orgs", func(t *testing.T) {
		e := newTestEnv(t)
		people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}})
		alice := people[0]
		basePolicy := makePolicy(func(p *engine.Policy) {
			p.Governance = &engine.Governance{Admins: []string{alice.PersonID}, AdminQuorum: intPtr(1)}
		})
		baseHash := e.seedPolicy(basePolicy)
		now := e.clock.Now().UTC().Truncate(time.Microsecond)
		makeEnroll := func(env *testEnv, admin testPerson, policyHash string, at time.Time) string {
			action := testProposalAction("key.enroll", env.org, policyHash, "", at)
			action.PersonID = admin.PersonID
			id, created := env.appendCreated(action, nil, "", "", at)
			action = created.Action
			wire, count := signProposalAction(t, admin.Creds[0], action, webauthntest.Mutate{})
			env.appendApproval(admin.Creds[0], id, action, wire, count, at)
			return id
		}
		badID := makeEnroll(e, alice, baseHash, now)
		goodID := makeEnroll(e, alice, baseHash, now.Add(time.Second))
		if _, err := e.ownerPool.Exec(e.ctx,
			`UPDATE public.proposals SET digest=$1 WHERE org_id=$2 AND proposal_id=$3`,
			strings.Repeat("A", 43), e.org, badID); err != nil {
			t.Fatal(err)
		}
		other := &testEnv{t: e.t, ctx: e.ctx, db: e.db, appPool: e.appPool, ownerPool: e.ownerPool, org: "globex", clock: e.clock}
		otherPeople := other.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}})
		otherAdmin := otherPeople[0]
		otherPolicy := makePolicy(func(p *engine.Policy) {
			p.Governance = &engine.Governance{Admins: []string{otherAdmin.PersonID}, AdminQuorum: intPtr(1)}
		})
		otherHash := other.seedPolicy(otherPolicy)
		otherID := makeEnroll(other, otherAdmin, otherHash, now)

		e.clock.Advance(5 * time.Second)
		sweeper := proposals.NewSweeperWithClock(e.appPool, e.clock.Now)
		if err := sweeper.RunSweep(e.ctx); err == nil {
			t.Fatal("sweep with failing proposal row unexpectedly succeeded")
		}
		var badStatus string
		if err := e.ownerPool.QueryRow(e.ctx,
			`SELECT status FROM public.proposals WHERE org_id=$1 AND proposal_id=$2`, e.org, badID).
			Scan(&badStatus); err != nil {
			t.Fatal(err)
		}
		if badStatus != "approved" {
			t.Errorf("failing proposal status = %s, want approved", badStatus)
		}
		vGood, err := e.load(goodID)
		if err != nil {
			t.Fatalf("LoadVerified later row: %v", err)
		}
		if vGood.Applied == nil || vGood.Row.Status != "applied" {
			t.Errorf("later same-org row = applied=%+v status=%s", vGood.Applied, vGood.Row.Status)
		}
		vOther, err := other.load(otherID)
		if err != nil {
			t.Fatalf("LoadVerified other org: %v", err)
		}
		if vOther.Applied == nil || vOther.Row.Status != "applied" {
			t.Errorf("other-org row = applied=%+v status=%s", vOther.Applied, vOther.Row.Status)
		}
		// The failing row's transaction was rolled back: no applied marker.
		var appliedEvents int
		if err := e.ownerPool.QueryRow(e.ctx,
			`SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3`,
			e.org, facts.TypeProposalApplied, badID).Scan(&appliedEvents); err != nil {
			t.Fatal(err)
		}
		if appliedEvents != 0 {
			t.Errorf("failing row proposal.applied events = %d, want 0", appliedEvents)
		}
	})
}

func TestS_58_2_VerifiedLoaderRejectsTamperedPersonFacts(t *testing.T) {
	t.Run("person.added roles subject and projection", func(t *testing.T) {
		e := newTestEnv(t)
		people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}})
		alice := people[0]
		basePolicy := makePolicy(nil)
		baseHash := e.seedPolicy(basePolicy)
		now := e.clock.Now().UTC().Truncate(time.Microsecond)
		action := testProposalAction("key.enroll", e.org, baseHash, "", now)
		action.PersonID = alice.PersonID
		id, created := e.appendCreated(action, nil, "", "", now)
		action = created.Action
		if _, err := e.load(id); err != nil {
			t.Fatalf("baseline LoadVerified: %v", err)
		}
		var seq int64
		if err := e.ownerPool.QueryRow(e.ctx,
			`SELECT seq FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3`,
			e.org, facts.TypePersonAdded, alice.PersonID).Scan(&seq); err != nil {
			t.Fatal(err)
		}
		// Tampered persons projection roles fail the fact cross-check.
		e.setPersonRoles(alice.PersonID, []string{facts.RoleMember})
		if _, err := e.load(id); !errors.Is(err, facts.ErrInvalid) {
			t.Errorf("tampered persons roles error = %v, want ErrInvalid", err)
		}
		e.setPersonRoles(alice.PersonID, []string{facts.RoleAdmin})
		if _, err := e.load(id); err != nil {
			t.Fatalf("LoadVerified after restoring roles: %v", err)
		}
		// A tampered subject copied column fails the row binding check.
		e.setEventSubject(seq, "per_"+strings.Repeat("0", 32))
		if _, err := e.load(id); !errors.Is(err, facts.ErrInvalid) {
			t.Errorf("tampered person.added subject error = %v, want ErrInvalid", err)
		}
		e.setEventSubject(seq, alice.PersonID)
		if _, err := e.load(id); err != nil {
			t.Fatalf("LoadVerified after restoring subject: %v", err)
		}
		// A tampered person.added role payload fails the row hash check.
		e.tamperEvent(facts.TypePersonAdded, seq, func(body []byte) []byte {
			return []byte(strings.Replace(string(body), `"roles":["admin"]`, `"roles":["member"]`, 1))
		})
		if _, err := e.load(id); !errors.Is(err, facts.ErrInvalid) {
			t.Errorf("tampered person.added roles error = %v, want ErrInvalid", err)
		}
	})

	t.Run("applied person.add roles must equal signed action roles", func(t *testing.T) {
		e := newTestEnv(t)
		people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}})
		alice := people[0]
		basePolicy := makePolicy(func(p *engine.Policy) {
			p.Governance = &engine.Governance{Admins: []string{alice.PersonID}, AdminQuorum: intPtr(1)}
		})
		baseHash := e.seedPolicy(basePolicy)
		now := e.clock.Now().UTC().Truncate(time.Microsecond)
		action := testProposalAction("person.add", e.org, baseHash, "", now)
		action.GitHubLogin = "bob"
		action.Roles = []string{facts.RoleMember}
		id, created := e.appendCreated(action, nil, "", "", now)
		action = created.Action
		wire, count := signProposalAction(t, alice.Creds[0], action, webauthntest.Mutate{})
		e.appendApproval(alice.Creds[0], id, action, wire, count, now)
		e.clock.Advance(5 * time.Second)
		if err := proposals.NewSweeperWithClock(e.appPool, e.clock.Now).RunSweep(e.ctx); err != nil {
			t.Fatalf("sweep person.add: %v", err)
		}
		v, err := e.load(id)
		if err != nil || v.Applied == nil {
			t.Fatalf("LoadVerified applied person.add = %+v err=%v", v.Applied, err)
		}
		personID := v.Applied.Applied.PersonID
		var seq int64
		if err := e.ownerPool.QueryRow(e.ctx,
			`SELECT seq FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3`,
			e.org, facts.TypePersonAdded, personID).Scan(&seq); err != nil {
			t.Fatal(err)
		}
		// Rewrite the person.added roles and keep the persons projection
		// consistent and the event chain self-consistent; the verified
		// loader must still reject the applied role mismatch with the signed
		// proposal action.
		e.rewriteEventPayload(seq, func(p map[string]any) {
			p["roles"] = []any{facts.RoleAdmin}
		})
		e.setPersonRoles(personID, []string{facts.RoleAdmin})
		if _, err := e.load(id); !errors.Is(err, facts.ErrInvalid) {
			t.Errorf("applied person.add role mismatch error = %v, want ErrInvalid", err)
		}
	})
}

func TestS_58_3_QuorumDistinctPeopleAndSeparateProposals(t *testing.T) {
	e := newTestEnv(t)
	people := e.seedWorld(
		personSpec{Roles: []string{facts.RoleAdmin}, Creds: []credSpec{{}, {}}},
		personSpec{Roles: []string{facts.RoleAdmin}, Creds: []credSpec{{}}},
	)
	alice, bob := people[0], people[1]
	admins := []string{alice.PersonID, bob.PersonID}
	sort.Strings(admins)
	policy := makePolicy(func(p *engine.Policy) {
		p.Governance = &engine.Governance{
			Admins:      admins,
			AdminQuorum: intPtr(2),
		}
	})
	baseHash := e.seedPolicy(policy)
	now := e.clock.Now().UTC().Truncate(time.Microsecond)
	action := testProposalAction("key.enroll", e.org, baseHash, "", now)
	action.PersonID = alice.PersonID
	id, createdAction := e.appendCreated(action, nil, "", "", now)
	action = createdAction.Action

	w1, c1 := signProposalAction(t, alice.Creds[0], action, webauthntest.Mutate{})
	e.appendApproval(alice.Creds[0], id, action, w1, c1, now)
	w2, c2 := signProposalAction(t, alice.Creds[1], action, webauthntest.Mutate{})
	e.appendApproval(alice.Creds[1], id, action, w2, c2, now.Add(time.Second))
	v, err := e.load(id)
	if err != nil {
		t.Fatalf("LoadVerified after two alice keys: %v", err)
	}
	if v.ApprovedPeople != 1 || len(v.Approvals) != 2 || v.Row.Status != "pending" {
		t.Fatalf("two keys one person = people %d approvals %d status %s", v.ApprovedPeople, len(v.Approvals), v.Row.Status)
	}
	// A different proposal never counts earlier approvals or signatures.
	action2 := testProposalAction("key.enroll", e.org, baseHash, "", now)
	action2.PersonID = bob.PersonID
	id2, createdAction2 := e.appendCreated(action2, nil, "", "", now)
	action2 = createdAction2.Action
	v2, err := e.load(id2)
	if err != nil {
		t.Fatalf("LoadVerified second proposal: %v", err)
	}
	if v2.ApprovedPeople != 0 || len(v2.Approvals) != 0 {
		t.Errorf("second proposal inherited approvals: %+v", v2.Approvals)
	}
	// Reusing the old approval event wire for the new proposal fails the
	// projector digest check.
	btx, err := e.appPool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = proposals.NewWriter(proposals.NewFullLog(now)).AppendProposalApproved(e.ctx, btx, e.org, "app", facts.ProposalApproved{
		ProposalID:   id2,
		PersonID:     alice.PersonID,
		CredentialID: alice.Creds[0].CredentialID,
		Digest:       mustDigest(t, action),
		Assertion:    w1,
	}, now)
	_ = btx.Rollback(context.Background())
	if err == nil {
		t.Error("proposal.approved with another proposal's digest was accepted")
	}
	// Bob's approval meets quorum 2 and applies the key.enroll proposal.
	w3, c3 := signProposalAction(t, bob.Creds[0], action, webauthntest.Mutate{})
	e.appendApproval(bob.Creds[0], id, action, w3, c3, now.Add(2*time.Second))
	e.clock.Advance(5 * time.Second)
	sweeper := proposals.NewSweeperWithClock(e.appPool, e.clock.Now)
	if err := sweeper.RunSweep(e.ctx); err != nil {
		t.Fatal(err)
	}
	v, err = e.load(id)
	if err != nil {
		t.Fatal(err)
	}
	if v.ApprovedPeople != 2 || v.Applied == nil || v.Row.Status != "applied" {
		t.Errorf("after quorum = people %d applied=%v status %s", v.ApprovedPeople, v.Applied, v.Row.Status)
	}
	// A tampered stored approval assertion fails closed.
	var seq int64
	if err := e.ownerPool.QueryRow(e.ctx, `
		SELECT seq FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3 ORDER BY seq LIMIT 1`,
		e.org, facts.TypeProposalApproved, id).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	e.tamperEvent(facts.TypeProposalApproved, seq, func(body []byte) []byte {
		return []byte(strings.Replace(string(body), `"signature":"`, `"signature":"AAAA`, 1))
	})
	if _, err := e.load(id); !errors.Is(err, facts.ErrInvalid) {
		t.Errorf("tampered approval error = %v, want ErrInvalid", err)
	}
}

func TestS_58_2_ProposalSweepRiverWiring(t *testing.T) {
	args := proposals.SweepArgs{}
	if got := args.Kind(); got != "proposals.sweep" {
		t.Errorf("Kind = %q, want proposals.sweep", got)
	}
	opts := args.InsertOpts()
	if opts.Queue != queue.QueueDecide {
		t.Errorf("Queue = %q, want %q", opts.Queue, queue.QueueDecide)
	}
	if !opts.UniqueOpts.ByArgs {
		t.Errorf("UniqueOpts = %+v, want unique by args", opts.UniqueOpts)
	}
	if opts.MaxAttempts != 3 {
		t.Errorf("MaxAttempts = %d, want 3", opts.MaxAttempts)
	}
	worker := &proposals.SweepWorker{}
	if err := worker.Work(context.Background(), nil); err == nil {
		t.Error("SweepWorker with nil service accepted work")
	}
	// Unused imports that guarantee args JSON shape remains small and stable.
	if raw, err := json.Marshal(args); err != nil || string(raw) != "{}" {
		t.Errorf("SweepArgs JSON = %s err=%v, want {}", raw, err)
	}
}
