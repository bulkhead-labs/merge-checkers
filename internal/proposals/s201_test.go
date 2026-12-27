package proposals_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func (e *testEnv) loginTaken(login string) (bool, error) {
	var got bool
	var err error
	e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		got, err = proposals.LoginTaken(ctx, tx, e.org, login)
		return nil
	})
	return got, err
}

func (e *testEnv) approvedLogin(personID string) (string, error) {
	var login string
	var err error
	e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		login, err = proposals.ApprovedLogin(ctx, tx, e.org, personID)
		return nil
	})
	return login, err
}

func TestS_201_4_LoginTakenAndDuplicatePersonAddApply(t *testing.T) {
	e := newTestEnv(t)
	people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}, Login: "alice"})
	alice := people[0]
	basePolicy := makePolicy(func(p *engine.Policy) {
		p.Governance = &engine.Governance{Admins: []string{alice.PersonID}, AdminQuorum: intPtr(1)}
	})
	baseHash := e.seedPolicy(basePolicy)
	now := e.clock.Now().UTC().Truncate(time.Microsecond)

	if taken, err := e.loginTaken("alice"); err != nil || !taken {
		t.Errorf("LoginTaken(alice) = %v, %v; want true", taken, err)
	}
	if taken, err := e.loginTaken("ALICE"); err != nil || !taken {
		t.Errorf("LoginTaken(ALICE) = %v, %v; want true", taken, err)
	}
	if taken, err := e.loginTaken("bob"); err != nil || taken {
		t.Errorf("LoginTaken(bob) = %v, %v; want false", taken, err)
	}

	// Two open proposals for the same waiting login with different roles can
	// both be created (the duplicate guard only sees linked or applied-waiting
	// logins); the first applies, the second is superseded as a precondition.
	first := testProposalAction("person.add", e.org, baseHash, "", now)
	first.GitHubLogin = "bob"
	first.Roles = []string{facts.RoleMember}
	first.FirstKey = true
	firstID, firstPayload := e.appendCreated(first, nil, "", "", now)
	first = firstPayload.Action

	second := testProposalAction("person.add", e.org, baseHash, "", now)
	second.GitHubLogin = "BOB"
	second.Roles = []string{facts.RoleAdmin}
	second.FirstKey = true
	secondID, secondPayload := e.appendCreated(second, nil, "", "", now)
	second = secondPayload.Action

	wire, count := signProposalAction(t, alice.Creds[0], first, webauthntest.Mutate{})
	e.appendApproval(alice.Creds[0], firstID, first, wire, count, now)
	wire, count = signProposalAction(t, alice.Creds[0], second, webauthntest.Mutate{})
	e.appendApproval(alice.Creds[0], secondID, second, wire, count, now.Add(time.Second))

	sweeper := proposals.NewSweeperWithClock(e.appPool, e.clock.Now)
	if err := sweeper.RunSweep(e.ctx); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	v1, err := e.load(firstID)
	if err != nil {
		t.Fatalf("LoadVerified first: %v", err)
	}
	if v1.Applied == nil || v1.Applied.Applied.PersonID == "" {
		t.Fatalf("first person.add not applied: %+v", v1.Applied)
	}
	bobID := v1.Applied.Applied.PersonID
	v2, err := e.load(secondID)
	if err != nil {
		t.Fatalf("LoadVerified second: %v", err)
	}
	if v2.Superseded == nil || v2.Superseded.Superseded.Reason != facts.SupersededPrecondition {
		t.Fatalf("second person.add = superseded %+v row %+v, want precondition superseded", v2.Superseded, v2.Row)
	}

	// Waiting approved login is taken, ignoring case; a different login is free.
	if taken, err := e.loginTaken("bob"); err != nil || !taken {
		t.Errorf("LoginTaken(waiting bob) = %v, %v; want true", taken, err)
	}
	if taken, err := e.loginTaken("BoB"); err != nil || !taken {
		t.Errorf("LoginTaken(waiting BoB) = %v, %v; want true", taken, err)
	}
	if taken, err := e.loginTaken("carol"); err != nil || taken {
		t.Errorf("LoginTaken(carol) = %v, %v; want false", taken, err)
	}
	if login, err := e.approvedLogin(bobID); err != nil || login != "bob" {
		t.Errorf("ApprovedLogin(bob) = %q, %v; want bob", login, err)
	}
	if _, err := e.approvedLogin(alice.PersonID); !errors.Is(err, facts.ErrNotFound) {
		t.Errorf("ApprovedLogin(alice) = %v, want ErrNotFound", err)
	}
}

func TestS_201_14_ApprovedLoginTamperAndOldDisplay(t *testing.T) {
	e := newTestEnv(t)
	people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}, Login: "alice"})
	alice := people[0]
	basePolicy := makePolicy(func(p *engine.Policy) {
		p.Governance = &engine.Governance{Admins: []string{alice.PersonID}, AdminQuorum: intPtr(1)}
	})
	baseHash := e.seedPolicy(basePolicy)
	now := e.clock.Now().UTC().Truncate(time.Microsecond)

	action := testProposalAction("person.add", e.org, baseHash, "", now)
	action.GitHubLogin = "bob"
	action.Roles = []string{facts.RoleMember}
	action.FirstKey = true
	id, payload := e.appendCreated(action, nil, "", "", now)
	action = payload.Action
	wire, count := signProposalAction(t, alice.Creds[0], action, webauthntest.Mutate{})
	e.appendApproval(alice.Creds[0], id, action, wire, count, now)
	if err := proposals.NewSweeperWithClock(e.appPool, e.clock.Now).RunSweep(e.ctx); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	v, err := e.load(id)
	if err != nil {
		t.Fatal(err)
	}
	bobID := v.Applied.Applied.PersonID

	display := proposals.Display(action)
	if !strings.Contains(display, "first_key: true\n") {
		t.Errorf("display missing first_key line:\n%s", display)
	}
	old := action
	old.FirstKey = false
	if strings.Contains(proposals.Display(old), "first_key") {
		t.Errorf("old person.add display gained first_key:\n%s", proposals.Display(old))
	}

	// Rewrite the signed chain consistently with a mismatched applied person id:
	// ApprovedLogin for the wrong person must fail closed, and the original
	// person no longer has a matching applied event.
	e.rewriteEventPayload(v.Applied.Seq, func(payload map[string]any) {
		payload["person_id"] = alice.PersonID
	})
	if login, err := e.approvedLogin(alice.PersonID); !errors.Is(err, facts.ErrInvalid) {
		t.Errorf("ApprovedLogin(mismatched applied person) = %q, %v; want ErrInvalid", login, err)
	}
	if login, err := e.approvedLogin(bobID); !errors.Is(err, facts.ErrInvalid) {
		t.Errorf("ApprovedLogin(tampered applied person) = %q, %v; want ErrInvalid", login, err)
	}
}

func TestS_201_12_FirstKeyWriterRejectsTwoRoundBase(t *testing.T) {
	e := newTestEnv(t)
	people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}, Login: "alice"})
	alice := people[0]
	two := makePolicy(func(p *engine.Policy) {
		p.Governance = &engine.Governance{
			Admins:          []string{alice.PersonID},
			AdminQuorum:     intPtr(1),
			PersonAddRounds: intPtr(2),
		}
	})
	twoHash := e.seedPolicy(two)
	now := e.clock.Now().UTC().Truncate(time.Microsecond)

	nonce, err := proposals.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	bad := testProposalAction("person.add", e.org, twoHash, nonce, now)
	bad.GitHubLogin = "bob"
	bad.Roles = []string{facts.RoleMember}
	bad.FirstKey = true
	id, err := proposals.NewProposalID()
	if err != nil {
		t.Fatal(err)
	}
	badPayload := facts.ProposalCreated{ProposalID: id, Action: bad}
	tx, err := e.appPool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := proposals.NewWriter(proposals.NewFullLog(now)).AppendProposalCreated(e.ctx, tx, e.org, "app", badPayload, now); err == nil {
		t.Fatal("writer accepted first_key under a two-round base policy")
	}
	_ = tx.Rollback(context.Background())

	good := bad
	good.FirstKey = false
	id, err = proposals.NewProposalID()
	if err != nil {
		t.Fatal(err)
	}
	goodPayload := facts.ProposalCreated{ProposalID: id, Action: good}
	tx2, err := e.appPool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx2.Rollback(context.Background())
	if _, err := proposals.NewWriter(proposals.NewFullLog(now)).AppendProposalCreated(e.ctx, tx2, e.org, "app", goodPayload, now); err != nil {
		t.Errorf("writer refused person.add without first_key under two-round base: %v", err)
	}
	_ = tx2.Rollback(context.Background())

	// The projector rejects first_key under a two-round base policy on append.
	projID, err := proposals.NewProposalID()
	if err != nil {
		t.Fatal(err)
	}
	projTx, err := e.appPool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer projTx.Rollback(context.Background())
	projDraft := events.Draft{
		Type: facts.TypeProposalCreated, Actor: "app", Subject: projID, At: now,
		Payload: facts.ProposalCreated{ProposalID: projID, Action: bad},
	}
	if _, err := proposals.NewFullLog(now).Append(e.ctx, projTx, e.org, projDraft); err == nil {
		t.Error("projector accepted first_key under a two-round base policy")
	} else if !strings.Contains(err.Error(), "first_key") {
		t.Errorf("projector error = %v, want first_key refusal", err)
	}

	// first_key is not a create-request field.
	rawReq := map[string]any{
		"type": "person.add", "github_login": "bob", "roles": []string{"member"}, "first_key": true,
	}
	reqRaw, err := jcs.Marshal(rawReq)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proposals.DecodeActionRequest(reqRaw); err == nil {
		t.Error("DecodeActionRequest accepted first_key as a request field")
	}
}

func TestS_201_20_LoginChecksDoNotReverifyEveryPersonAdd(t *testing.T) {
	e := newTestEnv(t)
	people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}, Login: "alice"})
	alice := people[0]
	basePolicy := makePolicy(func(p *engine.Policy) {
		p.Governance = &engine.Governance{Admins: []string{alice.PersonID}, AdminQuorum: intPtr(1)}
	})
	baseHash := e.seedPolicy(basePolicy)
	now := e.clock.Now().UTC().Truncate(time.Microsecond)

	const count = 60
	proposalIDs := make([]string, 0, count)
	logins := make([]string, 0, count)
	for i := 0; i < count; i++ {
		login := fmt.Sprintf("user%02d", i)
		action := testProposalAction("person.add", e.org, baseHash, "", now)
		action.GitHubLogin = login
		action.Roles = []string{facts.RoleMember}
		action.FirstKey = true
		id, payload := e.appendCreated(action, nil, "", "", now)
		action = payload.Action
		wire, sc := signProposalAction(t, alice.Creds[0], action, webauthntest.Mutate{})
		e.appendApproval(alice.Creds[0], id, action, wire, sc, now)
		proposalIDs = append(proposalIDs, id)
		logins = append(logins, login)
	}
	if err := proposals.NewSweeperWithClock(e.appPool, e.clock.Now).RunSweep(e.ctx); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	// Link the first 59 people so only one waiting approved login remains.
	personIDs := make([]string, count)
	for i, id := range proposalIDs {
		v, err := e.load(id)
		if err != nil {
			t.Fatalf("load applied %s: %v", id, err)
		}
		if v.Applied == nil || v.Applied.Applied.PersonID == "" {
			t.Fatalf("proposal %s not applied: %+v", id, v.Row)
		}
		personIDs[i] = v.Applied.Applied.PersonID
	}
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		kw := keys.NewWriter(proposals.NewFullLog(now))
		for i := 0; i < count-1; i++ {
			if _, err := kw.LinkGitHub(ctx, tx, e.org, "init", personIDs[i], logins[i], int64(1000+i)); err != nil {
				return fmt.Errorf("link person %d: %w", i, err)
			}
		}
		return nil
	})

	start := time.Now()
	if taken, err := e.loginTaken(logins[count-1]); err != nil || !taken {
		t.Fatalf("LoginTaken(waiting last login) = %v, %v; want true", taken, err)
	}
	waitingElapsed := time.Since(start)
	start = time.Now()
	if taken, err := e.loginTaken("brand-new-login"); err != nil || taken {
		t.Fatalf("LoginTaken(new login) = %v, %v; want false", taken, err)
	}
	newElapsed := time.Since(start)
	start = time.Now()
	if login, err := e.approvedLogin(personIDs[count-1]); err != nil || login != logins[count-1] {
		t.Fatalf("ApprovedLogin(last) = %q, %v; want %q", login, err, logins[count-1])
	}
	approvedElapsed := time.Since(start)
	t.Logf("60 people: LoginTaken(waiting)=%s LoginTaken(new)=%s ApprovedLogin=%s", waitingElapsed, newElapsed, approvedElapsed)
	if total := waitingElapsed + newElapsed + approvedElapsed; total > time.Second {
		t.Fatalf("login checks took %s for 60 people, want under 1s", total)
	}
}

func TestS_201_27_LoginTakenTamperedProposalRowFailsClosed(t *testing.T) {
	e := newTestEnv(t)
	people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}, Login: "alice"})
	alice := people[0]
	basePolicy := makePolicy(func(p *engine.Policy) {
		p.Governance = &engine.Governance{Admins: []string{alice.PersonID}, AdminQuorum: intPtr(1)}
	})
	baseHash := e.seedPolicy(basePolicy)
	now := e.clock.Now().UTC().Truncate(time.Microsecond)

	action := testProposalAction("person.add", e.org, baseHash, "", now)
	action.GitHubLogin = "bob"
	action.Roles = []string{facts.RoleMember}
	action.FirstKey = true
	id, payload := e.appendCreated(action, nil, "", "", now)
	action = payload.Action
	wire, count := signProposalAction(t, alice.Creds[0], action, webauthntest.Mutate{})
	e.appendApproval(alice.Creds[0], id, action, wire, count, now)
	if err := proposals.NewSweeperWithClock(e.appPool, e.clock.Now).RunSweep(e.ctx); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	v, err := e.load(id)
	if err != nil || v.Applied == nil || v.Applied.Applied.PersonID == "" {
		t.Fatalf("LoadVerified applied = %+v, %v", v.Applied, err)
	}
	bobID := v.Applied.Applied.PersonID

	var oldSeq int64
	var oldAt time.Time
	if err := e.ownerPool.QueryRow(e.ctx,
		`SELECT applied_seq, applied_at FROM public.proposals WHERE org_id=$1 AND proposal_id=$2`,
		e.org, id).Scan(&oldSeq, &oldAt); err != nil {
		t.Fatal(err)
	}
	restore := func() {
		t.Helper()
		if _, err := e.appPool.Exec(e.ctx, `
			UPDATE public.proposals
			SET status='applied', action_type='person.add', applied_seq=$3, applied_at=$4
			WHERE org_id=$1 AND proposal_id=$2`, e.org, id, oldSeq, oldAt); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		exec string
	}{
		{"status approved", `UPDATE public.proposals SET status='approved' WHERE org_id=$1 AND proposal_id=$2`},
		{"status superseded", `UPDATE public.proposals SET status='superseded' WHERE org_id=$1 AND proposal_id=$2`},
		{"status pending with applied columns null", `UPDATE public.proposals SET status='pending', applied_seq=NULL, applied_at=NULL WHERE org_id=$1 AND proposal_id=$2`},
		{"action_type key.enroll", `UPDATE public.proposals SET action_type='key.enroll' WHERE org_id=$1 AND proposal_id=$2`},
	} {
		if _, err := e.appPool.Exec(e.ctx, tc.exec, e.org, id); err != nil {
			t.Fatalf("%s: tamper: %v", tc.name, err)
		}
		taken, err := e.loginTaken("bob")
		if !errors.Is(err, facts.ErrInvalid) {
			t.Errorf("%s: LoginTaken(bob) = %v, %v; want ErrInvalid", tc.name, taken, err)
		}
		if taken {
			t.Errorf("%s: LoginTaken(bob) returned taken=true on tampered row", tc.name)
		}
		if login, err := e.approvedLogin(bobID); !errors.Is(err, facts.ErrInvalid) {
			t.Errorf("%s: ApprovedLogin(bob) = %q, %v; want ErrInvalid", tc.name, login, err)
		}
		restore()
	}

	// After restoring the row, duplicate detection and the approved login work
	// again.
	if taken, err := e.loginTaken("bob"); err != nil || !taken {
		t.Errorf("restored LoginTaken(bob) = %v, %v; want true", taken, err)
	}
	if taken, err := e.loginTaken("BoB"); err != nil || !taken {
		t.Errorf("restored LoginTaken(BoB) = %v, %v; want true", taken, err)
	}
	if login, err := e.approvedLogin(bobID); err != nil || login != "bob" {
		t.Errorf("restored ApprovedLogin(bob) = %q, %v; want bob", login, err)
	}
}
