package proposals_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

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

// s289QueryTracer counts database queries and rows returned while enabled.
type s289QueryTracer struct {
	mu      sync.Mutex
	on      bool
	queries int
	rows    int64
}

func (tr *s289QueryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (tr *s289QueryTracer) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if !tr.on {
		return
	}
	tr.queries++
	tr.rows += data.CommandTag.RowsAffected()
}

func (tr *s289QueryTracer) start() {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.on = true
	tr.queries = 0
	tr.rows = 0
}

func (tr *s289QueryTracer) stop() (int, int64) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.on = false
	return tr.queries, tr.rows
}

type s289CheckCounts struct {
	waitingQ, waitingRows   int64
	newQ, newRows           int64
	approvedQ, approvedRows int64
}

func TestS_289_1_S_201_20_LoginChecksDoNotReverifyEveryPersonAdd(t *testing.T) {
	e := newTestEnv(t)
	// The fixture runs a full proposal lifecycle (create, sign, approve, apply)
	// per person and every transaction re-verifies the growing log, so setup is
	// quadratic in the number of people. The deadline is only a safety net for
	// setup; the guard below counts deterministic database rows read by each
	// login check, never wall-clock time, so it is race-detector safe.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	e.ctx = ctx
	people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}, Login: "alice"})
	alice := people[0]
	basePolicy := makePolicy(func(p *engine.Policy) {
		p.Governance = &engine.Governance{Admins: []string{alice.PersonID}, AdminQuorum: intPtr(1)}
	})
	baseHash := e.seedPolicy(basePolicy)
	now := e.clock.Now().UTC().Truncate(time.Microsecond)

	tracer := &s289QueryTracer{}
	cfg := e.appPool.Config()
	cfg.ConnConfig.Tracer = tracer
	// One connection keeps statement preparation warm between the warm-up run
	// and the measured run.
	cfg.MaxConns = 1
	tracedPool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("traced pool: %v", err)
	}
	t.Cleanup(tracedPool.Close)

	const small, large = 20, 60
	proposalIDs := make([]string, large)
	logins := make([]string, large)
	personIDs := make([]string, large)

	add := func(from, to int) {
		t.Helper()
		for i := from; i < to; i++ {
			login := fmt.Sprintf("user%02d", i)
			action := testProposalAction("person.add", e.org, baseHash, "", now)
			action.GitHubLogin = login
			action.Roles = []string{facts.RoleMember}
			action.FirstKey = true
			id, payload := e.appendCreated(action, nil, "", "", now)
			action = payload.Action
			wire, sc := signProposalAction(t, alice.Creds[0], action, webauthntest.Mutate{})
			e.appendApproval(alice.Creds[0], id, action, wire, sc, now)
			proposalIDs[i] = id
			logins[i] = login
		}
		if err := proposals.NewSweeperWithClock(e.appPool, e.clock.Now).RunSweep(e.ctx); err != nil {
			t.Fatalf("sweep: %v", err)
		}
		for i := from; i < to; i++ {
			v, err := e.load(proposalIDs[i])
			if err != nil {
				t.Fatalf("load applied %s: %v", proposalIDs[i], err)
			}
			if v.Applied == nil || v.Applied.Applied.PersonID == "" {
				t.Fatalf("proposal %s not applied: %+v", proposalIDs[i], v.Row)
			}
			personIDs[i] = v.Applied.Applied.PersonID
		}
	}
	link := func(from, to int) {
		t.Helper()
		e.tx(func(ctx context.Context, tx pgx.Tx) error {
			kw := keys.NewWriter(proposals.NewFullLog(now))
			for i := from; i < to; i++ {
				if _, err := kw.LinkGitHub(ctx, tx, e.org, "init", personIDs[i], logins[i], int64(1000+i)); err != nil {
					return fmt.Errorf("link person %d: %w", i, err)
				}
			}
			return nil
		})
	}

	readTx := func(fn func(context.Context, pgx.Tx) error) error {
		tx, err := tracedPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			return fmt.Errorf("begin read tx: %w", err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		return fn(ctx, tx)
	}
	runLoginTaken := func(login string) (bool, error) {
		var taken bool
		err := readTx(func(ctx context.Context, tx pgx.Tx) error {
			var err error
			taken, err = proposals.LoginTaken(ctx, tx, e.org, login)
			return err
		})
		return taken, err
	}
	runApprovedLogin := func(personID string) (string, error) {
		var login string
		err := readTx(func(ctx context.Context, tx pgx.Tx) error {
			var err error
			login, err = proposals.ApprovedLogin(ctx, tx, e.org, personID)
			return err
		})
		return login, err
	}

	// A waiting person's approved login lives in its applied person.add
	// proposal. LoginTaken must load applied proposals once and re-verify only
	// the one matching login; ApprovedLogin must re-verify only the matched
	// person's proposal. Re-verifying every past person.add re-reads every
	// proposal and roster fact once per applied person, so rows read grow
	// quadratically. Measure each of the three checks separately at 20 and 60
	// applied person.add proposals and require rows read per applied person not
	// to grow for any of them.
	measure := func(applied, waitingIndex int) s289CheckCounts {
		t.Helper()
		waitingLogin := logins[waitingIndex]
		waitingPerson := personIDs[waitingIndex]
		// Warm the pooled connection and statement cache outside the count.
		if taken, err := runLoginTaken(waitingLogin); err != nil || !taken {
			t.Fatalf("warm LoginTaken(%s) = %v, %v; want true", waitingLogin, taken, err)
		}
		if taken, err := runLoginTaken("brand-new-login"); err != nil || taken {
			t.Fatalf("warm LoginTaken(brand-new-login) = %v, %v; want false", taken, err)
		}
		if login, err := runApprovedLogin(waitingPerson); err != nil || login != waitingLogin {
			t.Fatalf("warm ApprovedLogin(%s) = %q, %v; want %q", waitingPerson, login, err, waitingLogin)
		}

		var c s289CheckCounts
		tracer.start()
		taken, err := runLoginTaken(waitingLogin)
		q, rows := tracer.stop()
		c.waitingQ, c.waitingRows = int64(q), rows
		if err != nil || !taken {
			t.Fatalf("N=%d LoginTaken(%s) = %v, %v; want true", applied, waitingLogin, taken, err)
		}
		tracer.start()
		taken, err = runLoginTaken("brand-new-login")
		q, rows = tracer.stop()
		c.newQ, c.newRows = int64(q), rows
		if err != nil || taken {
			t.Fatalf("N=%d LoginTaken(brand-new-login) = %v, %v; want false", applied, taken, err)
		}
		tracer.start()
		login, err := runApprovedLogin(waitingPerson)
		q, rows = tracer.stop()
		c.approvedQ, c.approvedRows = int64(q), rows
		if err != nil || login != waitingLogin {
			t.Fatalf("N=%d ApprovedLogin(%s) = %q, %v; want %q", applied, waitingPerson, login, err, waitingLogin)
		}
		t.Logf("%d applied person.add: LoginTaken(waiting) %d queries, %d rows (%.1f rows/person); LoginTaken(new) %d queries, %d rows (%.1f rows/person); ApprovedLogin %d queries, %d rows (%.1f rows/person)",
			applied,
			c.waitingQ, c.waitingRows, float64(c.waitingRows)/float64(applied),
			c.newQ, c.newRows, float64(c.newRows)/float64(applied),
			c.approvedQ, c.approvedRows, float64(c.approvedRows)/float64(applied))
		return c
	}

	// Stage 1: apply 20 person.add proposals, link all but the last, measure.
	add(0, small)
	link(0, small-1)
	c20 := measure(small, small-1)

	// Stage 2: apply 40 more person.add proposals under the same unchanged base
	// policy, link everything but the very last person, measure at 60 applied.
	add(small, large)
	link(small-1, large-1)
	var applied int
	if err := e.ownerPool.QueryRow(ctx,
		`SELECT count(*) FROM public.proposals WHERE org_id=$1 AND action_type='person.add' AND status='applied'`,
		e.org).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied != large {
		t.Fatalf("applied person.add proposals = %d, want %d", applied, large)
	}
	c60 := measure(large, large-1)

	for _, check := range []struct {
		name                 string
		smallRows, largeRows int64
		smallQ, largeQ       int64
	}{
		{"LoginTaken(waiting login)", c20.waitingRows, c60.waitingRows, c20.waitingQ, c60.waitingQ},
		{"LoginTaken(new login)", c20.newRows, c60.newRows, c20.newQ, c60.newQ},
		{"ApprovedLogin", c20.approvedRows, c60.approvedRows, c20.approvedQ, c60.approvedQ},
	} {
		if check.smallRows <= 0 || check.largeRows <= 0 {
			t.Fatalf("%s rows read = %d at %d applied and %d at %d applied, want positive",
				check.name, check.smallRows, small, check.largeRows, large)
		}
		// rows(N) is c0 + c1*N when each check costs a fixed number of rows
		// plus one per applied person (c0 and c1 >= 0), so rows per applied
		// person can only stay level or fall with N. Re-verifying every past
		// person.add makes c1 grow with N and fails here.
		if check.largeRows*int64(small) > check.smallRows*int64(large) {
			t.Fatalf("%s rows read per applied person grew from %.1f at %d applied person.add proposals to %.1f at %d (rows %d -> %d, queries %d -> %d); login checks must verify at most the one matching applied person.add, not every past one",
				check.name,
				float64(check.smallRows)/float64(small), small,
				float64(check.largeRows)/float64(large), large,
				check.smallRows, check.largeRows, check.smallQ, check.largeQ)
		}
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
