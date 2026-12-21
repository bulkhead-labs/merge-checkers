package proposals_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const (
	testOrg    = "acme"
	testRPID   = "gate.example.com"
	testOrigin = "https://gate.example.com"
)

var proposalBaseTime = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type testEnv struct {
	t         *testing.T
	ctx       context.Context
	db        *pgtest.DB
	appPool   *pgxpool.Pool
	ownerPool *pgxpool.Pool
	org       string
	clock     *testClock
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return &testEnv{
		t: t, ctx: ctx, db: db,
		appPool:   db.PoolAs(t, store.RoleApp),
		ownerPool: db.Pool(t),
		org:       testOrg,
		clock:     &testClock{now: proposalBaseTime},
	}
}

func (e *testEnv) tx(fn func(ctx context.Context, tx pgx.Tx) error) {
	e.t.Helper()
	tx, err := e.appPool.Begin(e.ctx)
	if err != nil {
		e.t.Fatalf("begin tx: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := fn(e.ctx, tx); err != nil {
		e.t.Fatalf("tx: %v", err)
	}
	if err := tx.Commit(e.ctx); err != nil {
		e.t.Fatalf("commit tx: %v", err)
	}
}

func (e *testEnv) readTx(fn func(ctx context.Context, tx pgx.Tx) error) {
	e.t.Helper()
	tx, err := e.appPool.BeginTx(e.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		e.t.Fatalf("begin read tx: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := fn(e.ctx, tx); err != nil {
		e.t.Fatalf("read tx: %v", err)
	}
}

type testCred struct {
	PersonID     string
	CredentialID string
	Auth         *webauthntest.Authenticator
	Enrolled     facts.CredentialEnrolled
}

func newTestCred(t *testing.T, personID string, opts webauthntest.Options, usableAfter int64) testCred {
	t.Helper()
	opts.UV = true
	opts.UP = true
	if opts.CounterStep == 0 {
		opts.CounterStep = 1
	}
	auth, err := webauthntest.New(opts)
	if err != nil {
		t.Fatalf("webauthntest.New: %v", err)
	}
	reg, err := auth.MakeCredential(testRPID, testOrigin, []byte("01234567890123456789012345678901"), []byte("user-"+personID))
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	credID := base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	return testCred{
		PersonID:     personID,
		CredentialID: credID,
		Auth:         auth,
		Enrolled: facts.CredentialEnrolled{
			CredentialID:   credID,
			PersonID:       personID,
			Alg:            facts.AlgES256,
			PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
			AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
			BackupEligible: opts.BackupEligible,
			UsableAfter:    usableAfter,
		},
	}
}

type credSpec struct {
	Opts        webauthntest.Options
	UsableAfter int64
}

type personSpec struct {
	Roles     []string
	Login     string
	GitHubID  int64
	Creds     []credSpec
	NoDefault bool
}

type testPerson struct {
	PersonID string
	Roles    []string
	Creds    []testCred
}

// seedWorld configures the relying party, adds the people and enrolls their
// credentials. Each person gets one default credential unless NoDefault is
// set or explicit cred specs are given.
func (e *testEnv) seedWorld(specs ...personSpec) []testPerson {
	e.t.Helper()
	var out []testPerson
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		log := proposals.NewFullLog(e.clock.Now())
		kw := keys.NewWriter(log)
		if _, err := kw.ConfigureRP(ctx, tx, e.org, "init", testRPID, testOrigin); err != nil {
			return err
		}
		for i, spec := range specs {
			roles := append([]string(nil), spec.Roles...)
			if len(roles) == 0 {
				roles = []string{facts.RoleAdmin}
			}
			personID, err := keys.NewPersonID()
			if err != nil {
				return err
			}
			if _, err := kw.AddPerson(ctx, tx, e.org, "init", personID, roles); err != nil {
				return fmt.Errorf("person %d: %w", i, err)
			}
			if spec.Login != "" {
				ghID := spec.GitHubID
				if ghID == 0 {
					ghID = int64(100 + i)
				}
				if _, err := kw.LinkGitHub(ctx, tx, e.org, "init", personID, spec.Login, ghID); err != nil {
					return fmt.Errorf("person %d link: %w", i, err)
				}
			}
			cspecs := spec.Creds
			if len(cspecs) == 0 && !spec.NoDefault {
				cspecs = []credSpec{{}}
			}
			var creds []testCred
			for _, cs := range cspecs {
				cred := newTestCred(e.t, personID, cs.Opts, cs.UsableAfter)
				if _, err := kw.EnrollCredential(ctx, tx, e.org, "init", cred.Enrolled); err != nil {
					return fmt.Errorf("person %d cred: %w", i, err)
				}
				creds = append(creds, cred)
			}
			out = append(out, testPerson{PersonID: personID, Roles: roles, Creds: creds})
		}
		return nil
	})
	return out
}

func makePolicy(mutate func(*engine.Policy)) engine.Policy {
	p := engine.DefaultPolicy([]engine.Check{{ID: "review", Mode: engine.ModeRequired}})
	p.Release.Approvers = []string{"alice"}
	p.Release.Required = 1
	if mutate != nil {
		mutate(&p)
	}
	return p
}

func (e *testEnv) seedPolicy(p engine.Policy) string {
	e.t.Helper()
	if err := engine.ValidatePolicy(p); err != nil {
		e.t.Fatalf("seed policy invalid: %v", err)
	}
	hash := engine.HashPolicy(p)
	if hash == "" {
		e.t.Fatal("policy hash empty")
	}
	at := e.clock.Now().UTC().Truncate(time.Microsecond)
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		_, err := proposals.NewFullLog(at).Append(ctx, tx, e.org, events.Draft{
			Type:    facts.TypePolicyVersion,
			Actor:   "init",
			Subject: hash,
			Payload: facts.PolicyVersion{Policy: p},
			At:      at,
		})
		return err
	})
	return hash
}

func (e *testEnv) countEvents() int {
	e.t.Helper()
	var n int
	if err := e.ownerPool.QueryRow(e.ctx, `SELECT count(*) FROM public.events WHERE org_id=$1`, e.org).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *testEnv) countEventType(typ string) int {
	e.t.Helper()
	var n int
	if err := e.ownerPool.QueryRow(e.ctx,
		`SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2`, e.org, typ).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *testEnv) tamperEvent(typ string, seq int64, mutate func([]byte) []byte) {
	e.t.Helper()
	if _, err := e.ownerPool.Exec(e.ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		e.t.Fatal(err)
	}
	var body []byte
	if err := e.ownerPool.QueryRow(e.ctx, `SELECT body FROM public.events WHERE org_id=$1 AND type=$2 AND seq=$3`, e.org, typ, seq).Scan(&body); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.ownerPool.Exec(e.ctx, `UPDATE public.events SET body=$1 WHERE org_id=$2 AND seq=$3`, mutate(body), e.org, seq); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.ownerPool.Exec(e.ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		e.t.Fatal(err)
	}
}

// setEventSubject rewrites only the events.subject copied column for seq.
func (e *testEnv) setEventSubject(seq int64, subject string) {
	e.t.Helper()
	if _, err := e.ownerPool.Exec(e.ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.ownerPool.Exec(e.ctx, `UPDATE public.events SET subject=$1 WHERE org_id=$2 AND seq=$3`, subject, e.org, seq); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.ownerPool.Exec(e.ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		e.t.Fatal(err)
	}
}

// rewriteEventPayload changes the payload of event seq and rehashes that row
// and every later row (and the org head) so the stored chain remains
// self-consistent. Tests use it to simulate a consistently rewritten log.
func (e *testEnv) rewriteEventPayload(seq int64, mutate func(map[string]any)) {
	e.t.Helper()
	if _, err := e.ownerPool.Exec(e.ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.ownerPool.Exec(e.ctx, `ALTER TABLE public.event_heads DISABLE TRIGGER ALL`); err != nil {
		e.t.Fatal(err)
	}
	defer func() {
		if _, err := e.ownerPool.Exec(e.ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
			e.t.Fatal(err)
		}
		if _, err := e.ownerPool.Exec(e.ctx, `ALTER TABLE public.event_heads ENABLE TRIGGER ALL`); err != nil {
			e.t.Fatal(err)
		}
	}()
	type row struct {
		seq  int64
		body []byte
		prev []byte
	}
	rows, err := e.ownerPool.Query(e.ctx, `
		SELECT seq, body, prev_hash FROM public.events
		WHERE org_id=$1 AND seq >= $2 ORDER BY seq ASC`, e.org, seq)
	if err != nil {
		e.t.Fatal(err)
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.seq, &r.body, &r.prev); err != nil {
			rows.Close()
			e.t.Fatal(err)
		}
		list = append(list, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		e.t.Fatal(err)
	}
	rows.Close()
	if len(list) == 0 || list[0].seq != seq {
		e.t.Fatalf("rewriteEventPayload: seq %d not found", seq)
	}
	env, err := events.Decode(list[0].body)
	if err != nil {
		e.t.Fatal(err)
	}
	payload, ok := env.Payload.(map[string]any)
	if !ok {
		e.t.Fatal("event payload is not an object")
	}
	mutate(payload)
	env.Payload = payload
	list[0].body, err = events.CanonicalBody(env)
	if err != nil {
		e.t.Fatal(err)
	}
	var prev [32]byte
	copy(prev[:], list[0].prev)
	var last []byte
	for _, r := range list {
		h := events.Hash(prev, r.body)
		if _, err := e.ownerPool.Exec(e.ctx,
			`UPDATE public.events SET body=$1, prev_hash=$2, hash=$3 WHERE org_id=$4 AND seq=$5`,
			r.body, prev[:], h[:], e.org, r.seq); err != nil {
			e.t.Fatal(err)
		}
		prev = h
		last = h[:]
	}
	if _, err := e.ownerPool.Exec(e.ctx,
		`UPDATE public.event_heads SET hash=$1 WHERE org_id=$2`, last, e.org); err != nil {
		e.t.Fatal(err)
	}
}

func (e *testEnv) setPersonRoles(personID string, roles []string) {
	e.t.Helper()
	if _, err := e.ownerPool.Exec(e.ctx, `UPDATE public.persons SET roles=$1::text[] WHERE org_id=$2 AND person_id=$3`,
		roles, e.org, personID); err != nil {
		e.t.Fatal(err)
	}
}

func testProposalAction(action, org, baseHash, nonce string, at time.Time) engine.ProposalAction {
	return engine.ProposalAction{
		Action:         action,
		Org:            org,
		BasePolicyHash: baseHash,
		AppliesAt:      at.Unix(),
		Nonce:          nonce,
		Expires:        at.Unix() + proposals.DefaultProposalLifetime,
	}
}

func (e *testEnv) appendCreated(action engine.ProposalAction, policy *engine.Policy, proposer, idem string, at time.Time) (string, facts.ProposalCreated) {
	e.t.Helper()
	id, err := proposals.NewProposalID()
	if err != nil {
		e.t.Fatal(err)
	}
	if action.Nonce == "" {
		nonce, err := proposals.NewNonce()
		if err != nil {
			e.t.Fatal(err)
		}
		action.Nonce = nonce
	}
	payload := facts.ProposalCreated{
		ProposalID: id, Action: action, Policy: policy,
		ProposerPersonID: proposer, IdempotencyKey: idem,
	}
	at = at.UTC().Truncate(time.Microsecond)
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		_, err := proposals.NewWriter(proposals.NewFullLog(at)).AppendProposalCreated(ctx, tx, e.org, "app", payload, at)
		return err
	})
	return id, payload
}

func signProposalAction(t *testing.T, cred testCred, action engine.ProposalAction, mutate webauthntest.Mutate) (facts.ReleaseAssertion, uint32) {
	t.Helper()
	digest, err := action.Digest()
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	a, err := cred.Auth.GetAssertion(testRPID, testOrigin, digest[:], mutate)
	if err != nil {
		t.Fatalf("GetAssertion: %v", err)
	}
	count, err := webauthn.SignCountFromAuthenticatorData(a.AuthenticatorData)
	if err != nil {
		t.Fatalf("sign count: %v", err)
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
	return wire, count
}

func (e *testEnv) appendApproval(cred testCred, proposalID string, action engine.ProposalAction, wire facts.ReleaseAssertion, count uint32, at time.Time) {
	e.t.Helper()
	at = at.UTC().Truncate(time.Microsecond)
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		log := proposals.NewFullLog(at)
		if _, err := keys.NewWriter(log).RecordAssertion(ctx, tx, e.org, "app", facts.CredentialAsserted{
			CredentialID: cred.CredentialID,
			PersonID:     cred.PersonID,
			Nonce:        action.Nonce,
			SignCount:    int64(count),
			Purpose:      facts.PurposeProposal,
			Action:       proposalID,
		}); err != nil {
			return err
		}
		_, err := proposals.NewWriter(log).AppendProposalApproved(ctx, tx, e.org, "app", facts.ProposalApproved{
			ProposalID:   proposalID,
			PersonID:     cred.PersonID,
			CredentialID: cred.CredentialID,
			Digest:       mustDigest(e.t, action),
			Assertion:    wire,
		}, at)
		return err
	})
}

func mustDigest(t *testing.T, action engine.ProposalAction) string {
	t.Helper()
	d, err := proposals.Digest(action)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (e *testEnv) load(proposalID string) (proposals.Verified, error) {
	var v proposals.Verified
	var err error
	e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		v, err = proposals.LoadVerified(ctx, tx, e.org, proposalID)
		return nil
	})
	return v, err
}
