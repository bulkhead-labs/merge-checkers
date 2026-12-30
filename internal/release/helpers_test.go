package release_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const (
	testOrg    = "acme"
	testRepo   = "app"
	testRPID   = "gate.example.com"
	testOrigin = "https://gate.example.com"
	testHead   = "0123456789abcdef0123456789abcdef01234567"
	testBase   = "fedcba9876543210fedcba9876543210fedcba98"
)

var releaseBaseTime = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

type testClock struct {
	now time.Time
}

func (c *testClock) Now() time.Time { return c.now }

type testEnv struct {
	t          *testing.T
	ctx        context.Context
	db         *pgtest.DB
	appPool    *pgxpool.Pool
	signerPool *pgxpool.Pool
	ownerPool  *pgxpool.Pool
	org        string
	clock      *testClock
	log        *events.Log
	keysWriter *keys.Writer
	pubWriter  *release.Writer
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	clock := &testClock{now: releaseBaseTime}
	log := events.NewLog(append(keys.Projectors(), release.Projectors()...)...)
	log.Clock = clock.Now
	return &testEnv{
		t:          t,
		ctx:        ctx,
		db:         db,
		appPool:    db.PoolAs(t, store.RoleApp),
		signerPool: db.PoolAs(t, store.RoleSigner),
		ownerPool:  db.Pool(t),
		org:        testOrg,
		clock:      clock,
		log:        log,
		keysWriter: keys.NewWriter(log),
		pubWriter:  release.NewWriter(log),
	}
}

type testCred struct {
	PersonID     string
	CredentialID string
	Auth         *webauthntest.Authenticator
	Enrolled     facts.CredentialEnrolled
	GitHubID     int64
}

func newTestCred(t *testing.T, personID string, authOpts webauthntest.Options, usableAfter int64) testCred {
	t.Helper()
	if authOpts.UV == false {
		authOpts.UV = true
	}
	if authOpts.UP == false {
		authOpts.UP = true
	}
	auth, err := webauthntest.New(authOpts)
	if err != nil {
		t.Fatalf("webauthntest.New: %v", err)
	}
	reg, err := auth.MakeCredential(testRPID, testOrigin, []byte("01234567890123456789012345678901"), []byte("user-"+personID))
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	creds := testCred{
		PersonID:     personID,
		CredentialID: base64.RawURLEncoding.EncodeToString(reg.CredentialID),
		Auth:         auth,
		Enrolled: facts.CredentialEnrolled{
			CredentialID:   base64.RawURLEncoding.EncodeToString(reg.CredentialID),
			PersonID:       personID,
			Alg:            facts.AlgES256,
			PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
			AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
			BackupEligible: authOpts.BackupEligible,
			UsableAfter:    usableAfter,
		},
	}
	return creds
}

func (e *testEnv) tx(fn func(ctx context.Context, tx pgx.Tx) error) {
	e.t.Helper()
	tx, err := e.appPool.Begin(e.ctx)
	if err != nil {
		e.t.Fatalf("begin tx: %v", err)
	}
	defer tx.Rollback(context.Background())
	if err := fn(e.ctx, tx); err != nil {
		e.t.Fatalf("tx: %v", err)
	}
	if err := tx.Commit(e.ctx); err != nil {
		e.t.Fatalf("commit tx: %v", err)
	}
}

// seedWorld configures the RP and adds the given people with linked GitHub ids
// and one credential each.
func (e *testEnv) seedWorld(people ...[2]interface{}) []testCred {
	e.t.Helper()
	var out []testCred
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		if _, err := e.keysWriter.ConfigureRP(ctx, tx, e.org, "init", testRPID, testOrigin); err != nil {
			return err
		}
		for i, raw := range people {
			login, _ := raw[0].(string)
			ghID, _ := raw[1].(int64)
			personID, err := keys.NewPersonID()
			if err != nil {
				return err
			}
			if _, err := e.keysWriter.AddPerson(ctx, tx, e.org, "init", personID, []string{facts.RoleAdmin}); err != nil {
				return err
			}
			if _, err := e.keysWriter.LinkGitHub(ctx, tx, e.org, "init", personID, login, ghID); err != nil {
				return err
			}
			cred := newTestCred(e.t, personID, webauthntest.Options{CounterStep: 1}, 0)
			cred.GitHubID = ghID
			if _, err := e.keysWriter.EnrollCredential(ctx, tx, e.org, "init", cred.Enrolled); err != nil {
				return fmt.Errorf("person %d: %w", i, err)
			}
			out = append(out, cred)
		}
		return nil
	})
	return out
}

func (e *testEnv) addCredential(personID string, ghID int64, opts webauthntest.Options, usableAfter int64) testCred {
	e.t.Helper()
	cred := newTestCred(e.t, personID, opts, usableAfter)
	cred.GitHubID = ghID
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.keysWriter.EnrollCredential(ctx, tx, e.org, "init", cred.Enrolled)
		return err
	})
	return cred
}

func testAction(decisionID, nonce string, expires int64) engine.ReleaseAction {
	return engine.ReleaseAction{
		Action:     "release",
		Org:        testOrg,
		Repo:       testRepo,
		PR:         1,
		Head:       testHead,
		Base:       testBase,
		Decision:   decisionID,
		PolicyHash: strings.Repeat("a", 64),
		Nonce:      nonce,
		Expires:    expires,
	}
}

func testDecisionID() string {
	return engine.DecisionID(engine.Key{
		Org:        testOrg,
		Repo:       testRepo,
		Head:       testHead,
		Base:       testBase,
		PolicyHash: strings.Repeat("a", 64),
	})
}

type signedAssertion struct {
	raw       json.RawMessage
	assertion webauthntest.Assertion
	wire      facts.ReleaseAssertion
	digest    [32]byte
}

func signForAction(t *testing.T, cred testCred, action engine.ReleaseAction, mutate webauthntest.Mutate) signedAssertion {
	t.Helper()
	digest, err := action.Digest()
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	return signForDigest(t, cred, digest, mutate)
}

func signForDigest(t *testing.T, cred testCred, digest [32]byte, mutate webauthntest.Mutate) signedAssertion {
	t.Helper()
	a, err := cred.Auth.GetAssertion(testRPID, testOrigin, digest[:], mutate)
	if err != nil {
		t.Fatalf("GetAssertion: %v", err)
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
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("marshal wire assertion: %v", err)
	}
	if _, err := facts.DecodeReleaseAssertion(raw); err != nil {
		t.Fatalf("DecodeReleaseAssertion: %v", err)
	}
	return signedAssertion{raw: raw, assertion: a, wire: wire, digest: digest}
}

// recordApproval appends credential.asserted and release.recorded for one
// signed assertion at signedAt.
func (e *testEnv) recordApproval(cred testCred, action engine.ReleaseAction, signed signedAssertion, signedAt time.Time) {
	e.t.Helper()
	count, err := webauthn.SignCountFromAuthenticatorData(signed.assertion.AuthenticatorData)
	if err != nil {
		e.t.Fatalf("sign count: %v", err)
	}
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		if _, err := e.keysWriter.RecordAssertion(ctx, tx, e.org, "app", facts.CredentialAsserted{
			CredentialID: cred.CredentialID,
			PersonID:     cred.PersonID,
			Nonce:        action.Nonce,
			SignCount:    int64(count),
			Purpose:      facts.PurposeRelease,
			Action:       action.Decision,
		}); err != nil {
			return err
		}
		_, err := e.pubWriter.AppendReleaseRecorded(ctx, tx, e.org, "app", action.Decision, action, signed.wire, signedAt)
		return err
	})
}

func (e *testEnv) recordReleaseRecord(action engine.ReleaseAction, wire facts.ReleaseAssertion, signedAt time.Time) {
	e.t.Helper()
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.pubWriter.AppendReleaseRecorded(ctx, tx, e.org, "app", action.Decision, action, wire, signedAt)
		return err
	})
}

func (e *testEnv) readTx(fn func(ctx context.Context, tx pgx.Tx) error) {
	e.t.Helper()
	tx, err := e.appPool.BeginTx(e.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		e.t.Fatalf("begin read tx: %v", err)
	}
	defer tx.Rollback(context.Background())
	if err := fn(e.ctx, tx); err != nil {
		e.t.Fatalf("read tx: %v", err)
	}
}

func (e *testEnv) tamperEvent(eventType string, seq int64, mutate func([]byte) []byte) {
	e.t.Helper()
	if _, err := e.ownerPool.Exec(e.ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		e.t.Fatalf("disable triggers: %v", err)
	}
	var body []byte
	if err := e.ownerPool.QueryRow(e.ctx, `SELECT body FROM public.events WHERE org_id=$1 AND type=$2 AND seq=$3`, e.org, eventType, seq).Scan(&body); err != nil {
		e.t.Fatalf("load event to tamper: %v", err)
	}
	if _, err := e.ownerPool.Exec(e.ctx, `UPDATE public.events SET body=$1 WHERE org_id=$2 AND seq=$3`, mutate(body), e.org, seq); err != nil {
		e.t.Fatalf("tamper event: %v", err)
	}
	if _, err := e.ownerPool.Exec(e.ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		e.t.Fatalf("enable triggers: %v", err)
	}
}
