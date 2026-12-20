package keys_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const (
	testOrg    = "acme"
	testRP     = "gate.example.com"
	testOrigin = "https://gate.example.com"
)

var testBase = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

type env struct {
	t          *testing.T
	db         *pgtest.DB
	appPool    *pgxpool.Pool
	signerPool *pgxpool.Pool
	adminPool  *pgxpool.Pool
	clock      time.Time
	clockMu    sync.Mutex
	log        *events.Log
	writer     *keys.Writer
	baseCtx    context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db := pgtest.NewDB(t)
	e := &env{
		t:          t,
		db:         db,
		appPool:    db.PoolAs(t, store.RoleApp),
		signerPool: db.PoolAs(t, store.RoleSigner),
		adminPool:  db.Pool(t),
		clock:      testBase,
	}
	e.log = keys.NewLog()
	e.log.Clock = func() time.Time {
		e.clockMu.Lock()
		defer e.clockMu.Unlock()
		now := e.clock
		e.clock = e.clock.Add(time.Second)
		return now
	}
	e.writer = keys.NewWriter(e.log)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e.baseCtx = ctx
	return e
}

func (e *env) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 15*time.Second)
}

// tx runs fn in a transaction as mc_app and commits; any error fails the test.
func (e *env) tx(fn func(ctx context.Context, tx pgx.Tx) error) {
	e.t.Helper()
	ctx, cancel := e.ctx()
	defer cancel()
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		e.t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback(context.Background())
	if err := fn(ctx, tx); err != nil {
		e.t.Fatalf("tx: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		e.t.Fatalf("commit: %v", err)
	}
}

// try runs fn as mc_app. It commits when fn returns nil and rolls back on
// error, returning the error.
func (e *env) try(fn func(ctx context.Context, tx pgx.Tx) error) error {
	e.t.Helper()
	ctx, cancel := e.ctx()
	defer cancel()
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		e.t.Fatalf("begin: %v", err)
	}
	if err := fn(ctx, tx); err != nil {
		_ = tx.Rollback(context.Background())
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return nil
}

// readTx opens a signer read transaction and passes it to fn.
func (e *env) readTx(fn func(ctx context.Context, tx pgx.Tx) error) error {
	e.t.Helper()
	ctx, cancel := e.ctx()
	defer cancel()
	tx, err := e.signerPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		e.t.Fatalf("begin signer read tx: %v", err)
	}
	defer tx.Rollback(context.Background())
	return fn(ctx, tx)
}

func pid(n int) string { return fmt.Sprintf("per_%032x", n) }
func sid(n int) string { return fmt.Sprintf("ses_%032x", n) }

func testAAGUID() [16]byte {
	var a [16]byte
	for i := range a {
		a[i] = byte(0xa0 + i)
	}
	return a
}

func newAuth(t *testing.T, opts webauthntest.Options) *webauthntest.Authenticator {
	t.Helper()
	if opts.AAGUID == ([16]byte{}) {
		opts.AAGUID = testAAGUID()
	}
	opts.UP = true
	opts.UV = true
	auth, err := webauthntest.New(opts)
	if err != nil {
		t.Fatalf("webauthntest.New: %v", err)
	}
	return auth
}

// makeCredential returns a valid credential.enrolled payload from a software
// authenticator registration.
func makeCredential(t *testing.T, auth *webauthntest.Authenticator, backupEligible bool, personID string, usableAfter int64) facts.CredentialEnrolled {
	t.Helper()
	reg, err := auth.MakeCredential(testRP, testOrigin, bytes.Repeat([]byte{0x42}, 32), []byte("user-handle"))
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	return facts.CredentialEnrolled{
		CredentialID:   base64.RawURLEncoding.EncodeToString(reg.CredentialID),
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: backupEligible,
		UsableAfter:    usableAfter,
	}
}

func (e *env) configureRP(rpID, origin string) events.Event {
	e.t.Helper()
	var ev events.Event
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ev, err = e.writer.ConfigureRP(ctx, tx, testOrg, "init", rpID, origin)
		return err
	})
	return ev
}

func (e *env) defaultRP() {
	e.t.Helper()
	e.configureRP(testRP, testOrigin)
}

func (e *env) addPerson(personID string, roles ...string) events.Event {
	e.t.Helper()
	if len(roles) == 0 {
		roles = []string{facts.RoleMember}
	}
	var ev events.Event
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ev, err = e.writer.AddPerson(ctx, tx, testOrg, "init", personID, roles)
		return err
	})
	return ev
}

func (e *env) linkGitHub(personID, login string, githubID int64) events.Event {
	e.t.Helper()
	var ev events.Event
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ev, err = e.writer.LinkGitHub(ctx, tx, testOrg, "app", personID, login, githubID)
		return err
	})
	return ev
}

func (e *env) enroll(p facts.CredentialEnrolled) events.Event {
	e.t.Helper()
	var ev events.Event
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ev, err = e.writer.EnrollCredential(ctx, tx, testOrg, "app", p)
		return err
	})
	return ev
}

func (e *env) revoke(credentialID string) events.Event {
	e.t.Helper()
	var ev events.Event
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ev, err = e.writer.RevokeCredential(ctx, tx, testOrg, "app", credentialID)
		return err
	})
	return ev
}

func (e *env) assert(p facts.CredentialAsserted) events.Event {
	e.t.Helper()
	var ev events.Event
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ev, err = e.writer.RecordAssertion(ctx, tx, testOrg, "app", p)
		return err
	})
	return ev
}

func (e *env) regression(p facts.CredentialCounterRegression) events.Event {
	e.t.Helper()
	var ev events.Event
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ev, err = e.writer.RecordCounterRegression(ctx, tx, testOrg, "app", p)
		return err
	})
	return ev
}

func credAssert(cid, personID, nonce string, count int64) facts.CredentialAsserted {
	return facts.CredentialAsserted{
		CredentialID: cid,
		PersonID:     personID,
		Nonce:        nonce,
		SignCount:    count,
		Purpose:      facts.PurposeRelease,
		Action:       "dec_release",
	}
}

func counterHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (e *env) getCredential(cid string) queries.Credential {
	e.t.Helper()
	row, err := queries.New(e.appPool).GetCredential(e.ctxOnly(), queries.GetCredentialParams{OrgID: testOrg, CredentialID: cid})
	if err != nil {
		e.t.Fatalf("GetCredential: %v", err)
	}
	return row
}

func (e *env) getSession(sessionID string) queries.Session {
	e.t.Helper()
	row, err := queries.New(e.appPool).GetSession(e.ctxOnly(), queries.GetSessionParams{OrgID: testOrg, SessionID: sessionID})
	if err != nil {
		e.t.Fatalf("GetSession: %v", err)
	}
	return row
}

func (e *env) getPerson(personID string) queries.Person {
	e.t.Helper()
	row, err := queries.New(e.appPool).GetPerson(e.ctxOnly(), queries.GetPersonParams{OrgID: testOrg, PersonID: personID})
	if err != nil {
		e.t.Fatalf("GetPerson: %v", err)
	}
	return row
}

func (e *env) ctxOnly() context.Context {
	return e.baseCtx
}

func (e *env) countEvents(typ string) int {
	e.t.Helper()
	var n int
	if err := e.adminPool.QueryRow(e.ctxOnly(),
		`SELECT count(*) FROM public.events WHERE org_id = $1 AND type = $2`, testOrg, typ,
	).Scan(&n); err != nil {
		e.t.Fatalf("count events %s: %v", typ, err)
	}
	return n
}

func (e *env) truncateProjections() {
	e.t.Helper()
	if _, err := e.adminPool.Exec(e.ctxOnly(),
		`TRUNCATE public.gate_rp, public.persons, public.credentials, public.nonce_uses, public.sessions`,
	); err != nil {
		e.t.Fatalf("truncate projections: %v", err)
	}
}

func (e *env) dumpProjections() map[string][]string {
	e.t.Helper()
	specs := []struct {
		table string
		order string
	}{
		{"gate_rp", "org_id"},
		{"persons", "org_id, person_id"},
		{"credentials", "org_id, credential_id"},
		{"nonce_uses", "org_id, credential_id, nonce"},
		{"sessions", "org_id, session_id"},
	}
	out := map[string][]string{}
	ctx := e.ctxOnly()
	for _, s := range specs {
		rows, err := e.adminPool.Query(ctx,
			fmt.Sprintf(`SELECT row_to_json(t)::text FROM public.%s t ORDER BY %s`, s.table, s.order))
		if err != nil {
			e.t.Fatalf("dump %s: %v", s.table, err)
		}
		var lines []string
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				rows.Close()
				e.t.Fatalf("scan %s: %v", s.table, err)
			}
			lines = append(lines, line)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			e.t.Fatalf("rows %s: %v", s.table, err)
		}
		rows.Close()
		out[s.table] = lines
	}
	return out
}

func (e *env) replay() {
	e.t.Helper()
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		return events.Replay(ctx, tx, testOrg, keys.Projectors()...)
	})
}

func (e *env) disableEventTriggers() {
	e.t.Helper()
	if _, err := e.adminPool.Exec(e.ctxOnly(), `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		e.t.Fatalf("disable event triggers: %v", err)
	}
}

func (e *env) eventRow(seq int64) queries.Event {
	e.t.Helper()
	row, err := queries.New(e.adminPool).GetEvent(e.ctxOnly(), queries.GetEventParams{OrgID: testOrg, Seq: seq})
	if err != nil {
		e.t.Fatalf("GetEvent %d: %v", seq, err)
	}
	return row
}

func (e *env) updateEventBodyAndHash(seq int64, body []byte) {
	e.t.Helper()
	row := e.eventRow(seq)
	h := events.Hash(bytes32(row.PrevHash), body)
	if _, err := e.adminPool.Exec(e.ctxOnly(),
		`UPDATE public.events SET body = $1, hash = $2 WHERE org_id = $3 AND seq = $4`,
		body, h[:], testOrg, seq,
	); err != nil {
		e.t.Fatalf("tamper event %d: %v", seq, err)
	}
}

func (e *env) restoreEvent(seq int64, body, hash []byte) {
	e.t.Helper()
	if _, err := e.adminPool.Exec(e.ctxOnly(),
		`UPDATE public.events SET body = $1, hash = $2 WHERE org_id = $3 AND seq = $4`,
		body, hash, testOrg, seq,
	); err != nil {
		e.t.Fatalf("restore event %d: %v", seq, err)
	}
}

func bytes32(b []byte) [32]byte {
	var out [32]byte
	copy(out[:], b)
	return out
}

// mutatePayloadBody decodes row, mutates its payload object, re-canonicalizes
// the envelope and returns the new body bytes.
func mutatePayloadBody(t *testing.T, body []byte, mutate func(map[string]any)) []byte {
	t.Helper()
	env, err := events.Decode(body)
	if err != nil {
		t.Fatalf("decode original body: %v", err)
	}
	obj, ok := env.Payload.(map[string]any)
	if !ok {
		t.Fatalf("payload is not an object")
	}
	mutate(obj)
	env.Payload = obj
	out, err := events.CanonicalBody(env)
	if err != nil {
		t.Fatalf("canonical mutated body: %v", err)
	}
	return out
}

func expectErrContains(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want error containing %q", want)
	}
	if want != "" && !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want contains %q", err, want)
	}
}

func mustNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
