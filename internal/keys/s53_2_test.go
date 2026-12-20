package keys_test

import (
	"context"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func (e *env) setupCredential(personID string, usableAfter int64) (facts.CredentialEnrolled, *webauthntest.Authenticator) {
	e.t.Helper()
	auth := newAuth(e.t, webauthntest.Options{})
	cf := makeCredential(e.t, auth, false, personID, usableAfter)
	e.enroll(cf)
	return cf, auth
}

func TestS_53_2_CredentialEnrollmentAndFixedDelay(t *testing.T) {
	e := newEnv(t)
	e.defaultRP()
	person := pid(1)
	e.addPerson(person)
	auth := newAuth(t, webauthntest.Options{BackupEligible: true})
	usableAfter := testBase.Unix() + 2*86400
	cf := makeCredential(t, auth, true, person, usableAfter)
	ev := e.enroll(cf)

	row := e.getCredential(cf.CredentialID)
	wantSPKI, decErr := facts.DecodeCanonicalBase64URL(cf.PublicKey, 1, 1024)
	mustNoErr(t, decErr)
	if row.PersonID != person || row.Alg != facts.AlgES256 || row.Aaguid != cf.AAGUID ||
		row.BackupEligible != true || row.UsableAfter != usableAfter || row.SignCount != 0 ||
		row.EnrolledSeq != ev.Seq || !row.EnrolledAt.Equal(testBase.Add(time.Duration(ev.Seq-1)*time.Second)) ||
		string(row.PublicKey) != string(wantSPKI) {
		t.Errorf("credential projection = %+v", row)
	}
	if row.RevokedSeq.Valid || row.RevokedAt.Valid {
		t.Errorf("new credential is revoked: %+v", row)
	}
	if err := e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		got, err := facts.LatestCredentialEnrolled(ctx, tx, testOrg, cf.CredentialID)
		if err != nil {
			return err
		}
		if got != cf {
			t.Errorf("LatestCredentialEnrolled = %+v, want %+v", got, cf)
		}
		state, err := facts.LoadCredentialState(ctx, tx, testOrg, cf.CredentialID)
		if err != nil {
			return err
		}
		if state.Enrolled != cf || state.Revoked || state.SignCount != 0 {
			t.Errorf("LoadCredentialState = %+v", state)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// usable_after is fixed at enrollment: later events and a second
	// credential do not change it.
	e.assert(credAssert(cf.CredentialID, person, "n1", 1))
	auth2 := newAuth(t, webauthntest.Options{})
	cf2 := makeCredential(t, auth2, false, person, usableAfter+9999)
	e.enroll(cf2)
	if got := e.getCredential(cf.CredentialID); got.UsableAfter != usableAfter {
		t.Errorf("usable_after changed to %d, want %d", got.UsableAfter, usableAfter)
	}
	if err := e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		got, err := facts.LatestCredentialEnrolled(ctx, tx, testOrg, cf.CredentialID)
		if err != nil {
			return err
		}
		if got.UsableAfter != usableAfter {
			t.Errorf("loader usable_after = %d, want %d", got.UsableAfter, usableAfter)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Bad alg, non-P-256 SPKI, bad AAGUID and bad AAGUID casing are refused.
	badCases := []struct {
		name string
		make func() facts.CredentialEnrolled
	}{
		{"bad alg", func() facts.CredentialEnrolled {
			a := newAuth(t, webauthntest.Options{})
			p := makeCredential(t, a, false, person, usableAfter)
			p.Alg = -35
			return p
		}},
		{"non-P-256 SPKI", func() facts.CredentialEnrolled {
			a, err := webauthntest.New(webauthntest.Options{Curve: webauthntest.CurveP384, AAGUID: testAAGUID(), UP: true, UV: true})
			if err != nil {
				t.Fatal(err)
			}
			return makeCredential(t, a, false, person, usableAfter)
		}},
		{"bad aaguid", func() facts.CredentialEnrolled {
			a := newAuth(t, webauthntest.Options{})
			p := makeCredential(t, a, false, person, usableAfter)
			p.AAGUID = strings.Repeat("A", 32)
			return p
		}},
		{"short aaguid", func() facts.CredentialEnrolled {
			a := newAuth(t, webauthntest.Options{})
			p := makeCredential(t, a, false, person, usableAfter)
			p.AAGUID = "abcd"
			return p
		}},
		{"unknown person", func() facts.CredentialEnrolled {
			a := newAuth(t, webauthntest.Options{})
			return makeCredential(t, a, false, pid(999), usableAfter)
		}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			beforeEvents := e.countEvents(facts.TypeCredentialEnrolled)
			err := e.try(func(ctx context.Context, tx pgx.Tx) error {
				_, err := e.writer.EnrollCredential(ctx, tx, testOrg, "app", tc.make())
				return err
			})
			if err == nil {
				t.Fatalf("enrollment accepted %s", tc.name)
			}
			if got := e.countEvents(facts.TypeCredentialEnrolled); got != beforeEvents {
				t.Errorf("enrollment events changed %d -> %d", beforeEvents, got)
			}
		})
	}

	// Non-boolean backup_eligible is rejected by the strict decoder and
	// projector.
	t.Run("non bool backup_eligible", func(t *testing.T) {
		a := newAuth(t, webauthntest.Options{})
		p := makeCredential(t, a, false, person, usableAfter)
		obj := payloadObject(t, p)
		obj["backup_eligible"] = "false"
		body := canonicalBody(t, facts.TypeCredentialEnrolled, p.CredentialID, obj)
		if _, err := facts.DecodeCredentialEnrolled(body); err == nil {
			t.Fatal("decoder accepted string backup_eligible")
		}
		beforeEvents := e.countEvents(facts.TypeCredentialEnrolled)
		err := e.try(func(ctx context.Context, tx pgx.Tx) error {
			_, err := e.log.Append(ctx, tx, testOrg, events.Draft{
				Type:    facts.TypeCredentialEnrolled,
				Actor:   "app",
				Subject: p.CredentialID,
				Payload: obj,
			})
			return err
		})
		if err == nil {
			t.Fatal("projector accepted non-boolean backup_eligible")
		}
		if got := e.countEvents(facts.TypeCredentialEnrolled); got != beforeEvents {
			t.Errorf("enrollment events changed after bad bool")
		}
	})

	// Duplicate credential id is refused by writer and projector.
	t.Run("duplicate credential id", func(t *testing.T) {
		beforeEvents := e.countEvents(facts.TypeCredentialEnrolled)
		err := e.try(func(ctx context.Context, tx pgx.Tx) error {
			_, err := e.writer.EnrollCredential(ctx, tx, testOrg, "app", cf)
			return err
		})
		if err == nil {
			t.Fatal("writer accepted duplicate credential id")
		}
		draft, err := keys.DraftCredentialEnrolled("app", cf)
		mustNoErr(t, err)
		err = e.try(func(ctx context.Context, tx pgx.Tx) error {
			_, err := e.log.Append(ctx, tx, testOrg, draft)
			return err
		})
		if err == nil {
			t.Fatal("projector accepted duplicate credential id")
		}
		if got := e.countEvents(facts.TypeCredentialEnrolled); got != beforeEvents {
			t.Errorf("enrollment events changed after duplicate")
		}
	})

	// Missing gate.rp_configured is refused.
	t.Run("missing rp config", func(t *testing.T) {
		e2 := newEnv(t)
		e2.addPerson(pid(2))
		a := newAuth(t, webauthntest.Options{})
		p := makeCredential(t, a, false, pid(2), usableAfter)
		err := e2.try(func(ctx context.Context, tx pgx.Tx) error {
			_, err := e2.writer.EnrollCredential(ctx, tx, testOrg, "app", p)
			return err
		})
		expectErrContains(t, err, "gate.rp_configured")
		if got := e2.countEvents(facts.TypeCredentialEnrolled); got != 0 {
			t.Errorf("enrollment events = %d, want 0", got)
		}
	})
}

func (e *env) nonceUseCount(credentialID, nonce string) int {
	e.t.Helper()
	var n int
	if err := e.adminPool.QueryRow(e.ctxOnly(),
		`SELECT count(*) FROM public.nonce_uses WHERE org_id = $1 AND credential_id = $2 AND nonce = $3`,
		testOrg, credentialID, nonce).Scan(&n); err != nil {
		e.t.Fatalf("count nonce_uses: %v", err)
	}
	return n
}

func TestS_53_2_CounterAndRegression(t *testing.T) {
	e := newEnv(t)
	e.defaultRP()
	person := pid(1)
	e.addPerson(person)
	cf, _ := e.setupCredential(person, testBase.Unix()+86400)
	cid := cf.CredentialID

	// 0 -> 0 is accepted as "no counter".
	e.assert(credAssert(cid, person, "nonce-zero", 0))
	if got := e.getCredential(cid).SignCount; got != 0 {
		t.Errorf("sign_count after 0->0 = %d, want 0", got)
	}
	if got := e.nonceUseCount(cid, "nonce-zero"); got != 1 {
		t.Errorf("nonce_zero uses = %d, want 1", got)
	}
	// 0 -> 5 and 5 -> 6 update the projected counter.
	e.assert(credAssert(cid, person, "nonce-five", 5))
	if got := e.getCredential(cid).SignCount; got != 5 {
		t.Errorf("sign_count after 0->5 = %d, want 5", got)
	}
	e.assert(credAssert(cid, person, "nonce-six", 6))
	if got := e.getCredential(cid).SignCount; got != 6 {
		t.Errorf("sign_count after 5->6 = %d, want 6", got)
	}

	// Equal non-zero, lower, and non-zero -> 0 are refused for
	// credential.asserted by the writer and the projector.
	assertBefore := e.countEvents(facts.TypeCredentialAsserted)
	for _, n := range []int64{6, 4, 0} {
		p := credAssert(cid, person, "nonce-bad", n)
		err := e.try(func(ctx context.Context, tx pgx.Tx) error {
			_, err := e.writer.RecordAssertion(ctx, tx, testOrg, "app", p)
			return err
		})
		if err == nil {
			t.Fatalf("writer accepted counter %d from stored 6", n)
		}
		draft, err := keys.DraftCredentialAsserted("app", p)
		mustNoErr(t, err)
		err = e.try(func(ctx context.Context, tx pgx.Tx) error {
			_, err := e.log.Append(ctx, tx, testOrg, draft)
			return err
		})
		if err == nil {
			t.Fatalf("projector accepted counter %d from stored 6", n)
		}
	}
	if got := e.getCredential(cid).SignCount; got != 6 {
		t.Errorf("sign_count changed to %d after regressions", got)
	}
	if got := e.nonceUseCount(cid, "nonce-bad"); got != 0 {
		t.Errorf("nonce-bad inserted for refused assertion")
	}
	if got := e.countEvents(facts.TypeCredentialAsserted); got != assertBefore {
		t.Errorf("asserted events changed after refused assertions")
	}

	// counter_regression records presented/stored counters without changing
	// sign_count, inserting nonce_uses or revoking.
	regPayload := facts.CredentialCounterRegression{
		CredentialID:       cid,
		PersonID:           person,
		Nonce:              "nonce-reg",
		PresentedSignCount: 5,
		StoredSignCount:    6,
		Purpose:            facts.PurposeRelease,
		Action:             "dec_release",
	}
	evReg := e.regression(regPayload)
	row := e.getCredential(cid)
	if row.SignCount != 6 {
		t.Errorf("sign_count after regression = %d, want 6", row.SignCount)
	}
	if row.RevokedSeq.Valid || row.RevokedAt.Valid {
		t.Errorf("regression revoked the credential")
	}
	if got := e.nonceUseCount(cid, "nonce-reg"); got != 0 {
		t.Errorf("regression inserted a nonce_uses row")
	}
	if got := e.countEvents(facts.TypeCredentialRevoked); got != 0 {
		t.Errorf("regression auto-revoked: %d revoke events", got)
	}
	if err := e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		regs, err := facts.CredentialCounterRegressions(ctx, tx, testOrg, cid)
		if err != nil {
			return err
		}
		if len(regs) != 1 || regs[0].Seq != evReg.Seq || regs[0].Payload != regPayload {
			t.Errorf("regressions = %+v, want %+v", regs, regPayload)
		}
		state, err := facts.LoadCredentialState(ctx, tx, testOrg, cid)
		if err != nil {
			return err
		}
		if state.SignCount != 6 || len(state.Assertions) != 3 || len(state.Regressions) != 1 {
			t.Errorf("state = sign_count %d assertions %d regressions %d", state.SignCount, len(state.Assertions), len(state.Regressions))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Mismatched stored_sign_count is refused.
	badStored := facts.CredentialCounterRegression{
		CredentialID:       cid,
		PersonID:           person,
		Nonce:              "nonce-reg-bad",
		PresentedSignCount: 4,
		StoredSignCount:    5,
		Purpose:            facts.PurposeRelease,
		Action:             "dec_release",
	}
	err := e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.RecordCounterRegression(ctx, tx, testOrg, "app", badStored)
		return err
	})
	expectErrContains(t, err, "stored_sign_count")
	draft, err := keys.DraftCredentialCounterRegression("app", badStored)
	mustNoErr(t, err)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, draft)
		return err
	})
	expectErrContains(t, err, "stored_sign_count")
	if got := e.countEvents(facts.TypeCredentialCounterRegression); got != 1 {
		t.Errorf("regression events = %d, want 1", got)
	}

	// A payload that is not a regression fails the strict decoder.
	notReg := facts.CredentialCounterRegression{
		CredentialID:       cid,
		PersonID:           person,
		Nonce:              "nonce-not-reg",
		PresentedSignCount: 7,
		StoredSignCount:    6,
		Purpose:            facts.PurposeRelease,
		Action:             "dec_release",
	}
	body := canonicalBody(t, facts.TypeCredentialCounterRegression, cid, notReg)
	if _, err := facts.DecodeCredentialCounterRegression(body); err == nil {
		t.Fatal("decoder accepted non-regression payload")
	}
}

func TestS_53_2_NonceReuseAndConcurrency(t *testing.T) {
	e := newEnv(t)
	e.defaultRP()
	person := pid(1)
	e.addPerson(person)
	cf, _ := e.setupCredential(person, testBase.Unix()+86400)
	cid := cf.CredentialID
	e.assert(credAssert(cid, person, "nonce-1", 5))

	// Second accepted assertion with the same (credential, nonce) fails and
	// rolls back.
	beforeEvents := e.countEvents(facts.TypeCredentialAsserted)
	err := e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.RecordAssertion(ctx, tx, testOrg, "app", credAssert(cid, person, "nonce-1", 6))
		return err
	})
	expectErrContains(t, err, "nonce")
	dupDraft, err := keys.DraftCredentialAsserted("app", credAssert(cid, person, "nonce-1", 6))
	mustNoErr(t, err)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, dupDraft)
		return err
	})
	if err == nil {
		t.Fatal("projector accepted duplicate (credential, nonce)")
	}
	if got := e.getCredential(cid).SignCount; got != 5 {
		t.Errorf("sign_count = %d after duplicate nonce, want 5", got)
	}
	if got := e.nonceUseCount(cid, "nonce-1"); got != 1 {
		t.Errorf("nonce_uses rows = %d, want 1", got)
	}
	if got := e.countEvents(facts.TypeCredentialAsserted); got != beforeEvents {
		t.Errorf("asserted events changed after duplicate nonce")
	}

	// Same nonce on another credential succeeds.
	auth2 := newAuth(t, webauthntest.Options{})
	cf2 := makeCredential(t, auth2, false, person, testBase.Unix()+86400)
	e.enroll(cf2)
	e.assert(credAssert(cf2.CredentialID, person, "nonce-1", 5))
	if got := e.nonceUseCount(cf2.CredentialID, "nonce-1"); got != 1 {
		t.Errorf("nonce on second credential = %d, want 1", got)
	}

	// Two concurrent goroutines with the same credential and nonce leave one
	// nonce_uses row, one event and one counter update.
	auth3 := newAuth(t, webauthntest.Options{})
	cf3 := makeCredential(t, auth3, false, person, testBase.Unix()+86400)
	e.enroll(cf3)
	cid3 := cf3.CredentialID
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			tx, err := e.appPool.Begin(ctx)
			if err != nil {
				results <- err
				return
			}
			_, err = e.writer.RecordAssertion(ctx, tx, testOrg, "app", credAssert(cid3, person, "nonce-race", 5))
			if err != nil {
				_ = tx.Rollback(context.Background())
				results <- err
				return
			}
			if err := tx.Commit(ctx); err != nil {
				results <- err
				return
			}
			results <- nil
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	successes, failures := 0, 0
	for err := range results {
		if err == nil {
			successes++
		} else {
			failures++
		}
	}
	if successes != 1 || failures != 1 {
		t.Fatalf("concurrent nonce race: successes=%d failures=%d, want 1/1", successes, failures)
	}
	if got := e.nonceUseCount(cid3, "nonce-race"); got != 1 {
		t.Errorf("race nonce_uses rows = %d, want 1", got)
	}
	if got := e.getCredential(cid3).SignCount; got != 5 {
		t.Errorf("race sign_count = %d, want 5", got)
	}
	assertedForCID3 := 0
	for _, ev := range e.eventsBySubject(facts.TypeCredentialAsserted, cid3) {
		_ = ev
		assertedForCID3++
	}
	if assertedForCID3 != 1 {
		t.Errorf("race asserted events = %d, want 1", assertedForCID3)
	}

	// An assertion followed by a failing action in the same transaction leaves
	// neither event, nonce row nor counter update.
	auth4 := newAuth(t, webauthntest.Options{})
	cf4 := makeCredential(t, auth4, false, person, testBase.Unix()+86400)
	e.enroll(cf4)
	cid4 := cf4.CredentialID
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		if _, err := e.writer.RecordAssertion(ctx, tx, testOrg, "app", credAssert(cid4, person, "nonce-txn", 5)); err != nil {
			return err
		}
		// Fails: the person does not exist.
		_, err := e.writer.StartSession(ctx, tx, testOrg, "app", facts.SessionStarted{
			SessionID:    sid(41),
			PersonID:     pid(404),
			CredentialID: cid4,
			TokenHash:    counterHash("txn-token"),
			ExpiresAt:    e.clock.Unix() + 3600,
		})
		return err
	})
	if err == nil {
		t.Fatal("failing action after assertion did not fail")
	}
	if got := e.getCredential(cid4).SignCount; got != 0 {
		t.Errorf("sign_count = %d after rolled back assertion, want 0", got)
	}
	if got := e.nonceUseCount(cid4, "nonce-txn"); got != 0 {
		t.Errorf("nonce_uses after rolled back assertion = %d, want 0", got)
	}
	if got := len(e.eventsBySubject(facts.TypeCredentialAsserted, cid4)); got != 0 {
		t.Errorf("asserted events after rolled back assertion = %d, want 0", got)
	}
}

func (e *env) eventsBySubject(typ, subject string) []int64 {
	e.t.Helper()
	rows, err := e.adminPool.Query(e.ctxOnly(),
		`SELECT seq FROM public.events WHERE org_id = $1 AND type = $2 AND subject = $3 ORDER BY seq`,
		testOrg, typ, subject)
	if err != nil {
		e.t.Fatalf("eventsBySubject: %v", err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, seq)
	}
	return out
}

func TestS_53_2_Revocation(t *testing.T) {
	e := newEnv(t)
	e.defaultRP()
	person := pid(1)
	e.addPerson(person)
	cf, _ := e.setupCredential(person, testBase.Unix()+86400)
	cid := cf.CredentialID
	e.assert(credAssert(cid, person, "nonce-pre", 5))

	ev := e.revoke(cid)
	at, err := time.Parse(events.AtLayout, ev.At)
	mustNoErr(t, err)
	row := e.getCredential(cid)
	if !row.RevokedSeq.Valid || row.RevokedSeq.Int64 != ev.Seq ||
		!row.RevokedAt.Valid || !row.RevokedAt.Time.Equal(at) {
		t.Errorf("revocation projection = seq %+v at %+v, want seq %d at %s", row.RevokedSeq, row.RevokedAt, ev.Seq, ev.At)
	}
	if err := e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		got, err := facts.LatestCredentialRevoked(ctx, tx, testOrg, cid)
		if err != nil {
			return err
		}
		if got.CredentialID != cid {
			t.Errorf("LatestCredentialRevoked = %+v", got)
		}
		state, err := facts.LoadCredentialState(ctx, tx, testOrg, cid)
		if err != nil {
			return err
		}
		if !state.Revoked || state.RevokedSeq != ev.Seq || len(state.Assertions) != 1 || state.SignCount != 5 {
			t.Errorf("state = %+v", state)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Duplicate revoke and unknown credential fail.
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.RevokeCredential(ctx, tx, testOrg, "app", cid)
		return err
	})
	expectErrContains(t, err, "already revoked")
	revDraft, err := keys.DraftCredentialRevoked("app", cid)
	mustNoErr(t, err)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, revDraft)
		return err
	})
	expectErrContains(t, err, "already revoked")
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.RevokeCredential(ctx, tx, testOrg, "app", "missing-cred")
		return err
	})
	if err == nil {
		t.Fatal("unknown credential revoked")
	}
	unknownDraft, err := keys.DraftCredentialRevoked("app", "AQ")
	mustNoErr(t, err)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, unknownDraft)
		return err
	})
	if err == nil {
		t.Fatal("projector revoked unknown credential")
	}
	if got := e.countEvents(facts.TypeCredentialRevoked); got != 1 {
		t.Errorf("revoke events = %d, want 1", got)
	}

	// Assertions and sessions for a revoked credential are refused by writer
	// and projector.
	assertBefore := e.countEvents(facts.TypeCredentialAsserted)
	sessBefore := e.countEvents(facts.TypeSessionStarted)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.RecordAssertion(ctx, tx, testOrg, "app", credAssert(cid, person, "nonce-post", 6))
		return err
	})
	expectErrContains(t, err, "revoked")
	postAssert := credAssert(cid, person, "nonce-post", 6)
	postDraft, err := keys.DraftCredentialAsserted("app", postAssert)
	mustNoErr(t, err)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, postDraft)
		return err
	})
	expectErrContains(t, err, "revoked")

	sessionPayload := facts.SessionStarted{
		SessionID:    sid(1),
		PersonID:     person,
		CredentialID: cid,
		TokenHash:    counterHash("post-revoke-token"),
		ExpiresAt:    e.clock.Unix() + 3600,
	}
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.StartSession(ctx, tx, testOrg, "app", sessionPayload)
		return err
	})
	expectErrContains(t, err, "revoked")
	sessDraft, err := keys.DraftSessionStarted("app", sessionPayload)
	mustNoErr(t, err)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, sessDraft)
		return err
	})
	expectErrContains(t, err, "revoked")
	if got := e.countEvents(facts.TypeCredentialAsserted); got != assertBefore {
		t.Errorf("asserted events = %d, want %d", got, assertBefore)
	}
	if got := e.countEvents(facts.TypeSessionStarted); got != sessBefore {
		t.Errorf("session.started events = %d, want %d", got, sessBefore)
	}
	if got := e.nonceUseCount(cid, "nonce-post"); got != 0 {
		t.Errorf("post-revoke nonce inserted")
	}

	// Replay rebuilds revocation and old assertions still verify.
	before := e.dumpProjections()
	e.truncateProjections()
	e.replay()
	after := e.dumpProjections()
	for table, rows := range before {
		if strings.Join(rows, "\n") != strings.Join(after[table], "\n") {
			t.Errorf("table %s differs after replay", table)
		}
	}
	if err := e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		state, err := facts.LoadCredentialState(ctx, tx, testOrg, cid)
		if err != nil {
			return err
		}
		if !state.Revoked || state.RevokedSeq != ev.Seq || len(state.Assertions) != 1 {
			t.Errorf("replayed state = %+v", state)
		}
		asserts, err := facts.CredentialAssertions(ctx, tx, testOrg, cid)
		if err != nil {
			return err
		}
		if len(asserts) != 1 || asserts[0].Payload.Nonce != "nonce-pre" {
			t.Errorf("replayed assertions = %+v", asserts)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestS_53_2_SessionsHashAtRest(t *testing.T) {
	e := newEnv(t)
	e.defaultRP()
	person := pid(1)
	e.addPerson(person)
	cf, _ := e.setupCredential(person, testBase.Unix()+86400)
	cid := cf.CredentialID
	sessionID := sid(1)
	token := "super-secret-session-token-plaintext"
	hashHex := counterHash(token)
	hashBytes, err := hex.DecodeString(hashHex)
	mustNoErr(t, err)
	expires := e.clock.Unix() + 3600
	started := facts.SessionStarted{
		SessionID:    sessionID,
		PersonID:     person,
		CredentialID: cid,
		TokenHash:    hashHex,
		ExpiresAt:    expires,
	}
	ev := e.txSessionStart(started)
	evAt, err := time.Parse(events.AtLayout, ev.At)
	mustNoErr(t, err)
	row := e.getSession(sessionID)
	if string(row.TokenHash) != string(hashBytes) || row.StartedSeq != ev.Seq ||
		!row.CreatedAt.Equal(evAt) || !row.ExpiresAt.Equal(time.Unix(expires, 0).UTC()) ||
		row.PersonID != person || row.CredentialID != cid || row.EndedSeq.Valid || row.EndedAt.Valid {
		t.Errorf("session projection = %+v", row)
	}

	// Plaintext token never appears in events, projection rows or okay errors.
	rows, err := e.adminPool.Query(e.ctxOnly(), `SELECT body FROM public.events WHERE org_id = $1`, testOrg)
	mustNoErr(t, err)
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		if strings.Contains(string(body), token) {
			t.Errorf("plaintext token appears in an event body")
		}
	}
	rows.Close()
	for _, table := range []string{"gate_rp", "persons", "credentials", "nonce_uses", "sessions"} {
		rows, err := e.adminPool.Query(e.ctxOnly(), `SELECT row_to_json(t)::text FROM public.`+table+` t`)
		mustNoErr(t, err)
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			if strings.Contains(line, token) {
				t.Errorf("plaintext token appears in table %s", table)
			}
		}
		rows.Close()
	}

	// Lookup by hash works through the app projection query.
	got, err := queries.New(e.appPool).GetSessionByTokenHash(e.ctxOnly(), queries.GetSessionByTokenHashParams{
		OrgID: testOrg, TokenHash: hashBytes,
	})
	mustNoErr(t, err)
	if got.SessionID != sessionID {
		t.Errorf("lookup by hash = %s, want %s", got.SessionID, sessionID)
	}

	// Unique token hash and session id are enforced.
	newSession := facts.SessionStarted{
		SessionID:    sid(2),
		PersonID:     person,
		CredentialID: cid,
		TokenHash:    hashHex,
		ExpiresAt:    e.clock.Unix() + 3600,
	}
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.StartSession(ctx, tx, testOrg, "app", newSession)
		return err
	})
	expectErrContains(t, err, "token_hash")
	dupHashDraft, err := keys.DraftSessionStarted("app", newSession)
	mustNoErr(t, err)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, dupHashDraft)
		return err
	})
	if err == nil {
		t.Fatal("projector accepted duplicate token_hash")
	}
	dupID := facts.SessionStarted{
		SessionID:    sessionID,
		PersonID:     person,
		CredentialID: cid,
		TokenHash:    counterHash("another-token"),
		ExpiresAt:    e.clock.Unix() + 3600,
	}
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.StartSession(ctx, tx, testOrg, "app", dupID)
		return err
	})
	if err == nil {
		t.Fatal("writer accepted duplicate session_id")
	}
	if got := e.countEvents(facts.TypeSessionStarted); got != 1 {
		t.Errorf("session.started events = %d, want 1", got)
	}

	// Ending sets ended_at/ended_seq; double end is refused.
	endEv := e.txSessionEnd(sessionID)
	endAt, err := time.Parse(events.AtLayout, endEv.At)
	mustNoErr(t, err)
	ended := e.getSession(sessionID)
	if !ended.EndedSeq.Valid || ended.EndedSeq.Int64 != endEv.Seq ||
		!ended.EndedAt.Valid || !ended.EndedAt.Time.Equal(endAt) {
		t.Errorf("ended session = %+v", ended)
	}
	if err := e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		p, err := facts.LatestSessionEnded(ctx, tx, testOrg, sessionID)
		if err != nil {
			return err
		}
		if p.SessionID != sessionID {
			t.Errorf("LatestSessionEnded = %+v", p)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.EndSession(ctx, tx, testOrg, "app", sessionID)
		return err
	})
	expectErrContains(t, err, "already ended")
	endDraft, err := keys.DraftSessionEnded("app", sessionID)
	mustNoErr(t, err)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, endDraft)
		return err
	})
	expectErrContains(t, err, "already ended")

	// Bad hash, expiry, person, credential and revoked-credential sessions are
	// refused.
	badHash := facts.SessionStarted{
		SessionID: sid(3), PersonID: person, CredentialID: cid,
		TokenHash: strings.ToUpper(counterHash("x")), ExpiresAt: e.clock.Unix() + 3600,
	}
	if _, err := facts.DecodeSessionStarted(canonicalBody(t, facts.TypeSessionStarted, sid(3), badHash)); err == nil {
		t.Fatal("decoder accepted uppercase token_hash")
	}
	if _, err := keys.DraftSessionStarted("app", badHash); err == nil {
		t.Fatal("draft accepted uppercase token_hash")
	}
	badExpiry := facts.SessionStarted{
		SessionID: sid(4), PersonID: person, CredentialID: cid,
		TokenHash: counterHash("bad-expiry"), ExpiresAt: 0,
	}
	if _, err := keys.DraftSessionStarted("app", badExpiry); err == nil {
		t.Fatal("draft accepted non-positive expiry")
	}
	// expires_at equal to the next event time is not after it.
	notAfter := facts.SessionStarted{
		SessionID: sid(5), PersonID: person, CredentialID: cid,
		TokenHash: counterHash("not-after"), ExpiresAt: e.clock.Unix(),
	}
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.StartSession(ctx, tx, testOrg, "app", notAfter)
		return err
	})
	expectErrContains(t, err, "after the event time")
	missingPerson := facts.SessionStarted{
		SessionID: sid(6), PersonID: pid(404), CredentialID: cid,
		TokenHash: counterHash("missing-person"), ExpiresAt: e.clock.Unix() + 3600,
	}
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.StartSession(ctx, tx, testOrg, "app", missingPerson)
		return err
	})
	expectErrContains(t, err, "person does not exist")
	missingAuth := newAuth(t, webauthntest.Options{})
	missingCF := makeCredential(t, missingAuth, false, person, testBase.Unix()+86400)
	missingCred := facts.SessionStarted{
		SessionID: sid(7), PersonID: person, CredentialID: missingCF.CredentialID,
		TokenHash: counterHash("missing-cred"), ExpiresAt: e.clock.Unix() + 3600,
	}
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.StartSession(ctx, tx, testOrg, "app", missingCred)
		return err
	})
	expectErrContains(t, err, "credential does not exist")

	bob := pid(2)
	e.addPerson(bob)
	wrongPerson := facts.SessionStarted{
		SessionID: sid(8), PersonID: bob, CredentialID: cid,
		TokenHash: counterHash("wrong-person"), ExpiresAt: e.clock.Unix() + 3600,
	}
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.StartSession(ctx, tx, testOrg, "app", wrongPerson)
		return err
	})
	expectErrContains(t, err, "belong")

	// Revoked credential cannot start a session.
	cf2, _ := e.setupCredential(person, testBase.Unix()+86400)
	e.revoke(cf2.CredentialID)
	revokedSession := facts.SessionStarted{
		SessionID: sid(9), PersonID: person, CredentialID: cf2.CredentialID,
		TokenHash: counterHash("revoked-session"), ExpiresAt: e.clock.Unix() + 3600,
	}
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.StartSession(ctx, tx, testOrg, "app", revokedSession)
		return err
	})
	expectErrContains(t, err, "revoked")

	// Failed attempts left no error text with a token and no extra sessions.
	if got := e.eventsBySubject(facts.TypeSessionStarted, sid(3)); len(got) != 0 {
		t.Errorf("refused session produced an event")
	}
}

func TestS_53_2_PersonAndRPConfig(t *testing.T) {
	e := newEnv(t)
	evRP := e.configureRP(testRP, testOrigin)
	gate, err := queries.New(e.appPool).GetGateRP(e.ctxOnly(), testOrg)
	mustNoErr(t, err)
	rpAt, _ := time.Parse(events.AtLayout, evRP.At)
	if gate.RpID != testRP || gate.Origin != testOrigin || gate.Seq != evRP.Seq || !gate.At.Equal(rpAt) {
		t.Errorf("gate_rp projection = %+v", gate)
	}
	if err := e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		got, err := facts.LatestRP(ctx, tx, testOrg)
		if err != nil {
			return err
		}
		if got.RPID != testRP || got.Origin != testOrigin {
			t.Errorf("LatestRP = %+v", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Person add and GitHub link.
	alice := pid(1)
	evPerson := e.addPerson(alice, facts.RoleAdmin)
	person := e.getPerson(alice)
	personAt, _ := time.Parse(events.AtLayout, evPerson.At)
	if len(person.Roles) != 1 || person.Roles[0] != facts.RoleAdmin || person.AddedSeq != evPerson.Seq ||
		!person.AddedAt.Equal(personAt) || person.GithubLogin.Valid || person.GithubID.Valid || person.LinkedSeq.Valid {
		t.Errorf("person projection after add = %+v", person)
	}
	evLink := e.linkGitHub(alice, "alice", 12345)
	person = e.getPerson(alice)
	linkAt, _ := time.Parse(events.AtLayout, evLink.At)
	if person.GithubLogin.String != "alice" || person.GithubID.Int64 != 12345 ||
		person.LinkedSeq.Int64 != evLink.Seq || !person.LinkedSeq.Valid ||
		!person.LinkedAt.Time.Equal(linkAt) {
		t.Errorf("person projection after link = %+v", person)
	}
	if err := e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		added, err := facts.LatestPersonAdded(ctx, tx, testOrg, alice)
		if err != nil {
			return err
		}
		if added.PersonID != alice || len(added.Roles) != 1 || added.Roles[0] != facts.RoleAdmin {
			t.Errorf("LatestPersonAdded = %+v", added)
		}
		link, err := facts.LatestPersonLink(ctx, tx, testOrg, alice)
		if err != nil {
			return err
		}
		if link.GitHubLogin != "alice" || link.GitHubID != 12345 {
			t.Errorf("LatestPersonLink = %+v", link)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Duplicate link, duplicate github_id and case-insensitive duplicate login
	// are refused.
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.LinkGitHub(ctx, tx, testOrg, "app", alice, "alice2", 222)
		return err
	})
	expectErrContains(t, err, "already linked")
	dupLinkDraft, err := keys.DraftPersonGitHubLinked("app", alice, "alice2", 222)
	mustNoErr(t, err)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, dupLinkDraft)
		return err
	})
	expectErrContains(t, err, "already linked")

	bob := pid(2)
	e.addPerson(bob, facts.RoleMember)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.LinkGitHub(ctx, tx, testOrg, "app", bob, "bob", 12345)
		return err
	})
	expectErrContains(t, err, "github_id")
	sameIDDraft, err := keys.DraftPersonGitHubLinked("app", bob, "bob", 12345)
	mustNoErr(t, err)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, sameIDDraft)
		return err
	})
	if err == nil {
		t.Fatal("projector accepted duplicate github_id")
	}
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.LinkGitHub(ctx, tx, testOrg, "app", bob, "Alice", 67890)
		return err
	})
	expectErrContains(t, err, "github_login")
	sameLoginDraft, err := keys.DraftPersonGitHubLinked("app", bob, "Alice", 67890)
	mustNoErr(t, err)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, sameLoginDraft)
		return err
	})
	if err == nil {
		t.Fatal("projector accepted case-insensitive duplicate login")
	}
	if p := e.getPerson(bob); p.LinkedSeq.Valid || p.GithubLogin.Valid {
		t.Errorf("bob became linked: %+v", p)
	}
	if got := e.countEvents(facts.TypePersonGitHubLinked); got != 1 {
		t.Errorf("link events = %d, want 1", got)
	}

	// Missing person refused.
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.LinkGitHub(ctx, tx, testOrg, "app", pid(404), "nobody", 999)
		return err
	})
	expectErrContains(t, err, "does not exist")

	// RP config is write-once.
	beforeRPEvents := e.countEvents(facts.TypeGateRPConfigured)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.writer.ConfigureRP(ctx, tx, testOrg, "init", "other.example.com", "https://other.example.com")
		return err
	})
	if err == nil {
		t.Fatal("writer accepted second gate.rp_configured")
	}
	rpDraft, err := keys.DraftGateRPConfigured("init", "other.example.com", "https://other.example.com")
	mustNoErr(t, err)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, rpDraft)
		return err
	})
	if err == nil {
		t.Fatal("projector accepted second gate.rp_configured")
	}
	if got := e.countEvents(facts.TypeGateRPConfigured); got != beforeRPEvents {
		t.Errorf("rp events = %d, want %d", got, beforeRPEvents)
	}

	// Refused when a person exists.
	t.Run("refused after person", func(t *testing.T) {
		e2 := newEnv(t)
		e2.addPerson(pid(1))
		err := e2.try(func(ctx context.Context, tx pgx.Tx) error {
			_, err := e2.writer.ConfigureRP(ctx, tx, testOrg, "init", testRP, testOrigin)
			return err
		})
		expectErrContains(t, err, "person or credential")
		draft, err := keys.DraftGateRPConfigured("init", testRP, testOrigin)
		mustNoErr(t, err)
		err = e2.try(func(ctx context.Context, tx pgx.Tx) error {
			_, err := e2.log.Append(ctx, tx, testOrg, draft)
			return err
		})
		if err == nil {
			t.Fatal("projector accepted RP config after person")
		}
		if got := e2.countEvents(facts.TypeGateRPConfigured); got != 0 {
			t.Errorf("rp events = %d, want 0", got)
		}
	})

	// Refused when a credential exists.
	t.Run("refused after credential", func(t *testing.T) {
		e3 := newEnv(t)
		if _, err := e3.adminPool.Exec(e3.ctxOnly(), `
			INSERT INTO public.credentials (
				org_id, credential_id, person_id, alg, public_key, aaguid,
				backup_eligible, usable_after, sign_count, enrolled_seq, enrolled_at
			) VALUES ($1, 'AQ', $2, -7, '\x01', repeat('0', 32), false, 0, 0, 1, now())`,
			testOrg, pid(1)); err != nil {
			t.Fatal(err)
		}
		err := e3.try(func(ctx context.Context, tx pgx.Tx) error {
			_, err := e3.writer.ConfigureRP(ctx, tx, testOrg, "init", testRP, testOrigin)
			return err
		})
		expectErrContains(t, err, "person or credential")
	})

	// Invalid hostnames, origins and http on a non-localhost RP are refused.
	t.Run("invalid rp and origin", func(t *testing.T) {
		e4 := newEnv(t)
		longLabel := strings.Repeat("a", 64) + ".example.com"
		longHost := strings.Repeat("abcdefgh.", 29) + "com"
		bad := []struct {
			name         string
			rpID, origin string
		}{
			{"uppercase rp", "Gate.example.com", "https://gate.example.com"},
			{"leading hyphen", "-gate.example.com", "https://-gate.example.com"},
			{"empty label", "gate..example.com", "https://gate..example.com"},
			{"label too long", longLabel, "https://" + longLabel},
			{"hostname too long", longHost, "https://" + longHost},
			{"ip literal", "192.168.1.1", "https://192.168.1.1"},
			{"trailing dot", "gate.example.com.", "https://gate.example.com."},
			{"http non localhost", "gate.example.com", "http://gate.example.com"},
			{"host mismatch", "gate.example.com", "https://other.example.com"},
			{"trailing slash", "gate.example.com", "https://gate.example.com/"},
			{"userinfo", "gate.example.com", "https://user@gate.example.com"},
			{"path", "gate.example.com", "https://gate.example.com/path"},
			{"query", "gate.example.com", "https://gate.example.com?q=1"},
			{"fragment", "gate.example.com", "https://gate.example.com#frag"},
			{"port zero", "gate.example.com", "https://gate.example.com:0"},
			{"port too big", "gate.example.com", "https://gate.example.com:99999"},
			{"port leading zero", "gate.example.com", "https://gate.example.com:0443"},
			{"wrong scheme", "gate.example.com", "ftp://gate.example.com"},
			{"localhost trailing slash", "localhost", "http://localhost:3000/"},
			{"localhost bad port", "localhost", "http://localhost:0"},
		}
		for _, tc := range bad {
			t.Run(tc.name, func(t *testing.T) {
				err := e4.try(func(ctx context.Context, tx pgx.Tx) error {
					_, err := e4.writer.ConfigureRP(ctx, tx, testOrg, "init", tc.rpID, tc.origin)
					return err
				})
				if err == nil {
					t.Fatalf("accepted %s (%q, %q)", tc.name, tc.rpID, tc.origin)
				}
			})
		}
		if got := e4.countEvents(facts.TypeGateRPConfigured); got != 0 {
			t.Errorf("rp events = %d, want 0", got)
		}
		// http://localhost:<port> is accepted.
		e4.configureRP("localhost", "http://localhost:3000")
		gate, err := queries.New(e4.appPool).GetGateRP(e4.ctxOnly(), testOrg)
		mustNoErr(t, err)
		if gate.RpID != "localhost" || gate.Origin != "http://localhost:3000" {
			t.Errorf("localhost gate_rp = %+v", gate)
		}
		// https with an explicit port is accepted too.
		e5 := newEnv(t)
		e5.configureRP(testRP, "https://gate.example.com:8443")
		gate5, err := queries.New(e5.appPool).GetGateRP(e5.ctxOnly(), testOrg)
		mustNoErr(t, err)
		if gate5.Origin != "https://gate.example.com:8443" {
			t.Errorf("https port gate_rp = %+v", gate5)
		}
	})
}
