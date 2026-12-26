package enroll_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_235_8_EnrollSeparatesOrgsAndRefusesCrossOrgCredential(t *testing.T) {
	w := newEnrollWorld(t)
	res := w.bootstrap()
	if _, err := w.linkPerson(res.InviteURL, "alice"); err != nil {
		t.Fatalf("link acme person: %v", err)
	}
	authA := newAuthenticator(t, false)
	regA, err := w.registerKey(res.InviteURL, authA)
	if err != nil {
		t.Fatalf("register acme bootstrap key: %v", err)
	}
	acmeCredID := regA.Credential.CredentialId
	acmeCredBytes, err := base64.RawURLEncoding.DecodeString(acmeCredID)
	if err != nil || len(acmeCredBytes) == 0 {
		t.Fatalf("decode acme credential id %q: %v", acmeCredID, err)
	}

	// Second org in the same database: bootstrap counts and events are
	// org-scoped even though acme already has people, invites and credentials.
	betaBoot, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
		Org: "beta", Actor: "init", GitHubLogin: "bob",
		RPID: w.rpID, Origin: w.origin, Now: w.clock.Now, InviteTTL: 15 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Bootstrap beta: %v", err)
	}
	betaPerson, err := w.linkPerson(betaBoot.InviteURL, "bob")
	if err != nil {
		t.Fatalf("link beta person: %v", err)
	}
	if betaPerson.PersonId == regA.Person.PersonId {
		t.Errorf("beta person id equals acme person id")
	}

	// A valid registration for beta that reuses acme's credential id must be
	// refused; otherwise one org could disturb the other's sign-in credential.
	dupAuth, err := webauthntest.New(webauthntest.Options{
		CredentialID: acmeCredBytes, UV: true, UP: true, CounterStep: 1,
	})
	if err != nil {
		t.Fatalf("webauthntest.New fixed id: %v", err)
	}
	if _, err := w.registerKey(betaBoot.InviteURL, dupAuth); !errors.Is(err, enroll.ErrConflict) {
		t.Fatalf("cross-org duplicate credential enroll = %v, want ErrConflict", err)
	}
	var betaHasDup int
	if err := w.admin.QueryRow(w.ctx, `
		SELECT count(*) FROM public.credentials WHERE org_id='beta' AND credential_id=$1`, acmeCredID).Scan(&betaHasDup); err != nil {
		t.Fatal(err)
	}
	if betaHasDup != 0 {
		t.Errorf("beta credential row for acme credential id = %d, want 0", betaHasDup)
	}
	var acmeCredCount int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.credentials WHERE org_id='acme'`).Scan(&acmeCredCount); err != nil {
		t.Fatal(err)
	}
	if acmeCredCount != 1 {
		t.Errorf("acme credentials = %d, want 1", acmeCredCount)
	}

	// Beta can still enroll its own distinct credential using the same invite.
	authB := newAuthenticator(t, false)
	regB, err := w.registerKey(betaBoot.InviteURL, authB)
	if err != nil {
		t.Fatalf("register beta key: %v", err)
	}
	if regB.Person.PersonId != betaPerson.PersonId || regB.Credential.CredentialId == acmeCredID {
		t.Errorf("beta registration = %+v, want distinct credential for beta person", regB)
	}
	var betaCredCount int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.credentials WHERE org_id='beta'`).Scan(&betaCredCount); err != nil {
		t.Fatal(err)
	}
	if betaCredCount != 1 {
		t.Errorf("beta credentials = %d, want 1", betaCredCount)
	}
	var acmeCreds, betaCreds int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.credentials WHERE credential_id=$1`, acmeCredID).Scan(&acmeCreds); err != nil {
		t.Fatal(err)
	}
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.credentials WHERE credential_id=$1`, regB.Credential.CredentialId).Scan(&betaCreds); err != nil {
		t.Fatal(err)
	}
	if acmeCreds != 1 || betaCreds != 1 {
		t.Errorf("credential ownership counts acme=%d beta=%d, want 1/1", acmeCreds, betaCreds)
	}

}

func s235FinishInput(t *testing.T, w *enrollWorld, token string, redeem apigen.EnrollRedeemResponse, challenge, userHandle []byte, auth *webauthntest.Authenticator) enroll.RegisterInput {
	t.Helper()
	reg, err := auth.MakeCredential(redeem.Options.RpId, w.origin, challenge, userHandle)
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	return enroll.RegisterInput{
		InviteToken:       token,
		ChallengeID:       redeem.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(reg.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(reg.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(reg.AttestationObject),
	}
}

// TestS_235_8_ConcurrentCrossOrgEnrollSerializes covers the cross-org
// enrollment race: two orgs enrolling the same credential id simultaneously
// serialize on the credential-id advisory lock, so the second sees the first
// commit and is refused instead of both committing duplicate rows.
func TestS_235_8_ConcurrentCrossOrgEnrollSerializes(t *testing.T) {
	w := newEnrollWorld(t)
	acmeBoot := w.bootstrap()
	if _, err := w.linkPerson(acmeBoot.InviteURL, "alice"); err != nil {
		t.Fatalf("link acme person: %v", err)
	}
	betaBoot, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
		Org: "beta", Actor: "init", GitHubLogin: "bob",
		RPID: w.rpID, Origin: w.origin, Now: w.clock.Now, InviteTTL: 15 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Bootstrap beta: %v", err)
	}
	if _, err := w.linkPerson(betaBoot.InviteURL, "bob"); err != nil {
		t.Fatalf("link beta person: %v", err)
	}

	sharedBytes := bytes.Repeat([]byte{0x5a}, 32)
	sharedCred := base64.RawURLEncoding.EncodeToString(sharedBytes)
	authB, err := webauthntest.New(webauthntest.Options{CredentialID: sharedBytes, UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, redeemA, _, _ := w.redeemInvite(t, acmeBoot.InviteURL)
	tokenB, redeemB, chalB, handleB := w.redeemInvite(t, betaBoot.InviteURL)
	inputB := s235FinishInput(t, w, tokenB, redeemB, chalB, handleB, authB)

	// Hold the same advisory lock and commit acme's credential row in that
	// transaction, acting as an acme enrollment that has not committed yet.
	lockTx, err := w.admin.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lockTx.Rollback(w.ctx) }()
	if _, err := lockTx.Exec(w.ctx, `SELECT pg_advisory_xact_lock(hashtextextended('mc_enroll_credential:' || $1, 0))`, sharedCred); err != nil {
		t.Fatalf("hold credential lock: %v", err)
	}
	if _, err := lockTx.Exec(w.ctx, `
		INSERT INTO public.credentials (
			org_id, credential_id, person_id, alg, public_key, aaguid,
			backup_eligible, usable_after, sign_count, enrolled_seq, enrolled_at
		) VALUES ('acme', $1, $2, -7, $3, $4, false, 0, 0, 1, $5)`,
		sharedCred, redeemA.Person.PersonId, []byte("acme-public-key"),
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", w.clock.Now()); err != nil {
		t.Fatalf("insert concurrent acme credential: %v", err)
	}

	type finishResult struct {
		resp apigen.EnrollRegisterResponse
		err  error
	}
	done := make(chan finishResult, 1)
	go func() {
		resp, err := w.svc.FinishEnroll(w.ctx, inputB)
		done <- finishResult{resp: resp, err: err}
	}()

	// Wait until beta's write transaction is visibly blocked on the advisory
	// lock. Without the lock it would commit its row before this point.
	deadline := time.Now().Add(10 * time.Second)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case res := <-done:
			t.Fatalf("beta FinishEnroll completed while concurrent acme credential lock was held: resp=%+v err=%v", res.resp, res.err)
		default:
		}
		var waiting int
		if err := w.admin.QueryRow(w.ctx, `
			SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database()
			  AND wait_event_type = 'Lock' AND wait_event = 'advisory'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for beta FinishEnroll to block on the credential advisory lock")
		}
		<-ticker.C
	}
	if err := lockTx.Commit(w.ctx); err != nil {
		t.Fatalf("commit acme credential: %v", err)
	}

	select {
	case res := <-done:
		if !errors.Is(res.err, enroll.ErrConflict) {
			t.Fatalf("beta FinishEnroll after acme commit err = %v, want ErrConflict", res.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("beta FinishEnroll did not finish after the credential lock was released")
	}
	var acmeRows, betaRows int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.credentials WHERE org_id='acme' AND credential_id=$1`, sharedCred).Scan(&acmeRows); err != nil {
		t.Fatal(err)
	}
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.credentials WHERE org_id='beta' AND credential_id=$1`, sharedCred).Scan(&betaRows); err != nil {
		t.Fatal(err)
	}
	if acmeRows != 1 || betaRows != 0 {
		t.Errorf("credential rows after race acme=%d beta=%d, want 1/0", acmeRows, betaRows)
	}
}
