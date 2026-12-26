package enroll_test

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"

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
