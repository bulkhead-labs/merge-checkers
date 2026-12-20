package enroll_test

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func intPtr(v int) *int       { return &v }
func u32Ptr(v uint32) *uint32 { return &v }

func TestS_54_2_LaterKeyPolicyDelayAndZeroDelay(t *testing.T) {
	w := newEnrollWorld(t)
	res := w.bootstrap()
	token := inviteToken(t, res.InviteURL)
	if _, err := w.linkPerson(res.InviteURL, "alice"); err != nil {
		t.Fatalf("link alice: %v", err)
	}
	auth1 := newAuthenticator(t, false)
	first, err := w.registerKey(res.InviteURL, auth1)
	if err != nil {
		t.Fatalf("first register: %v", err)
	}
	personID := res.PersonID
	if _, err := w.svc.BeginGitHubLink(w.ctx, token); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Fatalf("bootstrap invite should be consumed: %v", err)
	}

	// Second key with the person's existing usable key; default policy delay
	// is 24h from enrollment. Advance to a fresh clock so the new invite is
	// not expired when it is redeemed.
	w.clock.Advance(time.Hour)
	expires := w.clock.Now().Add(5 * time.Minute).Unix()
	inv2, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
		Org: testOrg, Actor: "test", PersonID: personID,
		Nonce: "second-key-nonce", Expires: expires,
		Assertions: w.signEnrollAction(auth1, testOrg, personID, "second-key-nonce", expires, webauthntest.Mutate{}),
	})
	if err != nil {
		t.Fatalf("IssueEnrollInvite second key: %v", err)
	}
	if inv2.URL == "" || inv2.InviteID == "" {
		t.Fatalf("issue result incomplete: %+v", inv2)
	}
	// Another call at the same time verifies the asserted event shape.
	payload := latestEventPayload(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted)
	if payload["purpose"] != facts.PurposeEnroll || payload["action"] != personID || payload["person_id"] != personID {
		t.Errorf("enroll approval assertion event = %v", payload)
	}
	auth2 := newAuthenticator(t, false)
	second, err := w.registerKey(inv2.URL, auth2)
	if err != nil {
		t.Fatalf("second register: %v", err)
	}
	wantAfter := time.Unix(w.clock.Now().Unix()+24*60*60, 0).UTC()
	if !second.Credential.UsableAfter.Equal(wantAfter) {
		t.Errorf("second usable_after = %v, want enrolled_at+24h = %v", second.Credential.UsableAfter, wantAfter)
	}
	if !second.Credential.EnrolledAt.Equal(w.clock.Now().UTC()) {
		t.Errorf("second enrolled_at = %v, want %v", second.Credential.EnrolledAt, w.clock.Now().UTC())
	}

	// Before usable_after the second key cannot approve an invite: refused,
	// no invite and no credential.asserted event.
	invitesBefore := countInvites(t, w)
	assertedBefore := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted)
	expires2 := w.clock.Now().Add(5 * time.Minute).Unix()
	if _, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
		Org: testOrg, Actor: "test", PersonID: personID,
		Nonce: "too-early", Expires: expires2,
		Assertions: w.signEnrollAction(auth2, testOrg, personID, "too-early", expires2, webauthntest.Mutate{}),
	}); !errors.Is(err, enroll.ErrForbidden) {
		t.Fatalf("invite before usable_after = %v, want ErrForbidden", err)
	}
	if countInvites(t, w) != invitesBefore || countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted) != assertedBefore {
		t.Errorf("refused pre-usable assertion mutated state")
	}

	// After usable_after it can approve.
	w.clock.Advance(24*time.Hour + time.Second)
	expires3 := w.clock.Now().Add(5 * time.Minute).Unix()
	if _, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
		Org: testOrg, Actor: "test", PersonID: personID,
		Nonce: "after-delay", Expires: expires3,
		Assertions: w.signEnrollAction(auth2, testOrg, personID, "after-delay", expires3, webauthntest.Mutate{}),
	}); err != nil {
		t.Fatalf("invite after usable_after: %v", err)
	}

	// Explicit policy enrollment_delay_seconds: 0 disables the delay.
	policyZero := checks.M1Policy([]string{"alice"}, nil)
	policyZero.Governance = &engine.Governance{
		Admins:                 []string{personID},
		AdminQuorum:            intPtr(1),
		EnrollmentDelaySeconds: intPtr(0),
	}
	w.appendPolicy(policyZero)
	expires4 := w.clock.Now().Add(5 * time.Minute).Unix()
	invZero, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
		Org: testOrg, Actor: "test", PersonID: personID,
		Nonce: "zero-delay", Expires: expires4,
		Assertions: w.signEnrollAction(auth1, testOrg, personID, "zero-delay", expires4, webauthntest.Mutate{}),
	})
	if err != nil {
		t.Fatalf("IssueEnrollInvite zero delay: %v", err)
	}
	auth3 := newAuthenticator(t, false)
	third, err := w.registerKey(invZero.URL, auth3)
	if err != nil {
		t.Fatalf("zero-delay register: %v", err)
	}
	if !third.Credential.UsableAfter.Equal(third.Credential.EnrolledAt) {
		t.Errorf("explicit zero delay usable_after = %v, enrolled_at = %v; want equal", third.Credential.UsableAfter, third.Credential.EnrolledAt)
	}
	_ = first
}

func countInvites(t *testing.T, w *enrollWorld) int {
	t.Helper()
	var n int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id=$1`, testOrg).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (w *enrollWorld) revokeCredential(credentialID string) {
	w.t.Helper()
	tx, err := w.app.Begin(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	log := keys.NewLog()
	log.Clock = w.clock.Now
	writer := keys.NewWriter(log)
	if _, err := writer.RevokeCredential(w.ctx, tx, testOrg, "test", credentialID); err != nil {
		w.t.Fatalf("RevokeCredential: %v", err)
	}
	if err := tx.Commit(w.ctx); err != nil {
		w.t.Fatal(err)
	}
}

func TestS_54_2_AdminQuorumExistingKeyCounterRegressionAndEvents(t *testing.T) {
	w := newEnrollWorld(t)
	res := w.bootstrap()
	personA := res.PersonID
	if _, err := w.linkPerson(res.InviteURL, "alice"); err != nil {
		t.Fatalf("link alice: %v", err)
	}
	authA1 := newAuthenticator(t, false)
	first, err := w.registerKey(res.InviteURL, authA1)
	if err != nil {
		t.Fatalf("first register: %v", err)
	}
	if first.Person.PersonId != personA {
		t.Fatalf("person = %s, want %s", first.Person.PersonId, personA)
	}
	authA2 := newAuthenticator(t, false)
	credA2 := w.addCredential(personA, authA2, 0)

	authB1 := newAuthenticator(t, false)
	personB, credB1 := w.seedPerson("bob", []string{"admin"}, authB1, 0)
	authC := newAuthenticator(t, false)
	personC, credC := w.seedPerson("carol", []string{"member"}, authC, 0)
	authE := newAuthenticator(t, false)
	personE, _ := w.seedPerson("eve", []string{"member"}, authE, 0)
	w.revokeCredential(credC)

	admins := []string{personA, personB}
	sort.Strings(admins)
	policyQuorum := checks.M1Policy([]string{"alice", "bob"}, nil)
	policyQuorum.Governance = &engine.Governance{
		Admins:                 admins,
		AdminQuorum:            intPtr(2),
		EnrollmentDelaySeconds: intPtr(600),
	}
	w.appendPolicy(policyQuorum)
	expires := w.clock.Now().Add(5 * time.Minute).Unix()

	t.Run("one of two admins refused", func(t *testing.T) {
		invitesBefore := countInvites(t, w)
		assertedBefore := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted)
		_, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
			Org: testOrg, Actor: "test", PersonID: personC,
			Nonce: "q-one", Expires: expires,
			Assertions: w.signEnrollAction(authA1, testOrg, personC, "q-one", expires, webauthntest.Mutate{}),
		})
		if !errors.Is(err, enroll.ErrForbidden) {
			t.Fatalf("1-of-2 = %v, want ErrForbidden", err)
		}
		if countInvites(t, w) != invitesBefore || countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted) != assertedBefore {
			t.Errorf("failed quorum mutated state")
		}
	})

	t.Run("two keys of one admin count once", func(t *testing.T) {
		invitesBefore := countInvites(t, w)
		assertedBefore := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted)
		a1 := w.signEnrollAction(authA1, testOrg, personC, "q-two-keys", expires, webauthntest.Mutate{})
		a2 := w.signEnrollAction(authA2, testOrg, personC, "q-two-keys", expires, webauthntest.Mutate{})
		_, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
			Org: testOrg, Actor: "test", PersonID: personC,
			Nonce: "q-two-keys", Expires: expires,
			Assertions: append(a1, a2...),
		})
		if !errors.Is(err, enroll.ErrForbidden) {
			t.Fatalf("two keys one admin = %v, want ErrForbidden", err)
		}
		if countInvites(t, w) != invitesBefore || countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted) != assertedBefore {
			t.Errorf("two-keys-one-admin refusal mutated state")
		}
		_ = credA2
	})

	t.Run("non-admin credential refused", func(t *testing.T) {
		assertedBefore := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted)
		_, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
			Org: testOrg, Actor: "test", PersonID: personC,
			Nonce: "q-nonadmin", Expires: expires,
			Assertions: w.signEnrollAction(authE, testOrg, personC, "q-nonadmin", expires, webauthntest.Mutate{}),
		})
		if !errors.Is(err, enroll.ErrForbidden) {
			t.Fatalf("non-admin assertion = %v, want ErrForbidden", err)
		}
		if countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted) != assertedBefore {
			t.Errorf("non-admin refusal recorded an assertion")
		}
	})

	t.Run("revoked credential refused", func(t *testing.T) {
		assertedBefore := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted)
		_, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
			Org: testOrg, Actor: "test", PersonID: personC,
			Nonce: "q-revoked", Expires: expires,
			Assertions: w.signEnrollAction(authC, testOrg, personC, "q-revoked", expires, webauthntest.Mutate{}),
		})
		if !errors.Is(err, enroll.ErrForbidden) {
			t.Fatalf("revoked credential assertion = %v, want ErrForbidden", err)
		}
		if countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted) != assertedBefore {
			t.Errorf("revoked credential refusal recorded an assertion")
		}
	})

	// Quorum re-enroll succeeds for a lost-key person: two distinct admins,
	// both accepted assertions recorded in the invite transaction.
	var quorumInvite enroll.IssuedInvite
	t.Run("admin quorum re-enroll", func(t *testing.T) {
		assertedBefore := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted)
		a1 := w.signEnrollAction(authA1, testOrg, personC, "q-success", expires, webauthntest.Mutate{})
		b1 := w.signEnrollAction(authB1, testOrg, personC, "q-success", expires, webauthntest.Mutate{})
		inv, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
			Org: testOrg, Actor: "test", PersonID: personC,
			Nonce: "q-success", Expires: expires,
			Assertions: append(a1, b1...),
		})
		if err != nil {
			t.Fatalf("quorum invite: %v", err)
		}
		quorumInvite = inv
		if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted); got != assertedBefore+2 {
			t.Errorf("quorum assertions recorded = %d, want %d", got-assertedBefore, 2)
		}
		rows, err := w.admin.Query(w.ctx, `
			SELECT body FROM public.events
			WHERE org_id=$1 AND type=$2 AND subject IN ($3, $4)`, testOrg, facts.TypeCredentialAsserted, first.Credential.CredentialId, credB1)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		found := map[string]bool{}
		for rows.Next() {
			var body []byte
			if err := rows.Scan(&body); err != nil {
				t.Fatal(err)
			}
			p, err := facts.DecodeCredentialAsserted(body)
			if err != nil {
				t.Fatal(err)
			}
			if p.Purpose != facts.PurposeEnroll || p.Action != personC {
				t.Errorf("quorum assertion = %+v, want purpose enroll action personC", p)
			}
			found[p.CredentialID] = true
		}
		if !found[first.Credential.CredentialId] || !found[credB1] {
			t.Errorf("quorum assertion subjects = %v, want admin A1 and B1", found)
		}
	})

	t.Run("counter regression recorded without auto-revoke or invite", func(t *testing.T) {
		invitesBefore := countInvites(t, w)
		// B1 accepted one assertion above (stored counter 1); sign a new
		// action with counter 0, an otherwise valid signature.
		expiresReg := w.clock.Now().Add(5 * time.Minute).Unix()
		inputs := w.signEnrollAction(authB1, testOrg, personC, "q-regression", expiresReg, webauthntest.Mutate{Counter: u32Ptr(0)})
		_, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
			Org: testOrg, Actor: "test", PersonID: personC,
			Nonce: "q-regression", Expires: expiresReg,
			Assertions: inputs,
		})
		if !errors.Is(err, enroll.ErrForbidden) {
			t.Fatalf("counter regression invite = %v, want ErrForbidden", err)
		}
		if countInvites(t, w) != invitesBefore {
			t.Errorf("counter regression created an invite")
		}
		if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialCounterRegression); got != 1 {
			t.Fatalf("counter regression events = %d, want 1", got)
		}
		payload := latestEventPayload(t, w.admin, w.ctx, testOrg, facts.TypeCredentialCounterRegression)
		if payload["credential_id"] != credB1 || payload["person_id"] != personB ||
			payload["purpose"] != facts.PurposeEnroll || payload["action"] != personC ||
			int64(payload["presented_sign_count"].(float64)) != 0 ||
			int64(payload["stored_sign_count"].(float64)) != 1 {
			t.Errorf("counter regression payload = %v", payload)
		}
		var signCount int64
		var revokedAt *time.Time
		if err := w.admin.QueryRow(w.ctx, `SELECT sign_count, revoked_at FROM public.credentials WHERE org_id=$1 AND credential_id=$2`, testOrg, credB1).Scan(&signCount, &revokedAt); err != nil {
			t.Fatal(err)
		}
		if signCount != 1 || revokedAt != nil {
			t.Errorf("after regression sign_count=%d revoked_at=%v; want 1 and nil", signCount, revokedAt)
		}
		var nonceUsed bool
		if err := w.admin.QueryRow(w.ctx, `SELECT EXISTS (SELECT 1 FROM public.nonce_uses WHERE org_id=$1 AND credential_id=$2 AND nonce=$3)`, testOrg, credB1, "q-regression").Scan(&nonceUsed); err != nil {
			t.Fatal(err)
		}
		if nonceUsed {
			t.Errorf("counter regression inserted a nonce_uses row")
		}
	})

	// Lost-key person completes registration with the quorum invite; the new
	// key gets the policy's explicit 600s delay.
	authCNew := newAuthenticator(t, false)
	regC, err := w.registerKey(quorumInvite.URL, authCNew)
	if err != nil {
		t.Fatalf("register quorum re-enroll: %v", err)
	}
	if regC.Person.PersonId != personC || regC.Person.GithubLogin != "carol" {
		t.Errorf("re-enrolled person = %+v", regC.Person)
	}
	wantAfter := time.Unix(regC.Credential.EnrolledAt.Unix()+600, 0).UTC()
	if !regC.Credential.UsableAfter.Equal(wantAfter) {
		t.Errorf("quorum re-enroll usable_after = %v, want +600s = %v", regC.Credential.UsableAfter, wantAfter)
	}

	// Existing-key path: person E's own active usable key issues an invite.
	t.Run("existing key path", func(t *testing.T) {
		expiresE := w.clock.Now().Add(5 * time.Minute).Unix()
		inv, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
			Org: testOrg, Actor: "test", PersonID: personE,
			Nonce: "e-existing-key", Expires: expiresE,
			Assertions: w.signEnrollAction(authE, testOrg, personE, "e-existing-key", expiresE, webauthntest.Mutate{}),
		})
		if err != nil {
			t.Fatalf("existing-key invite: %v", err)
		}
		if inv.URL == "" {
			t.Errorf("existing-key invite URL empty")
		}
		payload := latestEventPayload(t, w.admin, w.ctx, testOrg, facts.TypeCredentialAsserted)
		if payload["purpose"] != facts.PurposeEnroll || payload["action"] != personE {
			t.Errorf("existing-key assertion payload = %v", payload)
		}
	})

	// Events M6 alerts rely on are all present for enrollment.
	for _, typ := range []string{
		facts.TypePersonAdded,
		facts.TypePersonGitHubLinked,
		facts.TypeCredentialAsserted,
		facts.TypeCredentialCounterRegression,
		facts.TypeCredentialEnrolled,
	} {
		if got := countEvents(t, w.admin, w.ctx, testOrg, typ); got < 1 {
			t.Errorf("missing %s event", typ)
		}
	}

	if got := policyQuorum.EnrollmentDelay(); got != 600 {
		t.Errorf("policy delay = %d, want 600", got)
	}
}
