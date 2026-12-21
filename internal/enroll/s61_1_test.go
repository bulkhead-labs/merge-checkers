package enroll_test

import (
	"errors"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_61_1_EnrollmentDirectAttestationAndAllowlist(t *testing.T) {
	f := newS61Fixture(t, "FIDO_CERTIFIED", "")
	w := newEnrollWorldWithMDS3(t, f.verifier(t))
	res := w.bootstrap()
	if _, err := w.linkPerson(res.InviteURL, "alice"); err != nil {
		t.Fatalf("link alice: %v", err)
	}

	// No policy yet (bootstrap): redeem asks for none attestation.
	token, redeem, challenge, handle := w.redeemInvite(t, res.InviteURL)
	if redeem.Options.Attestation != apigen.None {
		t.Fatalf("bootstrap redeem attestation = %q, want none", redeem.Options.Attestation)
	}
	firstAuth := newAuthenticator(t, false)
	if _, err := w.finishWith(t, token, redeem, challenge, handle, firstAuth); err != nil {
		t.Fatalf("bootstrap first key: %v", err)
	}

	// A non-empty AAGUID allowlist asks redeem for direct attestation.
	allow := []string{s61Hex(s61KnownAAGUID), s61Hex(s61UnknownAllowAAGUID)}
	w.appendAllowlistPolicy(t, res.PersonID, allow)
	invKnown := w.issueInviteWith(t, firstAuth, res.PersonID, "s61-known")
	tokenKnown, redeemKnown, chKnown, uhKnown := w.redeemInvite(t, invKnown.URL)
	if redeemKnown.Options.Attestation != apigen.Direct {
		t.Fatalf("allowlist redeem attestation = %q, want direct", redeemKnown.Options.Attestation)
	}
	beforeKnown := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled)
	regKnown, err := w.finishWith(t, tokenKnown, redeemKnown, chKnown, uhKnown, f.directAuthenticator(t, s61KnownAAGUID))
	if err != nil {
		t.Fatalf("known allowlisted direct enrollment: %v", err)
	}
	if regKnown.Credential.Aaguid != s61Hex(s61KnownAAGUID) {
		t.Errorf("known enrollment AAGUID = %s, want %s", regKnown.Credential.Aaguid, s61Hex(s61KnownAAGUID))
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != beforeKnown+1 {
		t.Errorf("credential.enrolled count = %d, want %d", got, beforeKnown+1)
	}
	payload := latestEventPayload(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled)
	if payload["aaguid"] != s61Hex(s61KnownAAGUID) {
		t.Errorf("credential.enrolled aaguid = %v, want %s", payload["aaguid"], s61Hex(s61KnownAAGUID))
	}

	// Decision 9: an explicitly allowlisted AAGUID absent from the valid
	// metadata bundle passes without direct attestation (none is acceptable).
	invUnknown := w.issueInviteWith(t, firstAuth, res.PersonID, "s61-unknown")
	tokenUnknown, redeemUnknown, chUnknown, uhUnknown := w.redeemInvite(t, invUnknown.URL)
	if redeemUnknown.Options.Attestation != apigen.Direct {
		t.Fatalf("allowlist redeem (unknown) attestation = %q, want direct", redeemUnknown.Options.Attestation)
	}
	regUnknown, err := w.finishWith(t, tokenUnknown, redeemUnknown, chUnknown, uhUnknown, s61NoneAuthenticator(t, s61UnknownAllowAAGUID))
	if err != nil {
		t.Fatalf("allowlisted unknown AAGUID with none attestation: %v", err)
	}
	if regUnknown.Credential.Aaguid != s61Hex(s61UnknownAllowAAGUID) {
		t.Errorf("unknown enrollment AAGUID = %s, want %s", regUnknown.Credential.Aaguid, s61Hex(s61UnknownAllowAAGUID))
	}

	// A non-empty allowlist refuses an unlisted AAGUID at enrollment and
	// leaves the invite and challenge unconsumed.
	invUnlisted := w.issueInviteWith(t, firstAuth, res.PersonID, "s61-unlisted")
	tokenUnlisted, redeemUnlisted, chUnlisted, uhUnlisted := w.redeemInvite(t, invUnlisted.URL)
	beforeUnlisted := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled)
	if _, err := w.finishWith(t, tokenUnlisted, redeemUnlisted, chUnlisted, uhUnlisted, s61NoneAuthenticator(t, s61UnlistedAAGUID)); !errors.Is(err, enroll.ErrForbidden) {
		t.Fatalf("unlisted AAGUID enrollment = %v, want ErrForbidden", err)
	}
	w.assertUnconsumedNoEnroll(t, tokenUnlisted, redeemUnlisted.ChallengeId, beforeUnlisted)

	// A known allowlisted AAGUID refuses none attestation when direct is
	// required; the same challenge can still complete with direct attestation.
	invNone := w.issueInviteWith(t, firstAuth, res.PersonID, "s61-known-none")
	tokenNone, redeemNone, chNone, uhNone := w.redeemInvite(t, invNone.URL)
	beforeNone := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled)
	if _, err := w.finishWith(t, tokenNone, redeemNone, chNone, uhNone, s61NoneAuthenticator(t, s61KnownAAGUID)); !errors.Is(err, enroll.ErrForbidden) {
		t.Fatalf("known AAGUID none attestation = %v, want ErrForbidden", err)
	}
	w.assertUnconsumedNoEnroll(t, tokenNone, redeemNone.ChallengeId, beforeNone)
	if _, err := w.finishWith(t, tokenNone, redeemNone, chNone, uhNone, f.directAuthenticator(t, s61KnownAAGUID)); err != nil {
		t.Fatalf("direct retry on unconsumed challenge: %v", err)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != beforeNone+1 {
		t.Errorf("credential.enrolled after retry = %d, want %d", got, beforeNone+1)
	}

	// Empty-allowlist policy returns none on redeem and needs no metadata.
	wEmpty := newEnrollWorldWithMDS3(t, nil)
	resEmpty := wEmpty.bootstrap()
	if _, err := wEmpty.linkPerson(resEmpty.InviteURL, "alice"); err != nil {
		t.Fatalf("link alice empty world: %v", err)
	}
	authEmpty := newAuthenticator(t, false)
	if _, err := wEmpty.registerKey(resEmpty.InviteURL, authEmpty); err != nil {
		t.Fatalf("first key empty world: %v", err)
	}
	wEmpty.appendAllowlistPolicy(t, resEmpty.PersonID, []string{})
	invEmpty := wEmpty.issueInviteWith(t, authEmpty, resEmpty.PersonID, "s61-empty-allowlist")
	_, redeemEmpty, _, _ := wEmpty.redeemInvite(t, invEmpty.URL)
	if redeemEmpty.Options.Attestation != apigen.None {
		t.Errorf("empty allowlist redeem attestation = %q, want none", redeemEmpty.Options.Attestation)
	}
}
