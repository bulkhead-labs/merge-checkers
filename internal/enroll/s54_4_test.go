package enroll_test

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_54_4_RegistrationAndInviteRefusals(t *testing.T) {
	w := newEnrollWorld(t)
	res := w.bootstrap()
	token := inviteToken(t, res.InviteURL)
	if _, err := w.linkPerson(res.InviteURL, "alice"); err != nil {
		t.Fatalf("link alice: %v", err)
	}
	proof := w.proofForToken(t, token)

	// Wrong origin and wrong RP registrations are refused with no events.
	redeem, err := w.svc.Redeem(w.ctx, token, proof)
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	challenge, _ := base64.RawURLEncoding.DecodeString(redeem.Options.Challenge)
	userHandle, _ := base64.RawURLEncoding.DecodeString(redeem.Options.UserId)
	auth := newAuthenticator(t, false)
	regWrongOrigin, err := auth.MakeCredential(testRPID, "https://evil.example.com", challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	inputWrongOrigin := enroll.RegisterInput{
		InviteToken:       token,
		ChallengeID:       redeem.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(regWrongOrigin.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(regWrongOrigin.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(regWrongOrigin.AttestationObject),
		ProofCookie:       proof,
	}
	if _, err := w.svc.FinishEnroll(w.ctx, inputWrongOrigin); !errors.Is(err, enroll.ErrForbidden) {
		t.Errorf("wrong origin register = %v, want ErrForbidden", err)
	}
	regWrongRP, err := auth.MakeCredential("other.example.com", testOrigin, challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	inputWrongRP := enroll.RegisterInput{
		InviteToken:       token,
		ChallengeID:       redeem.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(regWrongRP.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(regWrongRP.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(regWrongRP.AttestationObject),
		ProofCookie:       proof,
	}
	if _, err := w.svc.FinishEnroll(w.ctx, inputWrongRP); !errors.Is(err, enroll.ErrForbidden) {
		t.Errorf("wrong RP register = %v, want ErrForbidden", err)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != 0 {
		t.Errorf("refused registrations enrolled %d credentials", got)
	}

	// A fresh challenge on the same still-active invite enrolls the first key.
	regResp, err := w.registerKey(res.InviteURL, auth)
	if err != nil {
		t.Fatalf("register first key after refusals: %v", err)
	}
	firstCred := regResp.Credential.CredentialId
	_ = firstCred

	// Malformed attestation fields are invalid_parameter, not a pass.
	if _, err := w.svc.FinishEnroll(w.ctx, enroll.RegisterInput{
		InviteToken: token, ChallengeID: "not-a-challenge",
		CredentialID: "AQID", ClientDataJSON: "e30", AttestationObject: "AQID",
	}); !errors.Is(err, enroll.ErrInvalidParameter) {
		t.Errorf("malformed challenge id = %v, want ErrInvalidParameter", err)
	}

	// Issue a later invite with the existing key, then try to enroll the same
	// credential again: duplicate credential is conflict and no second
	// credential.enrolled event.
	expires := w.clock.Now().Add(5 * time.Minute).Unix()
	inv, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
		Org: testOrg, Actor: "test", PersonID: res.PersonID,
		Nonce: "dup-cred", Expires: expires,
		Assertions: w.signEnrollAction(auth, testOrg, res.PersonID, "dup-cred", expires, webauthntest.Mutate{}),
	})
	if err != nil {
		t.Fatalf("IssueEnrollInvite duplicate test: %v", err)
	}
	dupToken := inviteToken(t, inv.URL)
	dupProof := w.proofForToken(t, dupToken)
	dupRedeem, err := w.svc.Redeem(w.ctx, dupToken, dupProof)
	if err != nil {
		t.Fatalf("Redeem duplicate invite: %v", err)
	}
	dupChallenge, _ := base64.RawURLEncoding.DecodeString(dupRedeem.Options.Challenge)
	dupHandle, _ := base64.RawURLEncoding.DecodeString(dupRedeem.Options.UserId)
	dupReg, err := auth.MakeCredential(testRPID, testOrigin, dupChallenge, dupHandle)
	if err != nil {
		t.Fatal(err)
	}
	dupInput := enroll.RegisterInput{
		InviteToken:       dupToken,
		ChallengeID:       dupRedeem.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(dupReg.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(dupReg.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(dupReg.AttestationObject),
		ProofCookie:       dupProof,
	}
	if _, err := w.svc.FinishEnroll(w.ctx, dupInput); !errors.Is(err, enroll.ErrConflict) {
		t.Errorf("duplicate credential register = %v, want ErrConflict", err)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != 1 {
		t.Errorf("duplicate credential appended %d enrolled events total, want 1", got)
	}

	// A consumed challenge on a still-active invite is conflict.
	// The duplicate attempt left the challenge unconsumed; mark it consumed as
	// if another request had used it, then retry with same invite active.
	if _, err := w.admin.Exec(w.ctx, `UPDATE public.enroll_challenges SET consumed_at = now() WHERE org_id=$1 AND challenge_id=$2`, testOrg, dupRedeem.ChallengeId); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(time.Second)
	consumedChallenge := dupInput
	if _, err := w.svc.FinishEnroll(w.ctx, consumedChallenge); !errors.Is(err, enroll.ErrConflict) {
		t.Errorf("consumed challenge register = %v, want ErrConflict", err)
	}

	// An expired registration challenge is unauthenticated.
	thirdRedeem, err := w.svc.Redeem(w.ctx, dupToken, dupProof)
	if err != nil {
		t.Fatalf("Redeem third challenge: %v", err)
	}
	thirdChallenge, _ := base64.RawURLEncoding.DecodeString(thirdRedeem.Options.Challenge)
	thirdReg, _ := auth.MakeCredential(testRPID, testOrigin, thirdChallenge, []byte(res.PersonID))
	thirdInput := enroll.RegisterInput{
		InviteToken:       dupToken,
		ChallengeID:       thirdRedeem.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(thirdReg.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(thirdReg.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(thirdReg.AttestationObject),
		ProofCookie:       dupProof,
	}
	w.clock.Advance(11 * time.Minute)
	if _, err := w.svc.FinishEnroll(w.ctx, thirdInput); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("expired challenge register = %v, want ErrUnauthenticated", err)
	}
	// Expired invite is unauthenticated even with a well-formed challenge.
	w.clock.Advance(10 * time.Minute)
	if _, err := w.svc.FinishEnroll(w.ctx, thirdInput); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("expired invite register = %v, want ErrUnauthenticated", err)
	}

	// Expired key.enroll action is invalid_state.
	past := w.clock.Now().Add(-time.Second).Unix()
	action := enroll.EnrollAction{Action: "key.enroll", Org: testOrg, PersonID: res.PersonID, Nonce: "past", Expires: past}
	digest, err := action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := auth.GetAssertion(testRPID, testOrigin, digest[:], webauthntest.Mutate{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
		Org: testOrg, Actor: "test", PersonID: res.PersonID,
		Nonce: "past", Expires: past,
		Assertions: []enroll.AssertionInput{assertionInputFrom(assertion)},
	}); !errors.Is(err, enroll.ErrInvalidState) {
		t.Errorf("expired action invite = %v, want ErrInvalidState", err)
	}

	// Direct state sanity: first credential row still exactly one and
	// unconsumed challenge/expired invite produced no extra enrolled events.
	var count int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.credentials WHERE org_id=$1`, testOrg).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Errorf("credentials = %d, want 1", count)
	}
}
