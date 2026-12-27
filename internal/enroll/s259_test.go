package enroll_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

var (
	setupCodePattern      = regexp.MustCompile(`^[0-9ABCDEFGHJKMNPQRSTVWXYZ]{20}$`)
	setupCodeFormattedPat = regexp.MustCompile(`^[0-9A-Z]{4}(?:-[0-9A-Z]{4}){4}$`)
)

func TestS_259_1_SetupCodeFormatNormalizationHashExpiryAndSingleUse(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		code, err := enroll.GenerateSetupCode()
		if err != nil {
			t.Fatalf("GenerateSetupCode: %v", err)
		}
		if !setupCodePattern.MatchString(code) || len(code) != enroll.SetupCodeLength {
			t.Fatalf("setup code %q does not match the 20-char look-alike-free alphabet", code)
		}
		if seen[code] {
			t.Fatalf("GenerateSetupCode repeated %q", code)
		}
		seen[code] = true
		formatted := enroll.FormatSetupCode(code)
		if !setupCodeFormattedPat.MatchString(formatted) {
			t.Fatalf("FormatSetupCode(%q) = %q", code, formatted)
		}
		// Case, spaces and dashes are ignored when normalizing.
		weird := "  " + strings.ToLower(code[:4]+"-"+code[4:8]+" "+code[8:12]+"-"+code[12:16]+" "+code[16:]) + "  "
		got, ok := enroll.NormalizeSetupCode(weird)
		if !ok || got != code {
			t.Fatalf("NormalizeSetupCode(%q) = %q, %v; want %q", weird, got, ok, code)
		}
	}
	for _, bad := range []string{
		"",
		"short",
		strings.Repeat("A", 19),
		strings.Repeat("A", 21),
		"IIII-LLLL-OOOO-UUUU-0000",
		"ABCD-EFGH-JKMN-PQRS-TVW!",
		"ABCD_EFGH_JKMN_PQRS_TVWX",
	} {
		if _, ok := enroll.NormalizeSetupCode(bad); ok {
			t.Errorf("NormalizeSetupCode(%q) accepted an invalid code", bad)
		}
	}
	if _, ok := enroll.NormalizeSetupCode("ABCD-EFGH-JKMN-PQRS-TVWX"); !ok {
		t.Error("NormalizeSetupCode rejected a valid formatted code")
	}

	w := newEnrollWorld(t)
	// setup status is true before the first run and before the first key.
	if required, err := w.svc.SetupRequired(w.ctx); err != nil || !required {
		t.Fatalf("SetupRequired before first run = %v, %v; want true", required, err)
	}
	res := w.bootstrap()
	if !strings.HasPrefix(res.InviteURL, testOrigin+"/create-organization#code="+res.Code) {
		t.Fatalf("bootstrap link = %q, want create-organization#code=%s", res.InviteURL, res.Code)
	}
	if !setupCodeFormattedPat.MatchString(res.Code) {
		t.Fatalf("bootstrap code = %q, want five groups of four", res.Code)
	}
	code, ok := enroll.NormalizeSetupCode(res.Code)
	if !ok {
		t.Fatalf("bootstrap code %q is invalid", res.Code)
	}
	if !res.ExpiresAt.Equal(w.clock.Now().Add(15 * time.Minute)) {
		t.Errorf("setup code expiry = %v, want +15m", res.ExpiresAt)
	}
	if required, err := w.svc.SetupRequired(w.ctx); err != nil || !required {
		t.Fatalf("SetupRequired before first key = %v, %v; want true", required, err)
	}

	// Only SHA-256(normalized code) is stored, never plaintext code material.
	hash := sha256.Sum256([]byte(code))
	var storedHash []byte
	var kind, approved string
	if err := w.admin.QueryRow(w.ctx, `SELECT token_hash, kind, approved_github_login FROM public.enroll_invites WHERE org_id=$1 AND invite_id=$2`, testOrg, res.InviteID).Scan(&storedHash, &kind, &approved); err != nil {
		t.Fatalf("load invite row: %v", err)
	}
	if !bytes.Equal(storedHash, hash[:]) || kind != "bootstrap" || approved != testLogin {
		t.Errorf("invite row = hash %x kind %q approved %q", storedHash, kind, approved)
	}
	for _, needle := range []string{code, res.Code, res.InviteURL} {
		var leaked int
		if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.events WHERE org_id=$1 AND convert_from(body,'UTF8') LIKE '%'||$2||'%'`, testOrg, needle).Scan(&leaked); err != nil {
			t.Fatal(err)
		}
		if leaked != 0 {
			t.Errorf("plaintext setup material appears in %d events", leaked)
		}
	}
	var inviteLeak int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id=$1 AND (invite_id LIKE '%'||$2||'%' OR person_id LIKE '%'||$2||'%' OR approved_github_login LIKE '%'||$2||'%')`, testOrg, code).Scan(&inviteLeak); err != nil {
		t.Fatal(err)
	}
	if inviteLeak != 0 {
		t.Errorf("plaintext setup code appears in invite identifiers")
	}

	// A mistyped (lowercase, spaces) code works; wrong account refuses without
	// leaking the code and leaves the code usable.
	weird := "  " + strings.ToLower(strings.ReplaceAll(res.Code, "-", " ")) + "  "
	if _, err := w.svc.InspectInvite(w.ctx, weird); err != nil {
		t.Fatalf("InspectInvite mistyped code: %v", err)
	}
	begin, err := w.svc.BeginGitHubLink(w.ctx, weird)
	if err != nil {
		t.Fatalf("BeginGitHubLink mistyped code: %v", err)
	}
	cbBob := w.gh.OAuthSignIn(t, begin.AuthorizeURL, "bob")
	_, err = w.svc.FinishGitHubLink(w.ctx, weird, cbBob.Query().Get("code"), cbBob.Query().Get("state"), begin.CookieValue)
	if !errors.Is(err, enroll.ErrWrongGitHubAccount) {
		t.Fatalf("wrong account finish = %v, want ErrWrongGitHubAccount", err)
	}
	if err != nil && (strings.Contains(err.Error(), code) || strings.Contains(err.Error(), res.Code)) {
		t.Errorf("wrong-account error leaked setup code: %v", err)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypePersonGitHubLinked); got != 0 {
		t.Errorf("wrong-account finish appended %d person.github_linked events", got)
	}

	// Happy path with a differently formatted spelling: link, redeem, register.
	begin, err = w.svc.BeginGitHubLink(w.ctx, res.Code)
	if err != nil {
		t.Fatalf("BeginGitHubLink: %v", err)
	}
	cb := w.gh.OAuthSignIn(t, begin.AuthorizeURL, testLogin)
	fin, err := w.svc.FinishGitHubLink(w.ctx, res.Code, cb.Query().Get("code"), cb.Query().Get("state"), begin.CookieValue)
	if err != nil {
		t.Fatalf("FinishGitHubLink: %v", err)
	}
	redeem, err := w.svc.Redeem(w.ctx, strings.ToLower(code), fin.ProofCookieValue)
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	challenge, _ := base64.RawURLEncoding.DecodeString(redeem.Options.Challenge)
	handle, _ := base64.RawURLEncoding.DecodeString(redeem.Options.UserId)
	auth := newAuthenticator(t, false)
	reg, err := auth.MakeCredential(redeem.Options.RpId, w.origin, challenge, handle)
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := w.svc.FinishEnroll(w.ctx, enroll.RegisterInput{
		InviteToken:       res.Code,
		ChallengeID:       redeem.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(reg.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(reg.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(reg.AttestationObject),
		ProofCookie:       fin.ProofCookieValue,
	})
	if err != nil {
		t.Fatalf("FinishEnroll: %v", err)
	}
	if regResp.Person.PersonId != res.PersonID {
		t.Errorf("enrolled person = %+v", regResp.Person)
	}
	if required, err := w.svc.SetupRequired(w.ctx); err != nil || required {
		t.Fatalf("SetupRequired after first key = %v, %v; want false", required, err)
	}

	// Single use: every spelling of the same code is now unavailable.
	for _, variant := range []string{code, res.Code, weird} {
		if _, err := w.svc.BeginGitHubLink(w.ctx, variant); !errors.Is(err, enroll.ErrUnauthenticated) {
			t.Errorf("BeginGitHubLink reused code %q = %v, want ErrUnauthenticated", variant, err)
		}
		if _, err := w.svc.InspectInvite(w.ctx, variant); !errors.Is(err, enroll.ErrUnauthenticated) {
			t.Errorf("InspectInvite used code %q = %v, want ErrUnauthenticated", variant, err)
		}
		if _, err := w.svc.Redeem(w.ctx, variant, fin.ProofCookieValue); !errors.Is(err, enroll.ErrUnauthenticated) {
			t.Errorf("Redeem used code %q = %v, want ErrUnauthenticated", variant, err)
		}
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != 1 {
		t.Errorf("credential.enrolled events = %d, want 1", got)
	}
}

func TestS_259_2_RerunClosesOldCodeUntilFirstKeyAndLoginBinding(t *testing.T) {
	w := newEnrollWorld(t)
	res1 := w.bootstrap()
	code1 := inviteToken(t, res1.InviteURL)

	// Let the person link GitHub (halfway through enrollment) with code1, then
	// rerun the server command for the same login: code1 stops working even
	// for an already issued challenge/proof, and code2 finishes enrollment.
	if _, err := w.linkPerson(res1.InviteURL, "alice"); err != nil {
		t.Fatalf("linkPerson: %v", err)
	}
	proof1 := w.proofForToken(t, code1)
	redeem1, err := w.svc.Redeem(w.ctx, code1, proof1)
	if err != nil {
		t.Fatalf("Redeem before rerun: %v", err)
	}
	// Halfway through: a rerun with a different linked login refuses, and a
	// different origin/RP refuses.
	if _, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
		Org: testOrg, GitHubLogin: "bob", RPID: w.rpID, Origin: w.origin, Now: w.clock.Now,
	}); !errors.Is(err, enroll.ErrBootstrapConflict) {
		t.Errorf("rerun with wrong linked login = %v, want ErrBootstrapConflict", err)
	}
	if _, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
		Org: testOrg, GitHubLogin: testLogin, RPID: "other.example.com", Origin: "https://other.example.com", Now: w.clock.Now,
	}); !errors.Is(err, enroll.ErrBootstrapConflict) {
		t.Errorf("rerun with wrong origin/RP = %v, want ErrBootstrapConflict", err)
	}
	res2, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
		Org: testOrg, GitHubLogin: testLogin, RPID: w.rpID, Origin: w.origin, Now: w.clock.Now,
	})
	if err != nil {
		t.Fatalf("rerun bootstrap: %v", err)
	}
	if res2.InviteID == res1.InviteID || res2.Code == res1.Code || res2.PersonID != res1.PersonID {
		t.Fatalf("rerun result = %+v, want new code/id for same person %s", res2, res1.PersonID)
	}
	if _, err := w.svc.BeginGitHubLink(w.ctx, code1); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("old code after rerun = %v, want ErrUnauthenticated", err)
	}
	// A challenge already redeemed under code1 cannot finish after the rerun.
	auth := newAuthenticator(t, false)
	challenge, _ := base64.RawURLEncoding.DecodeString(redeem1.Options.Challenge)
	handle, _ := base64.RawURLEncoding.DecodeString(redeem1.Options.UserId)
	reg, err := auth.MakeCredential(redeem1.Options.RpId, w.origin, challenge, handle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.FinishEnroll(w.ctx, enroll.RegisterInput{
		InviteToken:       code1,
		ChallengeID:       redeem1.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(reg.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(reg.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(reg.AttestationObject),
		ProofCookie:       proof1,
	}); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("FinishEnroll with closed code = %v, want ErrUnauthenticated", err)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != 0 {
		t.Errorf("closed code appended %d credential.enrolled events", got)
	}

	// code2 works on the already-linked account and enrolls the first key.
	if _, err := w.linkPerson(res2.InviteURL, "alice"); err != nil {
		t.Fatalf("linkPerson code2: %v", err)
	}
	auth2 := newAuthenticator(t, false)
	if _, err := w.registerKey(res2.InviteURL, auth2); err != nil {
		t.Fatalf("registerKey code2: %v", err)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != 1 {
		t.Errorf("credential.enrolled events = %d, want 1", got)
	}
	// Once any key has ever been enrolled, rerun refuses.
	if _, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
		Org: testOrg, GitHubLogin: testLogin, RPID: w.rpID, Origin: w.origin, Now: w.clock.Now,
	}); !errors.Is(err, enroll.ErrBootstrapConflict) {
		t.Errorf("rerun after first key = %v, want ErrBootstrapConflict", err)
	}
	// Even a revoked key keeps setup closed and SetupRequired false.
	credID := ""
	if err := w.admin.QueryRow(w.ctx, `SELECT credential_id FROM public.credentials WHERE org_id=$1 LIMIT 1`, testOrg).Scan(&credID); err != nil {
		t.Fatal(err)
	}
	tx, err := w.app.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	log := events.NewLog(append(keys.Projectors(), flow.Projectors()...)...)
	log.Clock = w.clock.Now
	if _, err := keys.NewWriter(log).RevokeCredential(w.ctx, tx, testOrg, "app", credID); err != nil {
		t.Fatalf("RevokeCredential: %v", err)
	}
	if err := tx.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
		Org: testOrg, GitHubLogin: testLogin, RPID: w.rpID, Origin: w.origin, Now: w.clock.Now,
	}); !errors.Is(err, enroll.ErrBootstrapConflict) {
		t.Errorf("rerun after revoked key = %v, want ErrBootstrapConflict", err)
	}
	if required, err := w.svc.SetupRequired(w.ctx); err != nil || required {
		t.Errorf("SetupRequired after revoked first key = %v, %v; want false", required, err)
	}

	// An install stuck by an expired first code recovers when the command is
	// rerun: the expired code refuses and the new code works.
	stuck := newEnrollWorld(t)
	oldRes := stuck.bootstrap()
	oldCode := inviteToken(t, oldRes.InviteURL)
	stuck.clock.Advance(16 * time.Minute)
	if _, err := stuck.svc.BeginGitHubLink(stuck.ctx, oldCode); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Fatalf("expired code begin = %v, want ErrUnauthenticated", err)
	}
	newRes, err := enroll.Bootstrap(stuck.ctx, stuck.app, enroll.BootstrapOptions{
		Org: testOrg, GitHubLogin: "alice", RPID: stuck.rpID, Origin: stuck.origin, Now: stuck.clock.Now,
	})
	if err != nil {
		t.Fatalf("bootstrap after expiry: %v", err)
	}
	if newRes.InviteURL == oldRes.InviteURL || newRes.Code == oldRes.Code {
		t.Fatalf("recovery did not issue a new code")
	}
	if _, err := stuck.svc.BeginGitHubLink(stuck.ctx, inviteToken(t, newRes.InviteURL)); err != nil {
		t.Fatalf("BeginGitHubLink recovered code: %v", err)
	}
}

func TestS_259_4_InspectInviteKindsNoLoginIdenticalFailuresAndNoConsume(t *testing.T) {
	w := newEnrollWorld(t)
	if _, err := w.svc.InspectInvite(w.ctx, "ABCD-EFGH-JKMN-PQRS-TVWX"); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("inspect unknown = %v, want ErrUnauthenticated", err)
	}
	if _, err := w.svc.InspectInvite(w.ctx, "not-a-code"); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("inspect malformed = %v, want ErrUnauthenticated", err)
	}
	res := w.bootstrap()
	code := inviteToken(t, res.InviteURL)
	before := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeGateRPConfigured) +
		countEvents(t, w.admin, w.ctx, testOrg, facts.TypePersonAdded)
	insp, err := w.svc.InspectInvite(w.ctx, res.Code)
	if err != nil {
		t.Fatalf("InspectInvite: %v", err)
	}
	if insp.Kind != "create_organization" || insp.Org != testOrg || !insp.ExpiresAt.Equal(res.ExpiresAt) {
		t.Errorf("inspection = %+v, want create_organization %s %v", insp, testOrg, res.ExpiresAt)
	}
	if after := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeGateRPConfigured) +
		countEvents(t, w.admin, w.ctx, testOrg, facts.TypePersonAdded); after != before {
		t.Errorf("inspect wrote events: %d -> %d", before, after)
	}
	// Inspect did not consume the code: it still links and enrolls.
	if _, err := w.linkPerson(res.InviteURL, "alice"); err != nil {
		t.Fatalf("link after inspect: %v", err)
	}
	if _, err := w.registerKey(res.InviteURL, newAuthenticator(t, false)); err != nil {
		t.Fatalf("register after inspect: %v", err)
	}
	// Used code fails identically to unknown and expired codes.
	_, errUsed := w.svc.InspectInvite(w.ctx, code)
	if !errors.Is(errUsed, enroll.ErrUnauthenticated) {
		t.Errorf("inspect used = %v, want ErrUnauthenticated", errUsed)
	}
	expired := newEnrollWorld(t)
	expiredRes := expired.bootstrap()
	expired.clock.Advance(16 * time.Minute)
	if _, err := expired.svc.InspectInvite(expired.ctx, expiredRes.Code); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("inspect expired = %v, want ErrUnauthenticated", err)
	}
}

func TestS_198_19_SyncedPasskeyRefusedEarlyAndStoredPolicyKeepsHash(t *testing.T) {
	// checks.M1Policy stays the legacy strict policy: synced passkeys are off
	// unless the caller sets them, so existing callers and stored hashes do
	// not change.
	legacy := checks.M1Policy([]string{"alice"}, []string{"acme/app"})
	if legacy.Release.AllowSyncedPasskeys {
		t.Errorf("checks.M1Policy now allows synced passkeys; stored policies/hashes must stay unchanged")
	}
	if err := engine.ValidatePolicy(legacy); err != nil {
		t.Errorf("legacy M1Policy invalid: %v", err)
	}

	w := newEnrollWorld(t)
	res := w.bootstrap()
	if _, err := w.linkPerson(res.InviteURL, "alice"); err != nil {
		t.Fatal(err)
	}
	first := newAuthenticator(t, false)
	if _, err := w.registerKey(res.InviteURL, first); err != nil {
		t.Fatal(err)
	}
	// Append a stored policy that explicitly refuses synced passkeys (same
	// bytes as before this change, plus the admin governance block).
	p := checks.M1Policy([]string{res.PersonID}, nil)
	quorum := 1
	delay := 0
	p.Governance = &engine.Governance{Admins: []string{res.PersonID}, AdminQuorum: &quorum, EnrollmentDelaySeconds: &delay}
	if p.Release.AllowSyncedPasskeys {
		t.Fatal("test policy unexpectedly allows synced passkeys")
	}
	hash := w.appendPolicy(p)
	if hash == "" || engine.HashPolicy(p) != hash {
		t.Fatal("stored policy hash mismatch")
	}
	tx, err := w.app.BeginTx(w.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	_, gotHash, err := facts.LatestPolicy(w.ctx, tx, testOrg)
	_ = tx.Rollback(w.ctx)
	if err != nil || gotHash != hash {
		t.Fatalf("LatestPolicy hash = %q, %v; want %q", gotHash, err, hash)
	}
	// Issue a later-key invite using the first hardware key.
	expires := w.clock.Now().Add(5 * time.Minute).Unix()
	inv, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
		Org: testOrg, Actor: "test", PersonID: res.PersonID,
		Nonce: "synced-refusal", Expires: expires,
		Assertions: w.signEnrollAction(first, testOrg, res.PersonID, "synced-refusal", expires, webauthntest.Mutate{}),
	})
	if err != nil {
		t.Fatalf("IssueEnrollInvite: %v", err)
	}
	if _, err := w.linkPerson(inv.URL, "alice"); err != nil {
		t.Fatalf("linkPerson later invite: %v", err)
	}
	token := inviteToken(t, inv.URL)
	proof := w.proofForToken(t, token)
	redeem, err := w.svc.Redeem(w.ctx, token, proof)
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	challenge, _ := base64.RawURLEncoding.DecodeString(redeem.Options.Challenge)
	handle, _ := base64.RawURLEncoding.DecodeString(redeem.Options.UserId)
	synced := newAuthenticator(t, true)
	reg, err := synced.MakeCredential(redeem.Options.RpId, w.origin, challenge, handle)
	if err != nil {
		t.Fatal(err)
	}
	before := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled)
	if _, err := w.svc.FinishEnroll(w.ctx, enroll.RegisterInput{
		InviteToken:       token,
		ChallengeID:       redeem.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(reg.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(reg.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(reg.AttestationObject),
		ProofCookie:       proof,
	}); !errors.Is(err, enroll.ErrSyncedPasskeyNotAllowed) || !errors.Is(err, enroll.ErrForbidden) {
		t.Fatalf("synced FinishEnroll = %v, want ErrSyncedPasskeyNotAllowed/ErrForbidden", err)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != before {
		t.Errorf("refused synced key appended %d credential.enrolled events", got-before)
	}
	var consumed int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id=$1 AND invite_id=$2 AND consumed_at IS NULL`, testOrg, inv.InviteID).Scan(&consumed); err != nil {
		t.Fatal(err)
	}
	if consumed != 1 {
		t.Errorf("refused synced key consumed the invite")
	}
	// The same invite still works with a hardware/device key.
	hardware := newAuthenticator(t, false)
	if _, err := w.registerKey(inv.URL, hardware); err != nil {
		t.Fatalf("registerKey hardware on same invite: %v", err)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != before+1 {
		t.Errorf("credential.enrolled after hardware retry = %d, want %d", got, before+1)
	}
}

func TestS_259_7_FirstPolicyDelayAndLaterKeyWaitChoices(t *testing.T) {
	// First key is usable immediately under both wait choices; later keys wait
	// exactly 24h or zero as the policy says; changing the setting later never
	// changes an existing key's usable_after.
	w := newEnrollWorld(t)
	res := w.bootstrap()
	if _, err := w.linkPerson(res.InviteURL, "alice"); err != nil {
		t.Fatal(err)
	}
	first := newAuthenticator(t, false)
	firstReg, err := w.registerKey(res.InviteURL, first)
	if err != nil {
		t.Fatal(err)
	}
	if !firstReg.Credential.UsableAfter.Equal(firstReg.Credential.EnrolledAt) {
		t.Errorf("first key usable_after = %v, enrolled_at = %v; want equal", firstReg.Credential.UsableAfter, firstReg.Credential.EnrolledAt)
	}
	personID := res.PersonID
	issue := func(auth *webauthntest.Authenticator, nonce string) enroll.IssuedInvite {
		t.Helper()
		expires := w.clock.Now().Add(5 * time.Minute).Unix()
		inv, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
			Org: testOrg, Actor: "test", PersonID: personID, Nonce: nonce, Expires: expires,
			Assertions: w.signEnrollAction(auth, testOrg, personID, nonce, expires, webauthntest.Mutate{}),
		})
		if err != nil {
			t.Fatalf("IssueEnrollInvite %s: %v", nonce, err)
		}
		return inv
	}
	secondInv := issue(first, "wait-default")
	second := newAuthenticator(t, false)
	secondReg, err := w.registerKey(secondInv.URL, second)
	if err != nil {
		t.Fatal(err)
	}
	want24 := time.Unix(w.clock.Now().Unix()+24*60*60, 0).UTC()
	if !secondReg.Credential.UsableAfter.Equal(want24) {
		t.Errorf("default later key usable_after = %v, want %+v", secondReg.Credential.UsableAfter, want24)
	}
	// Switching the policy to no wait does not alter the existing key.
	w.clock.Advance(time.Hour)
	zero := 0
	pZero := checks.M1Policy([]string{personID}, nil)
	quorum := 1
	pZero.Governance = &engine.Governance{Admins: []string{personID}, AdminQuorum: &quorum, EnrollmentDelaySeconds: &zero}
	w.appendPolicy(pZero)
	// Need an invite approved by the usable key after delay? Existing first
	// key is usable now and policy says no wait for new keys.
	thirdInv := issue(first, "wait-zero")
	third := newAuthenticator(t, false)
	thirdReg, err := w.registerKey(thirdInv.URL, third)
	if err != nil {
		t.Fatal(err)
	}
	if !thirdReg.Credential.UsableAfter.Equal(thirdReg.Credential.EnrolledAt) {
		t.Errorf("no-wait later key usable_after = %v, enrolled_at = %v; want equal", thirdReg.Credential.UsableAfter, thirdReg.Credential.EnrolledAt)
	}
	var storedAfterUnix int64
	if err := w.admin.QueryRow(w.ctx, `SELECT usable_after FROM public.credentials WHERE org_id=$1 AND credential_id=$2`, testOrg, secondReg.Credential.CredentialId).Scan(&storedAfterUnix); err != nil {
		t.Fatal(err)
	}
	if storedAfter := time.Unix(storedAfterUnix, 0).UTC(); !storedAfter.Equal(want24) {
		t.Errorf("existing key usable_after changed after policy update: %v, want %v", storedAfter, want24)
	}
	// A policy that sets 24h explicitly still waits exactly 24h for the next key.
	twentyFour := 86400
	p24 := checks.M1Policy([]string{personID}, nil)
	p24.Governance = &engine.Governance{Admins: []string{personID}, AdminQuorum: &quorum, EnrollmentDelaySeconds: &twentyFour}
	w.appendPolicy(p24)
	w.clock.Advance(time.Hour)
	fourthInv := issue(first, "wait-explicit-24h")
	fourthReg, err := w.registerKey(fourthInv.URL, newAuthenticator(t, false))
	if err != nil {
		t.Fatal(err)
	}
	if !fourthReg.Credential.UsableAfter.Equal(time.Unix(w.clock.Now().Unix()+86400, 0).UTC()) {
		t.Errorf("explicit 24h usable_after = %v, want +24h", fourthReg.Credential.UsableAfter)
	}
}

func TestS_259_2_CrossOrgBootstrapRefusedAndLeavesFirstCodeWorking(t *testing.T) {
	w := newEnrollWorld(t)
	res := w.bootstrap()
	firstCode := inviteToken(t, res.InviteURL)
	totalEvents := func() int {
		t.Helper()
		var n int
		if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.events`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	totalRows := func(table string) int {
		t.Helper()
		var n int
		if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.`+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	assertRefused := func(stage, org string) {
		t.Helper()
		beforeEvents := totalEvents()
		beforeGate := totalRows("gate_rp")
		beforePersons := totalRows("persons")
		beforeInvites := totalRows("enroll_invites")
		_, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
			Org: org, GitHubLogin: testLogin, RPID: w.rpID, Origin: w.origin, Now: w.clock.Now,
		})
		if !errors.Is(err, enroll.ErrBootstrapConflict) {
			t.Fatalf("%s: Bootstrap(%q) = %v, want ErrBootstrapConflict", stage, org, err)
		}
		if !strings.Contains(err.Error(), testOrg) || !strings.Contains(err.Error(), org) {
			t.Errorf("%s: error %q does not name configured org %q and requested org %q", stage, err, testOrg, org)
		}
		if got := totalEvents(); got != beforeEvents {
			t.Errorf("%s: events = %d, want unchanged %d", stage, got, beforeEvents)
		}
		if got := totalRows("gate_rp"); got != beforeGate {
			t.Errorf("%s: gate_rp rows = %d, want unchanged %d", stage, got, beforeGate)
		}
		if got := totalRows("persons"); got != beforePersons {
			t.Errorf("%s: persons rows = %d, want unchanged %d", stage, got, beforePersons)
		}
		if got := totalRows("enroll_invites"); got != beforeInvites {
			t.Errorf("%s: enroll_invites rows = %d, want unchanged %d", stage, got, beforeInvites)
		}
	}

	// Before the first key, another org and a case-only variant are refused
	// and the first org's code stays open and usable.
	assertRefused("before first key, other org", "globex")
	assertRefused("before first key, case variant", "Acme")
	if _, err := w.svc.BeginGitHubLink(w.ctx, firstCode); err != nil {
		t.Fatalf("first setup code after refused cross-org bootstrap: %v", err)
	}
	if _, err := w.linkPerson(res.InviteURL, testLogin); err != nil {
		t.Fatalf("linkPerson: %v", err)
	}
	if _, err := w.registerKey(res.InviteURL, newAuthenticator(t, false)); err != nil {
		t.Fatalf("registerKey: %v", err)
	}

	// After the first key the same attempts are still refused, append nothing
	// and do not reopen setup or add another relying-party org.
	assertRefused("after first key, other org", "globex")
	assertRefused("after first key, case variant", "Acme")
	if required, err := w.svc.SetupRequired(w.ctx); err != nil || required {
		t.Errorf("SetupRequired after first key = %v, %v; want false", required, err)
	}
	var gateOrgs []string
	rows, err := w.admin.Query(w.ctx, `SELECT org_id FROM public.gate_rp ORDER BY org_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var org string
		if err := rows.Scan(&org); err != nil {
			t.Fatal(err)
		}
		gateOrgs = append(gateOrgs, org)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(gateOrgs) != 1 || gateOrgs[0] != testOrg {
		t.Errorf("configured gate orgs = %v, want [%s]", gateOrgs, testOrg)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != 1 {
		t.Errorf("credential.enrolled events = %d, want 1", got)
	}
}

func TestS_259_2_ConcurrentFirstRunsDifferentOrgsOnlyOneWins(t *testing.T) {
	w := newEnrollWorld(t)
	// Hold the per-org event-head lock for acme so its bootstrap waits after
	// taking the gate-wide bootstrap lock; the other org must then wait behind
	// it instead of reading an empty gate and writing a second org.
	blockTx, err := w.admin.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blockTx.Rollback(context.Background()) }()
	var seq int64
	var hash []byte
	var writer string
	if err := blockTx.QueryRow(w.ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, testOrg).
		Scan(&seq, &hash, &writer); err != nil {
		t.Fatalf("hold org lock: %v", err)
	}

	type outcome struct {
		org string
		res enroll.BootstrapResult
		err error
	}
	acmeCh := make(chan outcome, 1)
	go func() {
		res, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
			Org: testOrg, GitHubLogin: testLogin, RPID: w.rpID, Origin: w.origin, Now: w.clock.Now,
		})
		acmeCh <- outcome{org: testOrg, res: res, err: err}
	}()
	deadline := time.Now().Add(15 * time.Second)
	for {
		var n int
		if err := w.admin.QueryRow(w.ctx, `
			SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND state = 'active' AND wait_event_type = 'Lock'
			  AND query ILIKE '%mc_lock_head%'`).Scan(&n); err != nil {
			t.Fatalf("query lock waiters: %v", err)
		}
		if n >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for first bootstrap to block on the org lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	globexCh := make(chan outcome, 1)
	go func() {
		res, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
			Org: "globex", GitHubLogin: testLogin, RPID: w.rpID, Origin: w.origin, Now: w.clock.Now,
		})
		globexCh <- outcome{org: "globex", res: res, err: err}
	}()
	// Give the second first run time to reach the gate-wide lock before the
	// held org lock is released.
	time.Sleep(100 * time.Millisecond)
	if err := blockTx.Commit(w.ctx); err != nil {
		t.Fatalf("release org lock: %v", err)
	}

	var acme, globex outcome
	select {
	case acme = <-acmeCh:
	case <-time.After(15 * time.Second):
		t.Fatal("acme bootstrap did not finish")
	}
	select {
	case globex = <-globexCh:
	case <-time.After(15 * time.Second):
		t.Fatal("globex bootstrap did not finish")
	}
	if acme.err != nil {
		t.Fatalf("acme first run = %v, want success", acme.err)
	}
	if !errors.Is(globex.err, enroll.ErrBootstrapConflict) {
		t.Fatalf("globex concurrent first run = %v, want ErrBootstrapConflict", globex.err)
	}

	var gateCount, otherEvents, otherPersons, otherInvites int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.gate_rp`).Scan(&gateCount); err != nil {
		t.Fatal(err)
	}
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.gate_rp WHERE org_id <> $1`, testOrg).Scan(&otherEvents); err != nil {
		t.Fatal(err)
	}
	if gateCount != 1 || otherEvents != 0 {
		t.Errorf("gate_rp rows = %d, other orgs = %d; want one org", gateCount, otherEvents)
	}
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.events WHERE org_id <> $1`, testOrg).Scan(&otherEvents); err != nil {
		t.Fatal(err)
	}
	if otherEvents != 0 {
		t.Errorf("events for other orgs = %d, want 0", otherEvents)
	}
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.persons WHERE org_id <> $1`, testOrg).Scan(&otherPersons); err != nil {
		t.Fatal(err)
	}
	if otherPersons != 0 {
		t.Errorf("persons for other orgs = %d, want 0", otherPersons)
	}
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id <> $1`, testOrg).Scan(&otherInvites); err != nil {
		t.Fatal(err)
	}
	if otherInvites != 0 {
		t.Errorf("invites for other orgs = %d, want 0", otherInvites)
	}
	if _, err := w.svc.BeginGitHubLink(w.ctx, inviteToken(t, acme.res.InviteURL)); err != nil {
		t.Fatalf("winning setup code does not work: %v", err)
	}
}

func TestS_259_5_ConcurrentSetupCodeFinishesAndRerunsEnrollOneKey(t *testing.T) {
	t.Run("simultaneous finishes", func(t *testing.T) {
		for round := 0; round < 3; round++ {
			w := newEnrollWorld(t)
			res := w.bootstrap()
			if _, err := w.linkPerson(res.InviteURL, testLogin); err != nil {
				t.Fatalf("round %d linkPerson: %v", round, err)
			}
			const finishes = 6
			inputs := make([]enroll.RegisterInput, finishes)
			for i := range inputs {
				inputs[i] = w.registerInputForInvite(res.InviteURL, newAuthenticator(t, false))
			}
			start := make(chan struct{})
			var wg sync.WaitGroup
			errs := make(chan error, finishes)
			for _, in := range inputs {
				wg.Add(1)
				go func(input enroll.RegisterInput) {
					defer wg.Done()
					<-start
					_, err := w.svc.FinishEnroll(w.ctx, input)
					errs <- err
				}(in)
			}
			close(start)
			wg.Wait()
			close(errs)
			success := 0
			for err := range errs {
				if err == nil {
					success++
				} else if !errors.Is(err, enroll.ErrInviteUnavailable) {
					t.Errorf("round %d failed finish = %v, want ErrInviteUnavailable", round, err)
				}
			}
			if success != 1 {
				t.Fatalf("round %d simultaneous finishes success=%d, want exactly 1", round, success)
			}
			if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != 1 {
				t.Errorf("round %d credential.enrolled events = %d, want 1", round, got)
			}
			if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypePolicyVersion); got != 1 {
				t.Errorf("round %d policy.version events = %d, want 1", round, got)
			}
			var open int
			if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id=$1 AND kind='bootstrap' AND consumed_at IS NULL`, testOrg).Scan(&open); err != nil {
				t.Fatal(err)
			}
			if open != 0 {
				t.Errorf("round %d open bootstrap invites = %d, want 0", round, open)
			}
		}
	})

	t.Run("simultaneous finishes and reruns", func(t *testing.T) {
		for round := 0; round < 3; round++ {
			w := newEnrollWorld(t)
			res := w.bootstrap()
			code1 := inviteToken(t, res.InviteURL)
			// (staggered finish-wins variant below)
			if _, err := w.linkPerson(res.InviteURL, testLogin); err != nil {
				t.Fatalf("round %d linkPerson: %v", round, err)
			}
			const finishes = 6
			const reruns = 2
			inputs := make([]enroll.RegisterInput, finishes)
			for i := range inputs {
				inputs[i] = w.registerInputForInvite(res.InviteURL, newAuthenticator(t, false))
			}
			type bootOutcome struct {
				res enroll.BootstrapResult
				err error
			}
			bootCh := make(chan bootOutcome, reruns)
			errs := make(chan error, finishes)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for _, in := range inputs {
				wg.Add(1)
				go func(input enroll.RegisterInput) {
					defer wg.Done()
					<-start
					_, err := w.svc.FinishEnroll(w.ctx, input)
					errs <- err
				}(in)
			}
			for i := 0; i < reruns; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					bres, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
						Org: testOrg, GitHubLogin: testLogin, RPID: w.rpID, Origin: w.origin,
						Now: w.clock.Now, InviteTTL: 15 * time.Minute,
					})
					bootCh <- bootOutcome{res: bres, err: err}
				}()
			}
			close(start)
			wg.Wait()
			close(errs)
			close(bootCh)
			success := 0
			for err := range errs {
				if err == nil {
					success++
				} else if !errors.Is(err, enroll.ErrInviteUnavailable) {
					t.Errorf("round %d failed finish = %v, want ErrInviteUnavailable", round, err)
				}
			}
			if success > 1 {
				t.Fatalf("round %d simultaneous finishes success=%d, want at most 1", round, success)
			}
			rerunSuccess := 0
			for o := range bootCh {
				if o.err == nil {
					rerunSuccess++
					if o.res.InviteURL == "" {
						t.Errorf("round %d successful rerun issued no setup link", round)
					}
				} else if !errors.Is(o.err, enroll.ErrBootstrapConflict) {
					t.Errorf("round %d rerun = %v, want nil or ErrBootstrapConflict", round, o.err)
				}
			}
			if success == 1 && rerunSuccess != 0 {
				t.Fatalf("round %d finish enrolled a key but %d rerun(s) still succeeded; setup reopened", round, rerunSuccess)
			}
			if success == 0 && rerunSuccess != reruns {
				t.Fatalf("round %d no finish succeeded and rerun successes = %d, want %d", round, rerunSuccess, reruns)
			}
			if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != success {
				t.Errorf("round %d credential.enrolled events = %d, want %d", round, got, success)
			}
			if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypePolicyVersion); got != success {
				t.Errorf("round %d policy.version events = %d, want %d", round, got, success)
			}
			var open int
			if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id=$1 AND kind='bootstrap' AND consumed_at IS NULL`, testOrg).Scan(&open); err != nil {
				t.Fatal(err)
			}
			wantOpen := 1 - success
			if open != wantOpen {
				t.Errorf("round %d open bootstrap invites = %d, want %d", round, open, wantOpen)
			}
			hash1 := sha256.Sum256([]byte(code1))
			var closedFirst int
			if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id=$1 AND kind='bootstrap' AND token_hash=$2 AND consumed_at IS NOT NULL`, testOrg, hash1[:]).Scan(&closedFirst); err != nil {
				t.Fatal(err)
			}
			if closedFirst != 1 {
				t.Errorf("round %d first setup code was not closed/consumed", round)
			}
			required, err := w.svc.SetupRequired(w.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if required != (success == 0) {
				t.Errorf("round %d SetupRequired = %v, want %v", round, required, success == 0)
			}
		}
	})

	t.Run("staggered finish wins", func(t *testing.T) {
		for round := 0; round < 3; round++ {
			w := newEnrollWorld(t)
			res := w.bootstrap()
			if _, err := w.linkPerson(res.InviteURL, testLogin); err != nil {
				t.Fatalf("round %d linkPerson: %v", round, err)
			}
			input := w.registerInputForInvite(res.InviteURL, newAuthenticator(t, false))

			// Hold the per-org event-head lock. Start the finish first so it
			// queues for the lock, then start the rerun behind it; when the
			// lock is released the finish wins and the rerun is refused.
			blockTx, err := w.admin.Begin(w.ctx)
			if err != nil {
				t.Fatal(err)
			}
			var seq int64
			var hash []byte
			var writer string
			if err := blockTx.QueryRow(w.ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, testOrg).
				Scan(&seq, &hash, &writer); err != nil {
				_ = blockTx.Rollback(context.Background())
				t.Fatalf("hold org lock: %v", err)
			}
			waitLockWaiters := func(want int) {
				t.Helper()
				deadline := time.Now().Add(15 * time.Second)
				for {
					var n int
					if err := w.admin.QueryRow(w.ctx, `
						SELECT count(*) FROM pg_stat_activity
						WHERE datname = current_database() AND state = 'active' AND wait_event_type = 'Lock'
						  AND query ILIKE '%mc_lock_head%'`).Scan(&n); err != nil {
						t.Fatalf("query lock waiters: %v", err)
					}
					if n >= want {
						return
					}
					if time.Now().After(deadline) {
						t.Fatalf("timed out waiting for %d lock waiters, have %d", want, n)
					}
					time.Sleep(10 * time.Millisecond)
				}
			}

			finishCh := make(chan error, 1)
			go func() {
				_, err := w.svc.FinishEnroll(w.ctx, input)
				finishCh <- err
			}()
			waitLockWaiters(1)

			type bootOutcome struct {
				res enroll.BootstrapResult
				err error
			}
			bootCh := make(chan bootOutcome, 1)
			go func() {
				bres, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
					Org: testOrg, GitHubLogin: testLogin, RPID: w.rpID, Origin: w.origin,
					Now: w.clock.Now, InviteTTL: 15 * time.Minute,
				})
				bootCh <- bootOutcome{res: bres, err: err}
			}()
			waitLockWaiters(2)
			if err := blockTx.Commit(w.ctx); err != nil {
				t.Fatalf("release org lock: %v", err)
			}

			select {
			case err := <-finishCh:
				if err != nil {
					t.Fatalf("round %d staggered finish = %v, want success", round, err)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("staggered finish did not complete")
			}
			select {
			case out := <-bootCh:
				if !errors.Is(out.err, enroll.ErrBootstrapConflict) {
					t.Fatalf("round %d rerun after winning finish = %v, want ErrBootstrapConflict", round, out.err)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("staggered rerun did not complete")
			}
			if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != 1 {
				t.Errorf("round %d credential.enrolled events = %d, want 1", round, got)
			}
			if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypePolicyVersion); got != 1 {
				t.Errorf("round %d policy.version events = %d, want 1", round, got)
			}
			var open int
			if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id=$1 AND kind='bootstrap' AND consumed_at IS NULL`, testOrg).Scan(&open); err != nil {
				t.Fatal(err)
			}
			if open != 0 {
				t.Errorf("round %d open bootstrap invites = %d, want 0", round, open)
			}
			if required, err := w.svc.SetupRequired(w.ctx); err != nil || required {
				t.Errorf("round %d SetupRequired = %v, %v; want false", round, required, err)
			}
		}
	})
}

func TestS_259_2_FirstRunRejectsOrgWithSurroundingSpaces(t *testing.T) {
	for _, org := range []string{" acme", "acme ", " acme ", "\tacme\n"} {
		w := newEnrollWorld(t)
		_, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
			Org: org, GitHubLogin: testLogin, RPID: w.rpID, Origin: w.origin, Now: w.clock.Now,
		})
		if !errors.Is(err, enroll.ErrInvalidParameter) {
			t.Fatalf("first run --org %q = %v, want ErrInvalidParameter", org, err)
		}
		var gates, persons, invites int
		if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.gate_rp`).Scan(&gates); err != nil {
			t.Fatal(err)
		}
		if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.persons`).Scan(&persons); err != nil {
			t.Fatal(err)
		}
		if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.enroll_invites`).Scan(&invites); err != nil {
			t.Fatal(err)
		}
		if gates != 0 || persons != 0 || invites != 0 {
			t.Errorf("refused --org %q wrote gate=%d persons=%d invites=%d, want 0", org, gates, persons, invites)
		}
	}
	// Once the gate is configured, a surrounding-space variant is refused as a
	// cross-org conflict and leaves the configured org intact.
	w := newEnrollWorld(t)
	w.bootstrap()
	for _, org := range []string{" acme", "acme ", " acme "} {
		_, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
			Org: org, GitHubLogin: testLogin, RPID: w.rpID, Origin: w.origin, Now: w.clock.Now,
		})
		if !errors.Is(err, enroll.ErrBootstrapConflict) {
			t.Errorf("configured gate with --org %q = %v, want ErrBootstrapConflict", org, err)
		}
	}
	var gates int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.gate_rp`).Scan(&gates); err != nil {
		t.Fatal(err)
	}
	var configured string
	if err := w.admin.QueryRow(w.ctx, `SELECT org_id FROM public.gate_rp`).Scan(&configured); err != nil {
		t.Fatal(err)
	}
	if gates != 1 || configured != testOrg {
		t.Errorf("gate_rp = %d row(s), org %q; want [acme]", gates, configured)
	}
}
