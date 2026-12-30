package enroll_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_54_1_BootstrapInviteHashExpiryAndRefusals(t *testing.T) {
	w := newEnrollWorld(t)
	res := w.bootstrap()
	token := inviteToken(t, res.InviteURL)
	if res.InviteID == "" || res.PersonID == "" {
		t.Fatalf("bootstrap result incomplete: %+v", res)
	}
	if !res.ExpiresAt.Equal(w.clock.Now().Add(15 * time.Minute)) {
		t.Errorf("bootstrap expiry = %v, want +15m", res.ExpiresAt)
	}
	// gate.rp_configured recorded once; first admin person created; invite
	// stored only as a SHA-256 hash.
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeGateRPConfigured); got != 1 {
		t.Errorf("gate.rp_configured events = %d, want 1", got)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypePersonAdded); got != 1 {
		t.Errorf("person.added events = %d, want 1", got)
	}
	hash := sha256HexBytes(token)
	var storedHash []byte
	var kind string
	if err := w.admin.QueryRow(w.ctx, `SELECT token_hash, kind FROM public.enroll_invites WHERE org_id=$1 AND invite_id=$2`, testOrg, res.InviteID).Scan(&storedHash, &kind); err != nil {
		t.Fatalf("load invite row: %v", err)
	}
	if !bytes.Equal(storedHash, hash) {
		t.Errorf("stored invite hash does not equal sha256(token)")
	}
	if kind != "bootstrap" {
		t.Errorf("invite kind = %q, want bootstrap", kind)
	}
	var leaked int
	if err := w.admin.QueryRow(w.ctx, `
		SELECT count(*) FROM public.events
		WHERE org_id=$1 AND strpos(convert_from(body, 'UTF8'), $2) > 0`, testOrg, token).Scan(&leaked); err != nil {
		t.Fatalf("scan events for token: %v", err)
	}
	if leaked != 0 {
		t.Errorf("plaintext invite token appears in %d event bodies", leaked)
	}
	var inviteLeaked int
	if err := w.admin.QueryRow(w.ctx, `
		SELECT count(*) FROM public.enroll_invites
		WHERE org_id=$1 AND (strpos(invite_id, $2) > 0 OR strpos(person_id, $2) > 0)`, testOrg, token).Scan(&inviteLeaked); err != nil {
		t.Fatal(err)
	}
	if inviteLeaked != 0 {
		t.Errorf("plaintext invite token appears in invite identifiers")
	}

	// Before any key exists, rerunning bootstrap closes the earlier setup code
	// and issues a new one for the same first admin without writing an event.
	res2, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
		Org: testOrg, GitHubLogin: "bob", RPID: w.rpID, Origin: w.origin, Now: w.clock.Now,
	})
	if err != nil {
		t.Fatalf("rerun bootstrap before first key: %v", err)
	}
	if res2.InviteID == res.InviteID || res2.PersonID != res.PersonID || res2.Code == res.Code {
		t.Errorf("rerun bootstrap = %+v, want new invite/code for same person %s", res2, res.PersonID)
	}
	if _, err := w.svc.BeginGitHubLink(w.ctx, token); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("old setup code after rerun = %v, want ErrUnauthenticated", err)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeGateRPConfigured); got != 1 {
		t.Errorf("gate.rp_configured events after rerun = %d, want 1", got)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypePersonAdded); got != 1 {
		t.Errorf("person.added events after rerun = %d, want 1", got)
	}
	// A different RP still refuses before or after setup.
	if _, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
		Org: testOrg, GitHubLogin: testLogin, RPID: "other.example.com", Origin: "https://other.example.com",
		Now: w.clock.Now,
	}); !errors.Is(err, enroll.ErrBootstrapConflict) {
		t.Errorf("rerun with different RP = %v, want ErrBootstrapConflict", err)
	}
	// Dev AllowInitialized on a stack without keys also issues a fresh code
	// (old codes stay closed); only a fully initialized stack is a no-op.
	res3, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
		Org: testOrg, GitHubLogin: testLogin, RPID: w.rpID, Origin: w.origin,
		Now: w.clock.Now, AllowInitialized: true,
	})
	if err != nil || res3.InviteURL == "" {
		t.Errorf("AllowInitialized before first key = %+v, %v; want a fresh setup code", res3, err)
	}
	res = res3
	token = inviteToken(t, res.InviteURL)

	// Expired invite is refused by every public invite operation.
	expiredWorld := newEnrollWorld(t)
	expiredRes := expiredWorld.bootstrap()
	expiredWorld.clock.Advance(16 * time.Minute)
	expiredToken := inviteToken(t, expiredRes.InviteURL)
	if _, err := expiredWorld.svc.BeginGitHubLink(expiredWorld.ctx, expiredToken); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("BeginGitHubLink expired = %v, want ErrUnauthenticated", err)
	}
	if _, err := expiredWorld.svc.Redeem(expiredWorld.ctx, expiredToken, ""); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("Redeem expired = %v, want ErrUnauthenticated", err)
	}
	if _, err := expiredWorld.svc.FinishEnroll(expiredWorld.ctx, enroll.RegisterInput{
		InviteToken:       expiredToken,
		ChallengeID:       "chl_" + strings.Repeat("0", 32),
		CredentialID:      "AQID",
		ClientDataJSON:    "e30",
		AttestationObject: "AQID",
		ProofCookie:       "",
	}); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("FinishEnroll expired = %v, want ErrUnauthenticated", err)
	}
	if got := countEvents(t, expiredWorld.admin, expiredWorld.ctx, testOrg, facts.TypePersonGitHubLinked); got != 0 {
		t.Errorf("expired invite appended %d person.github_linked events", got)
	}

	// Unknown valid-format token is unauthenticated; malformed token is invalid.
	unknown := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x7f}, 32))
	if _, err := w.svc.BeginGitHubLink(w.ctx, unknown); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("BeginGitHubLink unknown = %v, want ErrUnauthenticated", err)
	}
	if _, err := w.svc.BeginGitHubLink(w.ctx, "short"); !errors.Is(err, enroll.ErrInvalidParameter) {
		t.Errorf("BeginGitHubLink malformed = %v, want ErrInvalidParameter", err)
	}
}

func TestS_54_1_OAuthGitHubLinkAndFirstKey(t *testing.T) {
	w := newEnrollWorld(t)
	res := w.bootstrap()
	personID := res.PersonID

	// OAuth refusal paths: wrong state, tampered/missing cookie, expired
	// cookie, wrong GitHub persona, wrong PKCE exchange. None change state.
	token := inviteToken(t, res.InviteURL)
	begin, err := w.svc.BeginGitHubLink(w.ctx, token)
	if err != nil {
		t.Fatalf("BeginGitHubLink: %v", err)
	}
	if !strings.HasPrefix(begin.AuthorizeURL, w.gh.URL+"/login/oauth/authorize?") {
		t.Errorf("authorize URL = %q", begin.AuthorizeURL)
	}
	if strings.Contains(begin.AuthorizeURL, "scope=") {
		t.Errorf("authorize URL requests scopes: %q", begin.AuthorizeURL)
	}
	if !strings.Contains(begin.AuthorizeURL, "code_challenge_method=S256") ||
		!strings.Contains(begin.AuthorizeURL, "code_challenge=") {
		t.Errorf("authorize URL missing PKCE S256: %q", begin.AuthorizeURL)
	}
	callback := w.gh.OAuthSignIn(t, begin.AuthorizeURL, "bob")
	code, state := callback.Query().Get("code"), callback.Query().Get("state")
	if _, err := w.svc.FinishGitHubLink(w.ctx, token, code, state, begin.CookieValue); !errors.Is(err, enroll.ErrForbidden) {
		t.Errorf("wrong GitHub persona finish = %v, want ErrForbidden", err)
	}
	if _, err := w.svc.FinishGitHubLink(w.ctx, token, code, "wrong-state", begin.CookieValue); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("state mismatch finish = %v, want ErrUnauthenticated", err)
	}
	if _, err := w.svc.FinishGitHubLink(w.ctx, token, "code", state, ""); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("missing cookie finish = %v, want ErrUnauthenticated", err)
	}
	if _, err := w.svc.FinishGitHubLink(w.ctx, token, "code", state, begin.CookieValue+"tamper"); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("tampered cookie finish = %v, want ErrUnauthenticated", err)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypePersonGitHubLinked); got != 0 {
		t.Errorf("refused OAuth appended %d person.github_linked events", got)
	}
	// Expired OAuth cookie is refused (fresh begin, then advance clock).
	begin2, err := w.svc.BeginGitHubLink(w.ctx, token)
	if err != nil {
		t.Fatalf("BeginGitHubLink fresh: %v", err)
	}
	cb2 := w.gh.OAuthSignIn(t, begin2.AuthorizeURL, "alice")
	w.clock.Advance(11 * time.Minute)
	if _, err := w.svc.FinishGitHubLink(w.ctx, token, cb2.Query().Get("code"), cb2.Query().Get("state"), begin2.CookieValue); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("expired OAuth cookie finish = %v, want ErrUnauthenticated", err)
	}
	w.clock.Advance(-11 * time.Minute)

	// Happy path: alice matches the approved login; person.github_linked is
	// appended once, and the OAuth token never appears in events or tables.
	person, err := w.linkPerson(res.InviteURL, "alice")
	if err != nil {
		t.Fatalf("linkPerson alice: %v", err)
	}
	if person.PersonId != personID || person.GithubLogin != "alice" ||
		person.GithubId == nil || *person.GithubId != w.users["alice"].ID {
		t.Errorf("linked person = %+v", person)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypePersonGitHubLinked); got != 1 {
		t.Errorf("person.github_linked events = %d, want 1", got)
	}
	var linkedEvCount int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.events WHERE strpos(convert_from(body, 'UTF8'), 'ghu_') > 0`).Scan(&linkedEvCount); err != nil {
		t.Fatal(err)
	}
	if linkedEvCount != 0 {
		t.Errorf("OAuth token material appears in events")
	}

	// Redeem returns WebAuthn creation options from gate_rp.
	redeem, err := w.svc.Redeem(w.ctx, token, w.proofForToken(t, token))
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	if redeem.Options.RpId != testRPID || redeem.Options.Attestation != "none" ||
		redeem.Options.ResidentKey != "required" || redeem.Options.UserVerification != "required" ||
		redeem.Options.TimeoutMs != 60000 || len(redeem.Options.Challenge) != 43 ||
		!redeem.ExpiresAt.Equal(w.clock.Now().Add(10*time.Minute)) {
		t.Errorf("redeem options = %+v expires=%v", redeem.Options, redeem.ExpiresAt)
	}
	if redeem.Options.ExcludeCredentialIds == nil || len(redeem.Options.ExcludeCredentialIds) != 0 {
		t.Errorf("first key exclude list = %v, want empty array", redeem.Options.ExcludeCredentialIds)
	}

	// Register the first key; usable_after == enrolled_at (zero delay).
	auth := newAuthenticator(t, false)
	regResp, err := w.registerKey(res.InviteURL, auth)
	if err != nil {
		t.Fatalf("FinishEnroll first key: %v", err)
	}
	if !regResp.Credential.UsableAfter.Equal(regResp.Credential.EnrolledAt) {
		t.Errorf("first key usable_after = %v, enrolled_at = %v; want equal", regResp.Credential.UsableAfter, regResp.Credential.EnrolledAt)
	}
	if regResp.Credential.Status != "active" || regResp.Credential.Algorithm != "ES256" ||
		regResp.Credential.SignCount != 0 || regResp.Credential.RevokedAt != nil {
		t.Errorf("credential summary = %+v", regResp.Credential)
	}
	if regResp.Person.GithubLogin != "alice" || regResp.Person.PersonId != personID {
		t.Errorf("registered person = %+v", regResp.Person)
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != 1 {
		t.Errorf("credential.enrolled events = %d, want 1", got)
	}
	enrolledPayload := latestEventPayload(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled)
	if int64(enrolledPayload["usable_after"].(float64)) != w.clock.Now().Unix() {
		t.Errorf("credential.enrolled usable_after = %v, want %d", enrolledPayload["usable_after"], w.clock.Now().Unix())
	}

	// The bootstrap transaction seeded the first policy with the first person
	// id as approver, the first person as admin, quorum 1 and default 24h
	// delay.
	tx, err := w.app.BeginTx(w.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	policy, policyHash, err := facts.LatestPolicy(w.ctx, tx, testOrg)
	if err != nil {
		t.Fatalf("LatestPolicy: %v", err)
	}
	if policyHash == "" || len(policy.Release.Approvers) != 1 || policy.Release.Approvers[0] != personID {
		t.Errorf("first policy approvers = %v hash=%s, want [%s]", policy.Release.Approvers, policyHash, personID)
	}
	if policy.Governance == nil || len(policy.Governance.Admins) != 1 || policy.Governance.Admins[0] != personID ||
		policy.Governance.AdminQuorum == nil || *policy.Governance.AdminQuorum != 1 {
		t.Errorf("first policy governance = %+v", policy.Governance)
	}
	if policy.Governance.EnrollmentDelaySeconds != nil || policy.EnrollmentDelay() != 24*60*60 {
		t.Errorf("first policy default delay = %d, want 24h", policy.EnrollmentDelay())
	}
	if !policy.Release.AllowSyncedPasskeys {
		t.Errorf("first policy allow_synced_passkeys = false, want true on new installs")
	}
	_ = tx.Rollback(w.ctx)

	// First key signs the first policy digest (purpose proposal, action =
	// policy hash) through the shared assertion recorder.
	assertFirstPolicySigned(t, w, auth, regResp.Credential.CredentialId)

	// Consumed invite is unauthenticated on reuse; consumed challenge is
	// conflict if the invite were still valid (tested separately).
	if _, err := w.svc.Redeem(w.ctx, token, w.proofForToken(t, token)); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("Redeem reused invite = %v, want ErrUnauthenticated", err)
	}
	if _, err := w.svc.BeginGitHubLink(w.ctx, token); !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("BeginGitHubLink reused invite = %v, want ErrUnauthenticated", err)
	}
}
