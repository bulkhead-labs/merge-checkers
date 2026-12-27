package httpapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3/mds3test"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

type s61HTTPWorld struct {
	t        *testing.T
	admin    *pgxpool.Pool
	ctx      context.Context
	clock    *fakeClock
	svc      *enroll.Service
	oauth    *github.OAuth
	gh       *ghfaketest.Env
	verifier *mds3.Verifier
	srvURL   string
	personID string
	auth1    *webauthntest.Authenticator
	origin   string
	rpID     string
	aaguid   [16]byte
	attInter *mds3test.Cert
}

const s61HTTPKnownAAGUIDHex = "61616161616161616161616161616161"

func s61HTTPWindow() (time.Time, time.Time) {
	now := time.Now().UTC()
	return now.Add(-24 * time.Hour), now.Add(48 * time.Hour)
}

func newS61HTTPWorld(t *testing.T) *s61HTTPWorld {
	t.Helper()
	admin, app, ctx := testDB(t)
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	gh := ghfaketest.Start(t)
	gh.User(t, "alice")
	gh.User(t, "bob")
	appGH := gh.NewApp(t, ghfaketest.DesignPermissions())
	redirect := httpOrigin + "/enroll/github/callback"
	clientID, secret := gh.EnableOAuth(t, appGH, []string{redirect})
	oauth, err := github.NewOAuth(gh.APIURL, gh.URL, clientID, []byte(secret), nil)
	if err != nil {
		t.Fatal(err)
	}
	notBefore, notAfter := s61HTTPWindow()
	rootNotBefore, rootNotAfter := notBefore.AddDate(-1, 0, 0), notAfter.AddDate(1, 0, 0)
	mdsRoot := mds3test.NewRoot(t, "Synthetic HTTP MDS Root", rootNotBefore, rootNotAfter)
	mdsSigner := mdsRoot.Issue(t, mds3test.IssueOptions{CN: "Synthetic HTTP MDS Signer", NotBefore: notBefore, NotAfter: notAfter})
	attRoot := mds3test.NewRoot(t, "Synthetic HTTP Attestation Root", rootNotBefore, rootNotAfter)
	attInter := attRoot.Issue(t, mds3test.IssueOptions{CN: "Synthetic HTTP Attestation Intermediate", IsCA: true, NotBefore: notBefore, NotAfter: notAfter})
	aaguid := [16]byte{0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61}
	blob := mds3test.SignBlob(t, mds3test.BlobSpec{
		NextUpdate: clock.Now().AddDate(0, 1, 0).Format("2006-01-02"),
		Entries: []mds3test.EntrySpec{{
			AAGUID:    mds3test.UUID(aaguid),
			RootCerts: [][]byte{attRoot.DER},
		}},
	}, mdsSigner, "ES256")
	path := filepath.Join(t.TempDir(), "mds3-blob.jwt")
	mds3test.WriteFile(t, path, blob)
	verifier := mds3.NewVerifier(path, mds3test.Pool(mdsRoot))
	svc := enroll.NewService(app, enroll.Options{
		Now: clock.Now, OAuth: oauth, InviteTTL: 15 * time.Minute,
		ChallengeTTL: 10 * time.Minute, OAuthCookieTTL: 10 * time.Minute, MDS3: verifier,
	})
	res, err := enroll.Bootstrap(ctx, app, enroll.BootstrapOptions{
		Org: "acme", Actor: "init", GitHubLogin: "alice",
		RPID: httpRPID, Origin: httpOrigin, Now: clock.Now, InviteTTL: 15 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	token := inviteTokenFromURL(t, res.InviteURL)
	begin, err := svc.BeginGitHubLink(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	callback := gh.OAuthSignIn(t, begin.AuthorizeURL, "alice")
	fin, err := svc.FinishGitHubLink(ctx, token, callback.Query().Get("code"), callback.Query().Get("state"), begin.CookieValue)
	if err != nil {
		t.Fatalf("FinishGitHubLink: %v", err)
	}
	redeem, err := svc.Redeem(ctx, token, fin.ProofCookieValue)
	if err != nil {
		t.Fatal(err)
	}
	challenge, _ := base64.RawURLEncoding.DecodeString(redeem.Options.Challenge)
	handle, _ := base64.RawURLEncoding.DecodeString(redeem.Options.UserId)
	auth1, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth1.MakeCredential(redeem.Options.RpId, httpOrigin, challenge, handle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FinishEnroll(ctx, enroll.RegisterInput{
		InviteToken:       token,
		ChallengeID:       redeem.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(reg.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(reg.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(reg.AttestationObject),
		ProofCookie:       fin.ProofCookieValue,
	}); err != nil {
		t.Fatalf("first FinishEnroll: %v", err)
	}

	p := checks.M1Policy([]string{"alice"}, nil)
	p.Release.AAGUIDs = []string{s61HTTPKnownAAGUIDHex}
	quorum := 1
	delay := 0
	p.Governance = &engine.Governance{Admins: []string{res.PersonID}, AdminQuorum: &quorum, EnrollmentDelaySeconds: &delay}
	hash := engine.HashPolicy(p)
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	log := events.NewLog(append(keys.Projectors(), flow.Projectors()...)...)
	log.Clock = clock.Now
	if _, err := log.Append(ctx, tx, "acme", events.Draft{
		Type: facts.TypePolicyVersion, Actor: "test", Subject: hash, Payload: facts.PolicyVersion{Policy: p},
	}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	srv := apitest.NewServer(t, app, httpapi.Options{
		Now: clock.Now, OAuth: oauth, InviteTTL: 15 * time.Minute,
		EnrollChallengeTTL: 10 * time.Minute, OAuthCookieTTL: 10 * time.Minute, MDS3: verifier,
	})
	return &s61HTTPWorld{
		t: t, admin: admin, ctx: ctx, clock: clock, svc: svc, oauth: oauth, gh: gh,
		verifier: verifier, srvURL: srv.URL, personID: res.PersonID, auth1: auth1,
		origin: httpOrigin, rpID: httpRPID, aaguid: aaguid, attInter: attInter,
	}
}

func inviteTokenFromURL(t *testing.T, inviteURL string) string {
	t.Helper()
	if prefix := httpOrigin + "/enroll#token="; len(inviteURL) > len(prefix) && inviteURL[:len(prefix)] == prefix {
		return inviteURL[len(prefix):]
	}
	prefix := httpOrigin + "/create-organization#code="
	if len(inviteURL) <= len(prefix) || inviteURL[:len(prefix)] != prefix {
		t.Fatalf("invite URL %q", inviteURL)
	}
	code, ok := enroll.NormalizeSetupCode(inviteURL[len(prefix):])
	if !ok {
		t.Fatalf("setup code in %q is invalid", inviteURL)
	}
	return code
}

func (w *s61HTTPWorld) issueInvite(nonce string) string {
	w.t.Helper()
	expires := w.clock.Now().Add(5 * time.Minute).Unix()
	action := enroll.EnrollAction{Action: "key.enroll", Org: "acme", PersonID: w.personID, Nonce: nonce, Expires: expires}
	digest, err := action.Digest()
	if err != nil {
		w.t.Fatal(err)
	}
	assertion, err := w.auth1.GetAssertion(w.rpID, w.origin, digest[:], webauthntest.Mutate{})
	if err != nil {
		w.t.Fatal(err)
	}
	inv, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
		Org: "acme", Actor: "test", PersonID: w.personID,
		Nonce: nonce, Expires: expires,
		Assertions: []enroll.AssertionInput{{
			CredentialID: assertion.CredentialID, AuthenticatorData: assertion.AuthenticatorData,
			ClientDataJSON: assertion.ClientDataJSON, Signature: assertion.Signature, UserHandle: assertion.UserHandle,
		}},
	})
	if err != nil {
		w.t.Fatalf("IssueEnrollInvite: %v", err)
	}
	return inviteTokenFromURL(w.t, inv.URL)
}

func (w *s61HTTPWorld) directAuth() *webauthntest.Authenticator {
	w.t.Helper()
	notBefore, notAfter := s61HTTPWindow()
	leaf := w.attInter.Issue(w.t, mds3test.IssueOptions{
		CN: "Synthetic HTTP Attestation Leaf", AAGUID: &w.aaguid, NotBefore: notBefore, NotAfter: notAfter,
	})
	auth, err := webauthntest.New(webauthntest.Options{
		AAGUID: w.aaguid, UV: true, UP: true, CounterStep: 1,
		Format: webauthntest.FormatPacked,
		X5C:    &webauthntest.X5C{Chain: [][]byte{leaf.DER, w.attInter.DER}, Signer: leaf.Key, Alg: -7},
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return auth
}

func (w *s61HTTPWorld) post(path string, body any, cookies ...*http.Cookie) (*http.Response, []byte) {
	w.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		w.t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(w.ctx, http.MethodPost, w.srvURL+path, bytes.NewReader(raw))
	if err != nil {
		w.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

// proofCookie completes the real GitHub sign-in for an invite as alice (the
// already-linked person) and returns the sealed browser proof cookie.
func (w *s61HTTPWorld) proofCookie(invite string) *http.Cookie {
	w.t.Helper()
	resp, data := w.post("/v1/enroll/github/start", map[string]string{"invite_token": invite})
	if resp.StatusCode != http.StatusOK {
		w.t.Fatalf("github start status=%d body=%s", resp.StatusCode, data)
	}
	var begin apigen.EnrollGitHubStartResponse
	if err := json.Unmarshal(data, &begin); err != nil {
		w.t.Fatal(err)
	}
	oauthCookie := responseCookie(w.t, resp, enroll.OAuthCookieName)
	if oauthCookie == nil {
		w.t.Fatal("github start did not set OAuth cookie")
	}
	callback := w.gh.OAuthSignIn(w.t, begin.AuthorizeUrl, "alice")
	resp, data = w.post("/v1/enroll/github/finish", map[string]string{
		"invite_token": invite, "code": callback.Query().Get("code"), "state": callback.Query().Get("state"),
	}, oauthCookie)
	if resp.StatusCode != http.StatusOK {
		w.t.Fatalf("github finish status=%d body=%s", resp.StatusCode, data)
	}
	return requireProofCookie(w.t, resp)
}

func (w *s61HTTPWorld) registerBody(token string, redeem apigen.EnrollRedeemResponse, auth *webauthntest.Authenticator) apigen.EnrollRegisterRequest {
	w.t.Helper()
	challenge, _ := base64.RawURLEncoding.DecodeString(redeem.Options.Challenge)
	handle, _ := base64.RawURLEncoding.DecodeString(redeem.Options.UserId)
	reg, err := auth.MakeCredential(redeem.Options.RpId, w.origin, challenge, handle)
	if err != nil {
		w.t.Fatal(err)
	}
	return apigen.EnrollRegisterRequest{
		InviteToken: token,
		ChallengeId: redeem.ChallengeId,
		Attestation: apigen.WebAuthnAttestation{
			CredentialId:      base64.RawURLEncoding.EncodeToString(reg.CredentialID),
			ClientDataJson:    base64.RawURLEncoding.EncodeToString(reg.ClientDataJSON),
			AttestationObject: base64.RawURLEncoding.EncodeToString(reg.AttestationObject),
		},
	}
}

func TestS_61_1_HTTPDirectAttestationOptionAndAllowlistedEnrollment(t *testing.T) {
	w := newS61HTTPWorld(t)
	invite := w.issueInvite("s61-http-direct")
	proof := w.proofCookie(invite)
	resp, data := w.post("/v1/enroll/redeem", map[string]string{"invite_token": invite}, proof)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("redeem status=%d body=%s", resp.StatusCode, data)
	}
	var redeem apigen.EnrollRedeemResponse
	if err := json.Unmarshal(data, &redeem); err != nil {
		t.Fatal(err)
	}
	if redeem.Options.Attestation != apigen.Direct {
		t.Fatalf("redeem attestation = %q, want direct", redeem.Options.Attestation)
	}
	body := w.registerBody(invite, redeem, w.directAuth())
	resp, data = w.post("/v1/enroll/register", body, proof)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", resp.StatusCode, data)
	}
	var enrolled apigen.EnrollRegisterResponse
	if err := json.Unmarshal(data, &enrolled); err != nil {
		t.Fatal(err)
	}
	if enrolled.Credential.Aaguid != s61HTTPKnownAAGUIDHex {
		t.Errorf("enrolled aaguid = %q, want %s", enrolled.Credential.Aaguid, s61HTTPKnownAAGUIDHex)
	}
}

func TestS_61_2_HTTPRefusedAttestationWritesNoEventAndLeavesUnconsumed(t *testing.T) {
	w := newS61HTTPWorld(t)
	enrolledCount := func() int {
		var n int
		if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2`, "acme", facts.TypeCredentialEnrolled).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := enrolledCount()
	invite := w.issueInvite("s61-http-refusal")
	proof := w.proofCookie(invite)
	resp, data := w.post("/v1/enroll/redeem", map[string]string{"invite_token": invite}, proof)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("redeem status=%d body=%s", resp.StatusCode, data)
	}
	var redeem apigen.EnrollRedeemResponse
	if err := json.Unmarshal(data, &redeem); err != nil {
		t.Fatal(err)
	}
	noneAuth, err := webauthntest.New(webauthntest.Options{AAGUID: w.aaguid, UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	body := w.registerBody(invite, redeem, noneAuth)
	resp, data = w.post("/v1/enroll/register", body, proof)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("refused register status=%d body=%s, want 403", resp.StatusCode, data)
	}
	var problem apigen.Problem
	if err := json.Unmarshal(data, &problem); err != nil || problem.Code != apigen.ProblemCodeForbidden {
		t.Errorf("refusal problem = %+v err=%v", problem, err)
	}
	if after := enrolledCount(); after != before {
		t.Errorf("credential.enrolled count changed from %d to %d after refusal", before, after)
	}
	tokenHash := sha256.Sum256([]byte(invite))
	var inviteConsumed, challengeConsumed bool
	if err := w.admin.QueryRow(w.ctx, `SELECT consumed_at IS NOT NULL FROM public.enroll_invites WHERE org_id=$1 AND token_hash=$2`, "acme", tokenHash[:]).Scan(&inviteConsumed); err != nil {
		t.Fatal(err)
	}
	if inviteConsumed {
		t.Error("refused HTTP enrollment consumed the invite")
	}
	if err := w.admin.QueryRow(w.ctx, `SELECT consumed_at IS NOT NULL FROM public.enroll_challenges WHERE org_id=$1 AND challenge_id=$2`, "acme", redeem.ChallengeId).Scan(&challengeConsumed); err != nil {
		t.Fatal(err)
	}
	if challengeConsumed {
		t.Error("refused HTTP enrollment consumed the challenge")
	}
	// The unconsumed challenge can still complete with direct attestation.
	resp, data = w.post("/v1/enroll/register", w.registerBody(invite, redeem, w.directAuth()), proof)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("direct retry status=%d body=%s", resp.StatusCode, data)
	}
	if after := enrolledCount(); after != before+1 {
		t.Errorf("credential.enrolled count after retry = %d, want %d", after, before+1)
	}
}
