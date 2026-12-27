package enroll_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const (
	testOrg    = "acme"
	testRPID   = "gate.example.com"
	testOrigin = "https://gate.example.com"
	testLogin  = "alice"
)

var baseTime = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(t time.Time) *testClock { return &testClock{now: t} }
func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type enrollWorld struct {
	t      *testing.T
	ctx    context.Context
	admin  *pgxpool.Pool
	app    *pgxpool.Pool
	gh     *ghfaketest.Env
	appGH  *ghfaketest.App
	svc    *enroll.Service
	clock  *testClock
	users  map[string]*ghfakeUser
	proofs map[string]string
	origin string
	rpID   string
}

type ghfakeUser struct {
	ID    int64
	Login string
}

func newEnrollWorld(t *testing.T) *enrollWorld {
	t.Helper()
	return newEnrollWorldWithMDS3(t, nil)
}

func newEnrollWorldWithMDS3(t *testing.T, mds3Verifier *mds3.Verifier) *enrollWorld {
	t.Helper()
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	gh := ghfaketest.Start(t)
	users := map[string]*ghfakeUser{}
	for _, login := range []string{"alice", "bob", "carol", "eve"} {
		u, _ := gh.User(t, login)
		users[login] = &ghfakeUser{ID: u.ID, Login: u.Login}
	}
	appGH := gh.NewApp(t, ghfaketest.DesignPermissions())
	callback := testOrigin + "/enroll/github/callback"
	clientID, secret := gh.EnableOAuth(t, appGH, []string{callback})
	oauth, err := github.NewOAuth(gh.APIURL, gh.URL, clientID, []byte(secret), nil)
	if err != nil {
		t.Fatalf("github.NewOAuth: %v", err)
	}
	clock := newTestClock(baseTime)
	svc := enroll.NewService(app, enroll.Options{
		Now:            clock.Now,
		OAuth:          oauth,
		InviteTTL:      15 * time.Minute,
		ChallengeTTL:   10 * time.Minute,
		OAuthCookieTTL: 10 * time.Minute,
		MDS3:           mds3Verifier,
	})
	return &enrollWorld{
		t: t, ctx: ctx, admin: admin, app: app, gh: gh, appGH: appGH,
		svc: svc, clock: clock, users: users, proofs: map[string]string{},
		origin: testOrigin, rpID: testRPID,
	}
}

func (w *enrollWorld) bootstrap() enroll.BootstrapResult {
	w.t.Helper()
	res, err := enroll.Bootstrap(w.ctx, w.app, enroll.BootstrapOptions{
		Org:         testOrg,
		Actor:       "init",
		GitHubLogin: testLogin,
		RPID:        w.rpID,
		Origin:      w.origin,
		Now:         w.clock.Now,
		InviteTTL:   15 * time.Minute,
	})
	if err != nil {
		w.t.Fatalf("Bootstrap: %v", err)
	}
	return res
}

func inviteToken(t *testing.T, inviteURL string) string {
	t.Helper()
	if prefix := testOrigin + "/enroll#token="; strings.HasPrefix(inviteURL, prefix) {
		token := strings.TrimPrefix(inviteURL, prefix)
		if len(token) != 43 {
			t.Fatalf("invite token length = %d, want 43", len(token))
		}
		if strings.ContainsAny(token, "?#/") {
			t.Fatalf("invite token has forbidden characters")
		}
		return token
	}
	prefix := testOrigin + "/create-organization#code="
	if !strings.HasPrefix(inviteURL, prefix) {
		t.Fatalf("invite URL %q does not have expected fragment form", inviteURL)
	}
	raw := strings.TrimPrefix(inviteURL, prefix)
	code, ok := enroll.NormalizeSetupCode(raw)
	if !ok {
		t.Fatalf("setup code %q is not a valid normalized setup code", raw)
	}
	return code
}

func (w *enrollWorld) finishLinkToken(token, login string) (apigen.Person, string, error) {
	w.t.Helper()
	begin, err := w.svc.BeginGitHubLink(w.ctx, token)
	if err != nil {
		return apigen.Person{}, "", err
	}
	callback := w.gh.OAuthSignIn(w.t, begin.AuthorizeURL, login)
	code := callback.Query().Get("code")
	state := callback.Query().Get("state")
	if code == "" || state == "" {
		w.t.Fatalf("OAuth callback missing code/state: %s", callback.String())
	}
	res, err := w.svc.FinishGitHubLink(w.ctx, token, code, state, begin.CookieValue)
	if err != nil {
		return apigen.Person{}, "", err
	}
	w.proofs[token] = res.ProofCookieValue
	return res.Person, res.ProofCookieValue, nil
}

func (w *enrollWorld) linkPerson(inviteURL, login string) (apigen.Person, error) {
	w.t.Helper()
	token := inviteToken(w.t, inviteURL)
	person, _, err := w.finishLinkToken(token, login)
	return person, err
}

func (w *enrollWorld) linkedLoginForToken(token string) string {
	w.t.Helper()
	hash := sha256HexBytes(token)
	var login string
	if err := w.admin.QueryRow(w.ctx, `
		SELECT COALESCE(p.github_login, '') FROM public.enroll_invites i
		JOIN public.persons p ON p.org_id = i.org_id AND p.person_id = i.person_id
		WHERE i.org_id = $1 AND i.token_hash = $2`, testOrg, hash).Scan(&login); err != nil {
		w.t.Fatalf("load linked login for invite: %v", err)
	}
	return login
}

func (w *enrollWorld) proofForToken(t *testing.T, token string) string {
	t.Helper()
	if p := w.proofs[token]; p != "" {
		return p
	}
	login := w.linkedLoginForToken(token)
	if login == "" {
		t.Fatalf("invite person is not linked; complete linkPerson first")
	}
	if _, _, err := w.finishLinkToken(token, login); err != nil {
		t.Fatalf("GitHub sign-in for invite proof: %v", err)
	}
	return w.proofs[token]
}

func (w *enrollWorld) proofForURL(t *testing.T, inviteURL string) string {
	t.Helper()
	return w.proofForToken(t, inviteToken(t, inviteURL))
}

// registerInputForInvite redeems the invite and builds a registration input
// without finishing it, so tests can race several finishes for one setup code.
func (w *enrollWorld) registerInputForInvite(inviteURL string, auth *webauthntest.Authenticator) enroll.RegisterInput {
	w.t.Helper()
	token := inviteToken(w.t, inviteURL)
	proof := w.proofForToken(w.t, token)
	redeem, err := w.svc.Redeem(w.ctx, token, proof)
	if err != nil {
		w.t.Fatalf("Redeem: %v", err)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(redeem.Options.Challenge)
	if err != nil {
		w.t.Fatalf("decode challenge: %v", err)
	}
	userHandle, err := base64.RawURLEncoding.DecodeString(redeem.Options.UserId)
	if err != nil {
		w.t.Fatalf("decode user id: %v", err)
	}
	reg, err := auth.MakeCredential(redeem.Options.RpId, w.origin, challenge, userHandle)
	if err != nil {
		w.t.Fatalf("MakeCredential: %v", err)
	}
	return enroll.RegisterInput{
		InviteToken:       token,
		ChallengeID:       redeem.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(reg.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(reg.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(reg.AttestationObject),
		ProofCookie:       proof,
	}
}

func (w *enrollWorld) registerKey(inviteURL string, auth *webauthntest.Authenticator) (apigen.EnrollRegisterResponse, error) {
	w.t.Helper()
	token := inviteToken(w.t, inviteURL)
	proof := w.proofForToken(w.t, token)
	redeem, err := w.svc.Redeem(w.ctx, token, proof)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	challenge, err := base64.RawURLEncoding.DecodeString(redeem.Options.Challenge)
	if err != nil {
		w.t.Fatalf("decode challenge: %v", err)
	}
	userHandle, err := base64.RawURLEncoding.DecodeString(redeem.Options.UserId)
	if err != nil {
		w.t.Fatalf("decode user id: %v", err)
	}
	reg, err := auth.MakeCredential(redeem.Options.RpId, w.origin, challenge, userHandle)
	if err != nil {
		w.t.Fatalf("MakeCredential: %v", err)
	}
	return w.svc.FinishEnroll(w.ctx, enroll.RegisterInput{
		InviteToken:       token,
		ChallengeID:       redeem.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(reg.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(reg.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(reg.AttestationObject),
		ProofCookie:       proof,
	})
}

func newAuthenticator(t *testing.T, backup bool) *webauthntest.Authenticator {
	t.Helper()
	aaguid := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8}
	auth, err := webauthntest.New(webauthntest.Options{
		AAGUID: aaguid, UV: true, UP: true, CounterStep: 1, BackupEligible: backup,
	})
	if err != nil {
		t.Fatalf("webauthntest.New: %v", err)
	}
	return auth
}

func assertionInputFrom(a webauthntest.Assertion) enroll.AssertionInput {
	return enroll.AssertionInput{
		CredentialID:      a.CredentialID,
		AuthenticatorData: a.AuthenticatorData,
		ClientDataJSON:    a.ClientDataJSON,
		Signature:         a.Signature,
		UserHandle:        a.UserHandle,
	}
}

func (w *enrollWorld) signEnrollAction(auth *webauthntest.Authenticator, org, personID, nonce string, expires int64, mutate webauthntest.Mutate) []enroll.AssertionInput {
	w.t.Helper()
	action := enroll.EnrollAction{Action: "key.enroll", Org: org, PersonID: personID, Nonce: nonce, Expires: expires}
	digest, err := action.Digest()
	if err != nil {
		w.t.Fatalf("EnrollAction.Digest: %v", err)
	}
	a, err := auth.GetAssertion(w.rpID, w.origin, digest[:], mutate)
	if err != nil {
		w.t.Fatalf("GetAssertion: %v", err)
	}
	return []enroll.AssertionInput{assertionInputFrom(a)}
}

func (w *enrollWorld) seedPerson(login string, roles []string, auth *webauthntest.Authenticator, usableAfter int64) (personID, credentialID string) {
	w.t.Helper()
	var err error
	personID, err = keys.NewPersonID()
	if err != nil {
		w.t.Fatal(err)
	}
	tx, err := w.app.Begin(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	log := keys.NewLog()
	log.Clock = w.clock.Now
	writer := keys.NewWriter(log)
	if _, err := writer.AddPerson(w.ctx, tx, testOrg, "test", personID, roles); err != nil {
		w.t.Fatalf("AddPerson: %v", err)
	}
	if login != "" {
		u, ok := w.users[login]
		if !ok {
			w.t.Fatalf("unknown ghfake user %s", login)
		}
		if _, err := writer.LinkGitHub(w.ctx, tx, testOrg, "test", personID, u.Login, u.ID); err != nil {
			w.t.Fatalf("LinkGitHub: %v", err)
		}
	}
	challenge := []byte("01234567890123456789012345678901")
	reg, err := auth.MakeCredential(w.rpID, w.origin, challenge, []byte(personID))
	if err != nil {
		w.t.Fatalf("MakeCredential: %v", err)
	}
	credentialID = base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	if _, err := writer.EnrollCredential(w.ctx, tx, testOrg, "test", facts.CredentialEnrolled{
		CredentialID:   credentialID,
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: false,
		UsableAfter:    usableAfter,
	}); err != nil {
		w.t.Fatalf("EnrollCredential: %v", err)
	}
	if err := tx.Commit(w.ctx); err != nil {
		w.t.Fatal(err)
	}
	return personID, credentialID
}

func (w *enrollWorld) addCredential(personID string, auth *webauthntest.Authenticator, usableAfter int64) string {
	w.t.Helper()
	challenge := []byte("01234567890123456789012345678901")
	reg, err := auth.MakeCredential(w.rpID, w.origin, challenge, []byte(personID))
	if err != nil {
		w.t.Fatalf("MakeCredential: %v", err)
	}
	credID := base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	tx, err := w.app.Begin(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	log := keys.NewLog()
	log.Clock = w.clock.Now
	writer := keys.NewWriter(log)
	if _, err := writer.EnrollCredential(w.ctx, tx, testOrg, "test", facts.CredentialEnrolled{
		CredentialID:   credID,
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: false,
		UsableAfter:    usableAfter,
	}); err != nil {
		w.t.Fatalf("EnrollCredential: %v", err)
	}
	if err := tx.Commit(w.ctx); err != nil {
		w.t.Fatal(err)
	}
	return credID
}

func (w *enrollWorld) appendPolicy(p engine.Policy) string {
	w.t.Helper()
	hash := engine.HashPolicy(p)
	if hash == "" {
		w.t.Fatal("invalid policy hash")
	}
	tx, err := w.app.Begin(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	log := events.NewLog(append(keys.Projectors(), flow.Projectors()...)...)
	log.Clock = w.clock.Now
	if _, err := log.Append(w.ctx, tx, testOrg, events.Draft{
		Type:    facts.TypePolicyVersion,
		Actor:   "test",
		Subject: hash,
		Payload: facts.PolicyVersion{Policy: p},
	}); err != nil {
		w.t.Fatalf("append policy.version: %v", err)
	}
	if err := tx.Commit(w.ctx); err != nil {
		w.t.Fatal(err)
	}
	return hash
}

func countEvents(t *testing.T, admin *pgxpool.Pool, ctx context.Context, org, typ string) int {
	t.Helper()
	var n int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2`, org, typ).Scan(&n); err != nil {
		t.Fatalf("count events %s: %v", typ, err)
	}
	return n
}

func latestEventPayload(t *testing.T, admin *pgxpool.Pool, ctx context.Context, org, typ string) map[string]any {
	t.Helper()
	var body []byte
	if err := admin.QueryRow(ctx, `SELECT body FROM public.events WHERE org_id=$1 AND type=$2 ORDER BY seq DESC LIMIT 1`, org, typ).Scan(&body); err != nil {
		t.Fatalf("latest event %s: %v", typ, err)
	}
	var env struct {
		Payload map[string]any `json:"payload"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode event %s: %v", typ, err)
	}
	return env.Payload
}

func assertFirstPolicySigned(t *testing.T, w *enrollWorld, auth *webauthntest.Authenticator, credentialID string) {
	t.Helper()
	tx, err := w.app.BeginTx(w.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	_, policyHash, err := facts.LatestPolicy(w.ctx, tx, testOrg)
	if err != nil {
		t.Fatalf("LatestPolicy: %v", err)
	}
	raw, err := hex.DecodeString(policyHash)
	if err != nil || len(raw) != 32 {
		t.Fatalf("policy hash bytes: %v", err)
	}
	var digest [32]byte
	copy(digest[:], raw)
	assertion, err := auth.GetAssertion(w.rpID, w.origin, digest[:], webauthntest.Mutate{})
	if err != nil {
		t.Fatalf("GetAssertion over policy digest: %v", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(digest[:])
	wtx, err := w.app.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer wtx.Rollback(context.Background())
	log := keys.NewLog()
	log.Clock = w.clock.Now
	writer := keys.NewWriter(log)
	rec, err := keys.VerifyAndRecordAssertion(w.ctx, wtx, writer, keys.AssertionRequest{
		Org:          testOrg,
		Actor:        "test",
		CredentialID: credentialID,
		Nonce:        nonce,
		Purpose:      facts.PurposeProposal,
		Action:       policyHash,
		Expect:       webauthn.Expect{RPID: w.rpID, Origin: w.origin, Challenge: digest},
		Assertion: webauthn.Assertion{
			CredentialID:      assertion.CredentialID,
			AuthenticatorData: assertion.AuthenticatorData,
			ClientDataJSON:    assertion.ClientDataJSON,
			Signature:         assertion.Signature,
			UserHandle:        assertion.UserHandle,
		},
		RequireUsable: true,
		SignedAt:      w.clock.Now().Unix(),
	})
	if err != nil {
		t.Fatalf("VerifyAndRecordAssertion policy: %v", err)
	}
	if err := wtx.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	payload, err := facts.DecodeCredentialAsserted(rec.Event.Body)
	if err != nil || payload.Purpose != facts.PurposeProposal || payload.Action != policyHash || payload.CredentialID != credentialID {
		t.Fatalf("policy assertion event = %+v err=%v", payload, err)
	}
}

func sha256HexBytes(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}
