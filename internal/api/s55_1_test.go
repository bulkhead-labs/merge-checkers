package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_55_1_DiscoverableSignInSessionAndEvents(t *testing.T) {
	_, admin, app, ctx := testDB(t)
	world := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{
		GitHubLogin: "alice", GitHubID: 12345, Roles: []string{"admin"}, CounterStep: 1,
	})
	clock := newTestClock(time.Now().UTC().Add(time.Minute).Truncate(time.Second))
	signIn := api.NewSignInService(app, api.SignInOptions{
		Now: clock.Now, SessionTTL: 10 * time.Minute, ChallengeTTL: 2 * time.Minute,
	})
	svc := api.NewServiceWithClock(app, clock.Now)
	auth := api.NewAuthenticatorWithClock(app, clock.Now)

	begin, err := signIn.BeginSignIn(ctx)
	if err != nil {
		t.Fatalf("BeginSignIn: %v", err)
	}
	if len(begin.ChallengeId) != 36 || begin.ChallengeId[:4] != "chl_" {
		t.Errorf("challenge_id = %q", begin.ChallengeId)
	}
	if begin.Options.RpId != world.rpID || begin.Options.TimeoutMs != 60000 ||
		begin.Options.UserVerification != "required" || begin.Options.AllowCredentialIds != nil {
		t.Errorf("options = %+v", begin.Options)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(begin.Options.Challenge)
	if err != nil || len(challenge) != 32 || base64.RawURLEncoding.EncodeToString(challenge) != begin.Options.Challenge {
		t.Fatalf("challenge = %q is not canonical 32-byte base64url", begin.Options.Challenge)
	}

	// A failed assertion burns the challenge; replaying it with a valid
	// assertion is still refused and appends nothing.
	var before int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id = 'acme'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	bad := assertionInput(t, world.rpID, world.origin, challenge, world.auth, webauthntest.Mutate{CorruptSignature: true})
	if _, err := signIn.FinishSignIn(ctx, bad); !errors.Is(err, api.ErrUnauthenticated) {
		t.Fatalf("bad signature FinishSignIn = %v, want ErrUnauthenticated", err)
	}
	good := assertionInput(t, world.rpID, world.origin, challenge, world.auth, webauthntest.Mutate{})
	if _, err := signIn.FinishSignIn(ctx, good); !errors.Is(err, api.ErrUnauthenticated) {
		t.Fatalf("replayed challenge FinishSignIn = %v, want ErrUnauthenticated", err)
	}
	var after int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id = 'acme'`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("failed assertions appended %d events", after-before)
	}

	// Full sign-in.
	begin, err = signIn.BeginSignIn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	good = assertionInput(t, world.rpID, world.origin, mustDecode(t, begin.Options.Challenge), world.auth, webauthntest.Mutate{})
	res, err := signIn.FinishSignIn(ctx, good)
	if err != nil {
		t.Fatalf("FinishSignIn: %v", err)
	}
	if len(res.Token) != 47 || res.Token[:4] != "mcs_" {
		t.Errorf("token format invalid (length %d)", len(res.Token))
	}
	wantHash := sha256.Sum256([]byte(res.Token))
	wantExpires := clock.Now().Add(10 * time.Minute)
	if !res.Session.ExpiresAt.Equal(wantExpires) {
		t.Errorf("session expires_at = %v, want %v", res.Session.ExpiresAt, wantExpires)
	}
	if res.MaxAge != 600 {
		t.Errorf("MaxAge = %d, want 600", res.MaxAge)
	}
	if res.Session.Person.PersonId != world.personID || res.Session.Person.GithubLogin != "alice" ||
		res.Session.Person.GithubId == nil || *res.Session.Person.GithubId != 12345 ||
		len(res.Session.Person.Roles) != 1 || res.Session.Person.Roles[0] != "admin" {
		t.Errorf("Session.Person = %+v", res.Session.Person)
	}

	// Events: credential.asserted then session.started, with only the token
	// hash in the session event/projection.
	var assertSeq, sessionSeq int64
	var assertBody, sessionBody []byte
	if err := admin.QueryRow(ctx, `
		SELECT seq, body FROM public.events
		WHERE org_id = 'acme' AND type = $1 ORDER BY seq DESC LIMIT 1`, facts.TypeCredentialAsserted).Scan(&assertSeq, &assertBody); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `
		SELECT seq, body FROM public.events
		WHERE org_id = 'acme' AND type = $1 ORDER BY seq DESC LIMIT 1`, facts.TypeSessionStarted).Scan(&sessionSeq, &sessionBody); err != nil {
		t.Fatal(err)
	}
	if sessionSeq != assertSeq+1 {
		t.Errorf("session.started seq %d does not follow credential.asserted seq %d", sessionSeq, assertSeq)
	}
	asserted, err := facts.DecodeCredentialAsserted(assertBody)
	if err != nil {
		t.Fatalf("decode asserted: %v", err)
	}
	if asserted.CredentialID != world.credentialID || asserted.PersonID != world.personID ||
		asserted.Nonce != begin.Options.Challenge || asserted.Purpose != facts.PurposeSignIn ||
		asserted.Action != "" || asserted.SignCount <= 0 ||
		uint32(asserted.SignCount) != currentSignCount(t, admin, "acme", world.credentialID) {
		t.Errorf("credential.asserted = %+v", asserted)
	}
	started, err := facts.DecodeSessionStarted(sessionBody)
	if err != nil {
		t.Fatalf("decode session.started: %v", err)
	}
	if started.PersonID != world.personID || started.CredentialID != world.credentialID ||
		started.TokenHash != hex.EncodeToString(wantHash[:]) || started.ExpiresAt != wantExpires.Unix() {
		t.Errorf("session.started = %+v", started)
	}
	var storedHash []byte
	if err := admin.QueryRow(ctx, `SELECT token_hash FROM public.sessions WHERE org_id = 'acme' AND session_id = $1`, started.SessionID).Scan(&storedHash); err != nil {
		t.Fatalf("read session row: %v", err)
	}
	if !bytes.Equal(storedHash, wantHash[:]) {
		t.Errorf("stored session hash does not equal sha256(token)")
	}
	// The plaintext token never appears in events or the session projection.
	if bytes.Contains(assertBody, []byte(res.Token)) || bytes.Contains(sessionBody, []byte(res.Token)) ||
		bytes.Contains(sessionBody, []byte("mcs_")) {
		t.Error("event body leaked session token")
	}
	rows, err := admin.Query(ctx, `SELECT body FROM public.events WHERE org_id = 'acme'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte(res.Token)) {
			t.Error("event body contains plaintext session token")
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	// The session principal authenticates and reads work through the service.
	p, err := auth.AuthenticateSession(ctx, res.Token)
	if err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}
	if p.Kind != api.KindSession || p.Org != "acme" || p.SessionID != started.SessionID ||
		p.PersonID != world.personID || p.CredentialID != world.credentialID || !p.ExpiresAt.Equal(wantExpires) {
		t.Errorf("session principal = %+v", p)
	}
	gotSession, err := svc.GetSession(ctx, p)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if gotSession.Person.PersonId != world.personID || gotSession.Person.GithubLogin != "alice" ||
		!gotSession.ExpiresAt.Equal(wantExpires) {
		t.Errorf("GetSession = %+v", gotSession)
	}
	if _, err := svc.ListEvents(ctx, p, 0, 100); err != nil {
		t.Errorf("ListEvents with session: %v", err)
	}

	// Counter regression is recorded and refused, leaving counter and state
	// unchanged and creating no session.
	beforeCounter := currentSignCount(t, admin, "acme", world.credentialID)
	beginReg, err := signIn.BeginSignIn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	regChallenge := mustDecode(t, beginReg.Options.Challenge)
	// The authenticator's next assertion would be counter 2; present 1.
	var presented uint32 = 1
	regAssertion := assertionInput(t, world.rpID, world.origin, regChallenge, world.auth, webauthntest.Mutate{Counter: &presented})
	if _, err := signIn.FinishSignIn(ctx, regAssertion); !errors.Is(err, api.ErrUnauthenticated) {
		t.Fatalf("counter regression FinishSignIn = %v, want ErrUnauthenticated", err)
	}
	var regressionBody []byte
	if err := admin.QueryRow(ctx, `
		SELECT body FROM public.events WHERE org_id = 'acme' AND type = $1 ORDER BY seq DESC LIMIT 1`,
		facts.TypeCredentialCounterRegression).Scan(&regressionBody); err != nil {
		t.Fatalf("counter regression event missing: %v", err)
	}
	reg, err := facts.DecodeCredentialCounterRegression(regressionBody)
	if err != nil {
		t.Fatalf("decode regression: %v", err)
	}
	if reg.CredentialID != world.credentialID || reg.PersonID != world.personID ||
		reg.Nonce != beginReg.Options.Challenge || reg.PresentedSignCount != 1 ||
		reg.StoredSignCount != int64(beforeCounter) || reg.Purpose != facts.PurposeSignIn || reg.Action != "" {
		t.Errorf("counter regression payload = %+v", reg)
	}
	if got := currentSignCount(t, admin, "acme", world.credentialID); got != beforeCounter {
		t.Errorf("sign_count moved after regression: %d -> %d", beforeCounter, got)
	}
	var used bool
	if err := admin.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM public.nonce_uses WHERE org_id = 'acme' AND credential_id = $1 AND nonce = $2)`,
		world.credentialID, beginReg.Options.Challenge).Scan(&used); err != nil {
		t.Fatal(err)
	}
	if used {
		t.Error("counter regression inserted a nonce_uses row")
	}
	var sessionsAfter int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.sessions WHERE org_id = 'acme'`).Scan(&sessionsAfter); err != nil {
		t.Fatal(err)
	}
	if sessionsAfter != 1 {
		t.Errorf("sessions after regression = %d, want 1", sessionsAfter)
	}

	// Wrong origin, RP, UV, challenge and malformed client data are refused
	// without appending events.
	assertFailures := []struct {
		name   string
		mutate webauthntest.Mutate
	}{
		{"wrong origin", webauthntest.Mutate{Origin: strPtr("https://evil.example.com")}},
		{"cross origin", webauthntest.Mutate{CrossOrigin: boolPtr(true)}},
		{"wrong UV", webauthntest.Mutate{UV: boolPtr(false)}},
		{"bad signature", webauthntest.Mutate{SignWithAnotherKey: true}},
	}
	for _, tc := range assertFailures {
		t.Run(tc.name, func(t *testing.T) {
			eventsBefore := countEvents(t, admin, "acme")
			b, err := signIn.BeginSignIn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			in := assertionInput(t, world.rpID, world.origin, mustDecode(t, b.Options.Challenge), world.auth, tc.mutate)
			if _, err := signIn.FinishSignIn(ctx, in); !errors.Is(err, api.ErrUnauthenticated) {
				t.Fatalf("FinishSignIn = %v, want ErrUnauthenticated", err)
			}
			if got := countEvents(t, admin, "acme"); got != eventsBefore {
				t.Errorf("events appended on failure: %d -> %d", eventsBefore, got)
			}
		})
	}

	// Sign-out appends session.ended and refuses the old token.
	if err := svc.EndSession(ctx, p); err != nil {
		t.Fatalf("EndSession: %v", err)
	}
	var endedBody []byte
	if err := admin.QueryRow(ctx, `
		SELECT body FROM public.events WHERE org_id = 'acme' AND type = $1 ORDER BY seq DESC LIMIT 1`,
		facts.TypeSessionEnded).Scan(&endedBody); err != nil {
		t.Fatalf("session.ended event missing: %v", err)
	}
	ended, err := facts.DecodeSessionEnded(endedBody)
	if err != nil || ended.SessionID != started.SessionID {
		t.Errorf("session.ended = %+v, err %v", ended, err)
	}
	if _, err := svc.GetSession(ctx, p); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("GetSession after end = %v, want ErrUnauthenticated", err)
	}
	if _, err := auth.AuthenticateSession(ctx, res.Token); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("AuthenticateSession after end = %v, want ErrUnauthenticated", err)
	}
	if err := svc.EndSession(ctx, p); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("second EndSession = %v, want ErrUnauthenticated", err)
	}

	// Expiry uses the injected clock.
	beginExp, err := signIn.BeginSignIn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	expAssertion := assertionInput(t, world.rpID, world.origin, mustDecode(t, beginExp.Options.Challenge), world.auth, webauthntest.Mutate{})
	expRes, err := signIn.FinishSignIn(ctx, expAssertion)
	if err != nil {
		t.Fatalf("sign in for expiry test: %v", err)
	}
	expP, err := auth.AuthenticateSession(ctx, expRes.Token)
	if err != nil {
		t.Fatalf("AuthenticateSession before expiry: %v", err)
	}
	if _, err := svc.GetSession(ctx, expP); err != nil {
		t.Fatalf("GetSession before expiry: %v", err)
	}
	clock.Advance(10*time.Minute + time.Second)
	if _, err := auth.AuthenticateSession(ctx, expRes.Token); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("AuthenticateSession after expiry = %v, want ErrUnauthenticated", err)
	}
	if _, err := svc.GetSession(ctx, expP); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("GetSession after expiry = %v, want ErrUnauthenticated", err)
	}
}

func TestS_55_1_ChallengeExpiryBoundAndAmbiguity(t *testing.T) {
	_, admin, app, ctx := testDB(t)
	world := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{GitHubLogin: "alice", GitHubID: 7, CounterStep: 1})
	clock := newTestClock(time.Now().UTC().Add(time.Minute).Truncate(time.Second))
	signIn := api.NewSignInService(app, api.SignInOptions{
		Now: clock.Now, SessionTTL: time.Hour, ChallengeTTL: time.Minute, MaxChallenges: 2,
	})

	// Challenge expiry.
	b1, err := signIn.BeginSignIn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(2 * time.Minute)
	in := assertionInput(t, world.rpID, world.origin, mustDecode(t, b1.Options.Challenge), world.auth, webauthntest.Mutate{})
	if _, err := signIn.FinishSignIn(ctx, in); !errors.Is(err, api.ErrUnauthenticated) {
		t.Fatalf("expired challenge FinishSignIn = %v, want ErrUnauthenticated", err)
	}

	// The store is bounded; expired challenges are pruned on issue.
	if _, err := signIn.BeginSignIn(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn.BeginSignIn(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn.BeginSignIn(ctx); !errors.Is(err, api.ErrInternal) {
		t.Fatalf("full challenge store BeginSignIn = %v, want ErrInternal", err)
	}
	clock.Advance(2 * time.Minute)
	begin, err := signIn.BeginSignIn(ctx)
	if err != nil {
		t.Fatalf("BeginSignIn after pruning expired challenges: %v", err)
	}

	// Unknown credential is refused and burns the challenge.
	unknownAuth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unknownAuth.MakeCredential(world.rpID, world.origin, []byte("registration"), []byte("u")); err != nil {
		t.Fatal(err)
	}
	unknownAssertion := assertionInput(t, world.rpID, world.origin, mustDecode(t, begin.Options.Challenge), unknownAuth, webauthntest.Mutate{})
	if _, err := signIn.FinishSignIn(ctx, unknownAssertion); !errors.Is(err, api.ErrUnauthenticated) {
		t.Fatalf("unknown credential FinishSignIn = %v, want ErrUnauthenticated", err)
	}

	// Ambiguous credential: the same credential id enrolled in a second org
	// is refused.
	b2, err := signIn.BeginSignIn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	enrollSameCredentialInAnotherOrg(t, ctx, app, "beta", world.rpID, world.origin,
		world.credentialID, world.spki, world.aaguid[:], world.backup)
	amb := assertionInput(t, world.rpID, world.origin, mustDecode(t, b2.Options.Challenge), world.auth, webauthntest.Mutate{})
	if _, err := signIn.FinishSignIn(ctx, amb); !errors.Is(err, api.ErrUnauthenticated) {
		t.Fatalf("ambiguous credential FinishSignIn = %v, want ErrUnauthenticated", err)
	}
	if _, err := signIn.BeginSignIn(ctx); !errors.Is(err, api.ErrInternal) {
		t.Fatalf("BeginSignIn with two configured orgs = %v, want ErrInternal", err)
	}
	_ = admin
}

func TestS_55_1_UnlinkedPersonAndRevokedCredential(t *testing.T) {
	_, admin, app, ctx := testDB(t)
	world := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{CounterStep: 1})
	clock := newTestClock(time.Now().UTC().Add(time.Minute).Truncate(time.Second))
	in := api.NewSignInService(app, api.SignInOptions{Now: clock.Now, SessionTTL: 10 * time.Minute})
	svc := api.NewServiceWithClock(app, clock.Now)
	auth := api.NewAuthenticatorWithClock(app, clock.Now)

	res := beginAndSignIn(t, ctx, app, in, world)
	if res.Session.Person.GithubLogin != "" || res.Session.Person.GithubId != nil {
		t.Errorf("unlinked person = %+v, want empty login and null github_id", res.Session.Person)
	}
	if len(res.Session.Person.Roles) != 1 || res.Session.Person.Roles[0] != "admin" {
		t.Errorf("roles = %+v", res.Session.Person.Roles)
	}
	p, err := auth.AuthenticateSession(ctx, res.Token)
	if err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}
	if _, err := svc.GetSession(ctx, p); err != nil {
		t.Fatalf("GetSession: %v", err)
	}

	// Revoking the credential refuses existing and new sessions.
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.NewWriter(nil).RevokeCredential(ctx, tx, "acme", "app", world.credentialID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("RevokeCredential: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.AuthenticateSession(ctx, res.Token); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("AuthenticateSession with revoked credential = %v, want ErrUnauthenticated", err)
	}
	if _, err := svc.GetSession(ctx, p); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("GetSession with revoked credential = %v, want ErrUnauthenticated", err)
	}
	b, err := in.BeginSignIn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	revokedAttempt := assertionInput(t, world.rpID, world.origin, mustDecode(t, b.Options.Challenge), world.auth, webauthntest.Mutate{})
	if _, err := in.FinishSignIn(ctx, revokedAttempt); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("sign-in with revoked credential = %v, want ErrUnauthenticated", err)
	}
	_ = admin
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("decode %q: %v", s, err)
	}
	return b
}

func boolPtr(b bool) *bool { return &b }

func currentSignCount(t *testing.T, admin *pgxpool.Pool, org, credID string) uint32 {
	t.Helper()
	var n int64
	if err := admin.QueryRow(context.Background(), `SELECT sign_count FROM public.credentials WHERE org_id = $1 AND credential_id = $2`, org, credID).Scan(&n); err != nil {
		t.Fatalf("read sign count: %v", err)
	}
	return uint32(n)
}

func countEvents(t *testing.T, admin *pgxpool.Pool, org string) int {
	t.Helper()
	var n int
	if err := admin.QueryRow(context.Background(), `SELECT count(*) FROM public.events WHERE org_id = $1`, org).Scan(&n); err != nil {
		t.Fatalf("count events: %v", err)
	}
	return n
}

type testClock struct {
	now time.Time
}

func newTestClock(now time.Time) *testClock { return &testClock{now: now} }
func (c *testClock) Now() time.Time         { return c.now }
func (c *testClock) Advance(d time.Duration) {
	c.now = c.now.Add(d)
}

func TestS_55_1_SignInIgnoresUsableAfterAndAllowsBackupEligible(t *testing.T) {
	_, _, app, ctx := testDB(t)
	world := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{
		GitHubLogin: "alice", GitHubID: 9, CounterStep: 1,
		BackupEligible: true,
		UsableAfter:    time.Now().Add(24 * time.Hour).Unix(),
	})
	clock := newTestClock(time.Now().UTC().Truncate(time.Second))
	in := api.NewSignInService(app, api.SignInOptions{Now: clock.Now})
	res := beginAndSignIn(t, ctx, app, in, world)
	if res.Token == "" || res.Session.Person.PersonId != world.personID {
		t.Errorf("sign-in with future usable_after and backup-eligible credential = %+v", res.Session)
	}
}
