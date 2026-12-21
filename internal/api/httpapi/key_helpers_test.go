package httpapi_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const (
	httpRPID   = "gate.example.com"
	httpOrigin = "https://gate.example.com"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{now: t} }
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type httpWorldOpts struct {
	RPID           string
	Origin         string
	GitHubLogin    string
	GitHubID       int64
	Roles          []string
	BackupEligible bool
	UsableAfter    int64
	CounterStep    uint32
	AAGUID         [16]byte
}

type httpKeyWorld struct {
	org          string
	rpID         string
	origin       string
	personID     string
	credentialID string
	auth         *webauthntest.Authenticator
	githubLogin  string
	githubID     int64
	backup       bool
}

func seedHTTPKeyWorld(t *testing.T, ctx context.Context, app *pgxpool.Pool, org string, opts httpWorldOpts) httpKeyWorld {
	t.Helper()
	if opts.RPID == "" {
		opts.RPID = httpRPID
	}
	if opts.Origin == "" {
		opts.Origin = httpOrigin
	}
	if len(opts.Roles) == 0 {
		opts.Roles = []string{"admin"}
	}
	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: opts.CounterStep, BackupEligible: opts.BackupEligible, AAGUID: opts.AAGUID})
	if err != nil {
		t.Fatalf("webauthntest.New: %v", err)
	}
	reg, err := auth.MakeCredential(opts.RPID, opts.Origin, []byte("registration-challenge-00000000000"), []byte("user-handle"))
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	credentialID := base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	personID, err := keys.NewPersonID()
	if err != nil {
		t.Fatalf("NewPersonID: %v", err)
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin seed: %v", err)
	}
	defer tx.Rollback(context.Background())
	writer := keys.NewWriter(nil)
	if _, err := writer.ConfigureRP(ctx, tx, org, "init", opts.RPID, opts.Origin); err != nil {
		t.Fatalf("ConfigureRP: %v", err)
	}
	if _, err := writer.AddPerson(ctx, tx, org, "init", personID, opts.Roles); err != nil {
		t.Fatalf("AddPerson: %v", err)
	}
	if opts.GitHubLogin != "" {
		if _, err := writer.LinkGitHub(ctx, tx, org, "init", personID, opts.GitHubLogin, opts.GitHubID); err != nil {
			t.Fatalf("LinkGitHub: %v", err)
		}
	}
	if _, err := writer.EnrollCredential(ctx, tx, org, "init", facts.CredentialEnrolled{
		CredentialID:   credentialID,
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: opts.BackupEligible,
		UsableAfter:    opts.UsableAfter,
	}); err != nil {
		t.Fatalf("EnrollCredential: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit seed: %v", err)
	}
	return httpKeyWorld{
		org:          org,
		rpID:         opts.RPID,
		origin:       opts.Origin,
		personID:     personID,
		credentialID: credentialID,
		auth:         auth,
		githubLogin:  opts.GitHubLogin,
		githubID:     opts.GitHubID,
		backup:       opts.BackupEligible,
	}
}

// seedExtraHTTPKeyPerson adds another person and credential to an org whose
// relying party is already configured.
func seedExtraHTTPKeyPerson(t *testing.T, ctx context.Context, app *pgxpool.Pool, org, rpID, origin string, opts httpWorldOpts) httpKeyWorld {
	t.Helper()
	if len(opts.Roles) == 0 {
		opts.Roles = []string{"admin"}
	}
	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: opts.CounterStep, BackupEligible: opts.BackupEligible, AAGUID: opts.AAGUID})
	if err != nil {
		t.Fatalf("webauthntest.New: %v", err)
	}
	reg, err := auth.MakeCredential(rpID, origin, []byte("registration-challenge-00000000000"), []byte("user-handle"))
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	credentialID := base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	personID, err := keys.NewPersonID()
	if err != nil {
		t.Fatalf("NewPersonID: %v", err)
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin seed: %v", err)
	}
	defer tx.Rollback(context.Background())
	writer := keys.NewWriter(nil)
	if _, err := writer.AddPerson(ctx, tx, org, "init", personID, opts.Roles); err != nil {
		t.Fatalf("AddPerson: %v", err)
	}
	if opts.GitHubLogin != "" {
		if _, err := writer.LinkGitHub(ctx, tx, org, "init", personID, opts.GitHubLogin, opts.GitHubID); err != nil {
			t.Fatalf("LinkGitHub: %v", err)
		}
	}
	if _, err := writer.EnrollCredential(ctx, tx, org, "init", facts.CredentialEnrolled{
		CredentialID:   credentialID,
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: opts.BackupEligible,
		UsableAfter:    opts.UsableAfter,
	}); err != nil {
		t.Fatalf("EnrollCredential: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit seed: %v", err)
	}
	return httpKeyWorld{
		org:          org,
		rpID:         rpID,
		origin:       origin,
		personID:     personID,
		credentialID: credentialID,
		auth:         auth,
		githubLogin:  opts.GitHubLogin,
		githubID:     opts.GitHubID,
		backup:       opts.BackupEligible,
	}
}

// addHTTPCredentialForPerson enrolls one more credential (key) for an
// existing person; the returned world signs with the new authenticator and
// carries the person's GitHub identity.
func addHTTPCredentialForPerson(t *testing.T, ctx context.Context, app *pgxpool.Pool, org, rpID, origin, personID, login string, ghID int64, opts httpWorldOpts) httpKeyWorld {
	t.Helper()
	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: opts.CounterStep, BackupEligible: opts.BackupEligible, AAGUID: opts.AAGUID})
	if err != nil {
		t.Fatalf("webauthntest.New: %v", err)
	}
	reg, err := auth.MakeCredential(rpID, origin, []byte("registration-challenge-00000000000"), []byte("user-handle"))
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	credentialID := base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin seed: %v", err)
	}
	defer tx.Rollback(context.Background())
	writer := keys.NewWriter(nil)
	if _, err := writer.EnrollCredential(ctx, tx, org, "init", facts.CredentialEnrolled{
		CredentialID:   credentialID,
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: opts.BackupEligible,
		UsableAfter:    opts.UsableAfter,
	}); err != nil {
		t.Fatalf("EnrollCredential: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit seed: %v", err)
	}
	return httpKeyWorld{
		org:          org,
		rpID:         rpID,
		origin:       origin,
		personID:     personID,
		credentialID: credentialID,
		auth:         auth,
		githubLogin:  login,
		githubID:     ghID,
		backup:       opts.BackupEligible,
	}
}

func httpBeginSignIn(t *testing.T, ctx context.Context, baseURL string) apigen.SignInBeginResponse {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/auth/sign-in/begin", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST beginSignIn: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("beginSignIn status = %d, want 200", resp.StatusCode)
	}
	var body apigen.SignInBeginResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode beginSignIn: %v", err)
	}
	return body
}

func finishSignInBody(t *testing.T, auth *webauthntest.Authenticator, rpID, origin string, begin apigen.SignInBeginResponse, m webauthntest.Mutate) apigen.SignInFinishRequest {
	t.Helper()
	challenge, err := base64.RawURLEncoding.DecodeString(begin.Options.Challenge)
	if err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	a, err := auth.GetAssertion(rpID, origin, challenge, m)
	if err != nil {
		t.Fatalf("GetAssertion: %v", err)
	}
	uh := base64.RawURLEncoding.EncodeToString(a.UserHandle)
	return apigen.SignInFinishRequest{
		Assertion: apigen.WebAuthnAssertion{
			CredentialId:      base64.RawURLEncoding.EncodeToString(a.CredentialID),
			AuthenticatorData: base64.RawURLEncoding.EncodeToString(a.AuthenticatorData),
			ClientDataJson:    base64.RawURLEncoding.EncodeToString(a.ClientDataJSON),
			Signature:         base64.RawURLEncoding.EncodeToString(a.Signature),
			UserHandle:        &uh,
		},
	}
}

func postFinishSignIn(t *testing.T, ctx context.Context, baseURL string, body apigen.SignInFinishRequest, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/auth/sign-in/finish", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST finishSignIn: %v", err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp, buf.Bytes()
}

func sessionSetCookie(t *testing.T, resp *http.Response) (value, raw string) {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name == api.SessionCookieName {
			value = c.Value
		}
	}
	for _, h := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(h, api.SessionCookieName+"=") {
			raw = h
		}
	}
	if value == "" || raw == "" {
		t.Fatalf("no %s Set-Cookie in response", api.SessionCookieName)
	}
	return value, raw
}

// httpSignIn performs a full discoverable sign-in over HTTP and returns the
// session token, parsed Session and the raw Set-Cookie header.
func httpSignIn(t *testing.T, ctx context.Context, baseURL string, w httpKeyWorld) (string, apigen.Session, string) {
	t.Helper()
	begin := httpBeginSignIn(t, ctx, baseURL)
	body := finishSignInBody(t, w.auth, w.rpID, w.origin, begin, webauthntest.Mutate{})
	resp, data := postFinishSignIn(t, ctx, baseURL, body, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("finishSignIn status = %d body = %s", resp.StatusCode, data)
	}
	var session apigen.Session
	if err := json.Unmarshal(data, &session); err != nil {
		t.Fatalf("decode Session: %v", err)
	}
	token, raw := sessionSetCookie(t, resp)
	return token, session, raw
}

type reqOpts struct {
	method  string
	path    string
	body    []byte
	headers map[string]string
	cookies []*http.Cookie
	host    string
}

func doReq(t *testing.T, ctx context.Context, baseURL string, opts reqOpts) (*http.Response, []byte) {
	t.Helper()
	var bodyReader *bytes.Reader
	if opts.body != nil {
		bodyReader = bytes.NewReader(opts.body)
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, opts.method, baseURL+opts.path, bodyReader)
	if err != nil {
		t.Fatal(err)
	}
	if opts.host != "" {
		req.Host = opts.host
	}
	for k, v := range opts.headers {
		req.Header.Set(k, v)
	}
	for _, c := range opts.cookies {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", opts.method, opts.path, err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp, buf.Bytes()
}

func decodeProblemBody(t *testing.T, resp *http.Response, body []byte) apigen.Problem {
	t.Helper()
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json; body=%s", ct, body)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	var p apigen.Problem
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("decode problem %q: %v", body, err)
	}
	if p.Type != "about:blank" {
		t.Errorf("problem type = %q, want about:blank", p.Type)
	}
	return p
}

func sessionCookieReq(token string) *http.Cookie {
	return &http.Cookie{Name: api.SessionCookieName, Value: token}
}

func revokeHTTPCredential(t *testing.T, ctx context.Context, app *pgxpool.Pool, org, credentialID string) {
	t.Helper()
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := keys.NewWriter(nil).RevokeCredential(ctx, tx, org, "app", credentialID); err != nil {
		t.Fatalf("RevokeCredential: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }
