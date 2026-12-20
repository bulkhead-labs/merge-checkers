package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_55_1_RealStackSignInSessionSignOut(t *testing.T) {
	sf := devstacktest.Start(t, devstacktest.Options{Roles: []string{"serve"}})
	if sf.App == nil || sf.App.URL == "" {
		t.Fatalf("stack.json missing app url: %+v", sf)
	}
	u, err := url.Parse(sf.App.URL)
	if err != nil || u.Port() == "" {
		t.Fatalf("parse app URL %q: %v", sf.App.URL, err)
	}
	rpID := "localhost"
	origin := "http://localhost:" + u.Port()
	hostHeader := "localhost:" + u.Port()
	baseURL := sf.App.URL
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	appDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatalf("DSNAs mc_app: %v", err)
	}
	appPool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatalf("open mc_app pool: %v", err)
	}
	t.Cleanup(appPool.Close)

	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth.MakeCredential(rpID, origin, []byte("01234567890123456789012345678901"), []byte("user-handle"))
	if err != nil {
		t.Fatal(err)
	}
	credID := base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	personID, err := keys.NewPersonID()
	if err != nil {
		t.Fatal(err)
	}
	seedTx, err := appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writer := keys.NewWriter(nil)
	if _, err := writer.ConfigureRP(ctx, seedTx, "acme", "init", rpID, origin); err != nil {
		_ = seedTx.Rollback(ctx)
		t.Fatalf("ConfigureRP: %v", err)
	}
	if _, err := writer.AddPerson(ctx, seedTx, "acme", "init", personID, []string{"admin"}); err != nil {
		_ = seedTx.Rollback(ctx)
		t.Fatalf("AddPerson: %v", err)
	}
	if _, err := writer.LinkGitHub(ctx, seedTx, "acme", "init", personID, "alice", 12345); err != nil {
		_ = seedTx.Rollback(ctx)
		t.Fatalf("LinkGitHub: %v", err)
	}
	if _, err := writer.EnrollCredential(ctx, seedTx, "acme", "init", facts.CredentialEnrolled{
		CredentialID:   credID,
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: false,
		UsableAfter:    0,
	}); err != nil {
		_ = seedTx.Rollback(ctx)
		t.Fatalf("EnrollCredential: %v", err)
	}
	if err := seedTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// beginSignIn
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/auth/sign-in/begin", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("beginSignIn: %v", err)
	}
	var begin apigen.SignInBeginResponse
	if err := json.NewDecoder(resp.Body).Decode(&begin); err != nil {
		resp.Body.Close()
		t.Fatalf("decode begin: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("begin status = %d", resp.StatusCode)
	}
	if begin.Options.RpId != rpID || begin.Options.UserVerification != "required" || begin.Options.AllowCredentialIds != nil {
		t.Errorf("begin options = %+v", begin.Options)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(begin.Options.Challenge)
	if err != nil || len(challenge) != 32 {
		t.Fatalf("challenge %q invalid", begin.Options.Challenge)
	}

	// finishSignIn
	a, err := auth.GetAssertion(rpID, origin, challenge, webauthntest.Mutate{})
	if err != nil {
		t.Fatal(err)
	}
	uh := base64.RawURLEncoding.EncodeToString(a.UserHandle)
	finishBody, err := json.Marshal(apigen.SignInFinishRequest{Assertion: apigen.WebAuthnAssertion{
		CredentialId:      base64.RawURLEncoding.EncodeToString(a.CredentialID),
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(a.AuthenticatorData),
		ClientDataJson:    base64.RawURLEncoding.EncodeToString(a.ClientDataJSON),
		Signature:         base64.RawURLEncoding.EncodeToString(a.Signature),
		UserHandle:        &uh,
	}})
	if err != nil {
		t.Fatal(err)
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/auth/sign-in/finish", bytes.NewReader(finishBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("finishSignIn: %v", err)
	}
	var finishBuf bytes.Buffer
	_, _ = finishBuf.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("finish status = %d body=%s", resp.StatusCode, finishBuf.String())
	}
	var session apigen.Session
	if err := json.Unmarshal(finishBuf.Bytes(), &session); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if session.Person.PersonId != personID || session.Person.GithubLogin != "alice" ||
		session.Person.GithubId == nil || *session.Person.GithubId != 12345 {
		t.Errorf("session person = %+v", session.Person)
	}
	rawCookie := ""
	for _, h := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(h, api.SessionCookieName+"=") {
			rawCookie = h
		}
	}
	if rawCookie == "" {
		t.Fatal("finishSignIn did not set session cookie")
	}
	for _, want := range []string{"__Host-mc_session=mcs_", "Path=/", "Max-Age=43200", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(rawCookie, want) {
			t.Errorf("Set-Cookie missing %q: %s", want, rawCookie)
		}
	}
	if strings.Contains(strings.ToLower(rawCookie), "domain=") {
		t.Errorf("Set-Cookie carries Domain: %s", rawCookie)
	}
	token := ""
	for _, c := range resp.Cookies() {
		if c.Name == api.SessionCookieName {
			token = c.Value
		}
	}
	if len(token) != 47 || !strings.HasPrefix(token, "mcs_") {
		t.Fatalf("session token format invalid")
	}

	// GET /v1/session with the cookie.
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: api.SessionCookieName, Value: token})
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("getSession: %v", err)
	}
	var gotSession apigen.Session
	if err := json.NewDecoder(resp.Body).Decode(&gotSession); err != nil {
		resp.Body.Close()
		t.Fatalf("decode getSession: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("getSession status = %d", resp.StatusCode)
	}
	if gotSession.Person.PersonId != personID || gotSession.Person.GithubLogin != "alice" {
		t.Errorf("getSession = %+v", gotSession)
	}

	// DELETE /v1/session with the exact Origin and matching Host.
	req, err = http.NewRequestWithContext(ctx, http.MethodDelete, baseURL+"/v1/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = hostHeader
	req.Header.Set("Origin", origin)
	req.AddCookie(&http.Cookie{Name: api.SessionCookieName, Value: token})
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("endSession: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("endSession status = %d", resp.StatusCode)
	}
	oldCookieRefused := false
	for _, h := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(h, api.SessionCookieName+"=") && strings.Contains(h, "Max-Age=0") {
			oldCookieRefused = true
		}
	}
	if !oldCookieRefused {
		t.Errorf("endSession did not clear cookie with Max-Age=0")
	}

	// Old cookie is refused.
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: api.SessionCookieName, Value: token})
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("getSession after end: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("getSession after end status = %d, want 401", resp.StatusCode)
	}

	// Events and database carry only the token hash; serve logs carry no token.
	adminPool, err := pgxpool.New(ctx, sf.DatabaseURL)
	if err != nil {
		t.Fatalf("open admin pool: %v", err)
	}
	t.Cleanup(adminPool.Close)
	var startedSeq int64
	var startedBody, endedBody, assertedBody []byte
	if err := adminPool.QueryRow(ctx, `
		SELECT seq, body FROM public.events WHERE org_id = 'acme' AND type = $1 ORDER BY seq DESC LIMIT 1`,
		facts.TypeSessionStarted).Scan(&startedSeq, &startedBody); err != nil {
		t.Fatalf("load session.started: %v", err)
	}
	if err := adminPool.QueryRow(ctx, `
		SELECT body FROM public.events WHERE org_id = 'acme' AND type = $1 ORDER BY seq DESC LIMIT 1`,
		facts.TypeSessionEnded).Scan(&endedBody); err != nil {
		t.Fatalf("load session.ended: %v", err)
	}
	if err := adminPool.QueryRow(ctx, `
		SELECT body FROM public.events WHERE org_id = 'acme' AND type = $1 ORDER BY seq DESC LIMIT 1`,
		facts.TypeCredentialAsserted).Scan(&assertedBody); err != nil {
		t.Fatalf("load credential.asserted: %v", err)
	}
	started, err := facts.DecodeSessionStarted(startedBody)
	if err != nil {
		t.Fatalf("decode session.started: %v", err)
	}
	wantHash := api.HashToken(token)
	if started.PersonID != personID || started.CredentialID != credID ||
		started.TokenHash != hex.EncodeToString(wantHash[:]) {
		t.Errorf("session.started = %+v", started)
	}
	expiry := time.Unix(started.ExpiresAt, 0)
	if d := time.Until(expiry); d < 11*time.Hour || d > 13*time.Hour {
		t.Errorf("session expiry %v is not about 12h away", expiry)
	}
	asserted, err := facts.DecodeCredentialAsserted(assertedBody)
	if err != nil {
		t.Fatalf("decode asserted: %v", err)
	}
	if asserted.CredentialID != credID || asserted.PersonID != personID ||
		asserted.Nonce != begin.Options.Challenge || asserted.Purpose != facts.PurposeSignIn ||
		asserted.Action != "" || asserted.SignCount != 1 {
		t.Errorf("credential.asserted = %+v", asserted)
	}
	ended, err := facts.DecodeSessionEnded(endedBody)
	if err != nil || ended.SessionID != started.SessionID {
		t.Errorf("session.ended = %+v, err %v", ended, err)
	}
	var storedHash []byte
	if err := adminPool.QueryRow(ctx, `
		SELECT token_hash FROM public.sessions WHERE org_id = 'acme' AND session_id = $1`, started.SessionID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(storedHash, wantHash[:]) {
		t.Errorf("stored session token hash mismatch")
	}
	rows, err := adminPool.Query(ctx, `SELECT body FROM public.events WHERE org_id = 'acme'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var evBody []byte
		if err := rows.Scan(&evBody); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(evBody, []byte(token)) || bytes.Contains(evBody, []byte("mcs_")) {
			t.Error("event body leaked session token")
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(sf.StackDir, "logs", "serve.log")
	if data, err := os.ReadFile(logPath); err == nil {
		if strings.Contains(string(data), token) || strings.Contains(string(data), "mcs_") {
			t.Errorf("serve log contains session token material")
		}
	} else if !os.IsNotExist(err) {
		t.Fatalf("read serve log: %v", err)
	}
}
