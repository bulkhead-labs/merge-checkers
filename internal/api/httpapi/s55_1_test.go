package httpapi_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_55_1_HTTPSignInSessionCookieAndSignOut(t *testing.T) {
	admin, app, ctx := testDB(t)
	world := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{
		GitHubLogin: "alice", GitHubID: 12345, Roles: []string{"admin"}, CounterStep: 1,
	})
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now})

	begin := httpBeginSignIn(t, ctx, srv.URL)
	if begin.Options.RpId != world.rpID || begin.Options.TimeoutMs != 60000 ||
		begin.Options.UserVerification != apigen.WebAuthnRequestOptionsUserVerificationRequired ||
		begin.Options.AllowCredentialIds != nil {
		t.Errorf("begin options = %+v", begin.Options)
	}
	if len(begin.ChallengeId) != 36 || !strings.HasPrefix(begin.ChallengeId, "chl_") {
		t.Errorf("challenge_id = %q", begin.ChallengeId)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(begin.Options.Challenge)
	if err != nil || len(challenge) != 32 || base64.RawURLEncoding.EncodeToString(challenge) != begin.Options.Challenge {
		t.Fatalf("challenge %q is not canonical 32-byte base64url", begin.Options.Challenge)
	}
	// Discoverable sign-in returns no allow_credential_ids.
	rawBegin, err := json.Marshal(begin)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawBegin, []byte("allow_credential_ids")) {
		t.Errorf("begin response carries allow_credential_ids: %s", rawBegin)
	}

	body := finishSignInBody(t, world.auth, world.rpID, world.origin, begin, webauthntest.Mutate{})
	resp, data := postFinishSignIn(t, ctx, srv.URL, body, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("finishSignIn status = %d body = %s", resp.StatusCode, data)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("finishSignIn Content-Type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("finishSignIn Cache-Control = %q", cc)
	}
	var session apigen.Session
	if err := json.Unmarshal(data, &session); err != nil {
		t.Fatalf("decode Session: %v", err)
	}
	wantExpires := clock.Now().Add(api.DefaultSessionTTL)
	if !session.ExpiresAt.Equal(wantExpires) {
		t.Errorf("session expires_at = %v, want %v", session.ExpiresAt, wantExpires)
	}
	if session.Person.PersonId != world.personID || session.Person.GithubLogin != "alice" ||
		session.Person.GithubId == nil || *session.Person.GithubId != 12345 ||
		len(session.Person.Roles) != 1 || session.Person.Roles[0] != "admin" {
		t.Errorf("Session.Person = %+v", session.Person)
	}
	token, rawCookie := sessionSetCookie(t, resp)
	if len(token) != 47 || !strings.HasPrefix(token, "mcs_") {
		t.Errorf("session token format invalid (length %d)", len(token))
	}
	for _, want := range []string{
		"__Host-mc_session=" + token,
		"Path=/",
		"Max-Age=43200",
		"HttpOnly",
		"Secure",
		"SameSite=Strict",
	} {
		if !strings.Contains(rawCookie, want) {
			t.Errorf("Set-Cookie missing %q: %s", want, rawCookie)
		}
	}
	if strings.Contains(rawCookie, "Domain=") || strings.Contains(strings.ToLower(rawCookie), "domain=") {
		t.Errorf("Set-Cookie must not carry Domain: %s", rawCookie)
	}

	// GET /v1/session with the cookie.
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodGet, path: "/v1/session", cookies: []*http.Cookie{sessionCookieReq(token)},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/session status = %d body=%s", resp.StatusCode, data)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("GET session Content-Type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("GET session Cache-Control = %q", cc)
	}
	var gotSession apigen.Session
	if err := json.Unmarshal(data, &gotSession); err != nil {
		t.Fatalf("decode GET session: %v", err)
	}
	if gotSession.Person.PersonId != world.personID || !gotSession.ExpiresAt.Equal(wantExpires) {
		t.Errorf("GET session = %+v", gotSession)
	}

	// Events and projection store only the token hash; plaintext never lands.
	var assertBody, sessionBody []byte
	var sessionID string
	if err := admin.QueryRow(ctx, `
		SELECT body FROM public.events WHERE org_id = 'acme' AND type = $1 ORDER BY seq DESC LIMIT 1`,
		facts.TypeCredentialAsserted).Scan(&assertBody); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `
		SELECT subject, body FROM public.events WHERE org_id = 'acme' AND type = $1 ORDER BY seq DESC LIMIT 1`,
		facts.TypeSessionStarted).Scan(&sessionID, &sessionBody); err != nil {
		t.Fatal(err)
	}
	asserted, err := facts.DecodeCredentialAsserted(assertBody)
	if err != nil {
		t.Fatalf("decode asserted: %v", err)
	}
	if asserted.CredentialID != world.credentialID || asserted.PersonID != world.personID ||
		asserted.Nonce != begin.Options.Challenge || asserted.Purpose != facts.PurposeSignIn ||
		asserted.Action != "" || asserted.SignCount != 1 {
		t.Errorf("credential.asserted = %+v", asserted)
	}
	started, err := facts.DecodeSessionStarted(sessionBody)
	if err != nil {
		t.Fatalf("decode session.started: %v", err)
	}
	wantHash := api.HashToken(token)
	if started.SessionID != sessionID || started.PersonID != world.personID ||
		started.CredentialID != world.credentialID {
		t.Errorf("session.started = %+v", started)
	}
	wantHashHex := hexString(wantHash[:])
	if started.TokenHash != wantHashHex || started.ExpiresAt != wantExpires.Unix() {
		t.Errorf("session.started token_hash/expiry = %q/%d, want %q/%d", started.TokenHash, started.ExpiresAt, wantHashHex, wantExpires.Unix())
	}
	var storedHash []byte
	if err := admin.QueryRow(ctx, `
		SELECT token_hash FROM public.sessions WHERE org_id = 'acme' AND session_id = $1`, sessionID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(storedHash, wantHash[:]) {
		t.Errorf("sessions.token_hash != sha256(token)")
	}
	rows, err := admin.Query(ctx, `SELECT body FROM public.events WHERE org_id = 'acme'`)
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

	// Sign out with the exact gate Origin clears the cookie and ends the
	// session.
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method:  http.MethodDelete,
		path:    "/v1/session",
		cookies: []*http.Cookie{sessionCookieReq(token)},
		host:    httpRPID,
		headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /v1/session status = %d body=%s", resp.StatusCode, data)
	}
	if len(data) != 0 {
		t.Errorf("DELETE /v1/session body = %q, want empty", data)
	}
	clearRaw := ""
	for _, h := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(h, "__Host-mc_session=") {
			clearRaw = h
		}
	}
	if clearRaw == "" {
		t.Fatal("DELETE session did not clear cookie")
	}
	for _, want := range []string{"__Host-mc_session=;", "Path=/", "Max-Age=0", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(clearRaw, want) {
			t.Errorf("clear Set-Cookie missing %q: %s", want, clearRaw)
		}
	}
	if strings.Contains(strings.ToLower(clearRaw), "domain=") {
		t.Errorf("clear Set-Cookie carries Domain: %s", clearRaw)
	}
	var endedBody []byte
	if err := admin.QueryRow(ctx, `
		SELECT body FROM public.events WHERE org_id = 'acme' AND type = $1 ORDER BY seq DESC LIMIT 1`,
		facts.TypeSessionEnded).Scan(&endedBody); err != nil {
		t.Fatalf("session.ended event missing: %v", err)
	}
	ended, err := facts.DecodeSessionEnded(endedBody)
	if err != nil || ended.SessionID != sessionID {
		t.Errorf("session.ended = %+v, err %v", ended, err)
	}

	// Old cookie is refused on GET and DELETE.
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodGet, path: "/v1/session", cookies: []*http.Cookie{sessionCookieReq(token)},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET ended session status = %d body=%s", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated || p.Status != 401 {
		t.Errorf("GET ended session problem = %+v", p)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method:  http.MethodDelete,
		path:    "/v1/session",
		cookies: []*http.Cookie{sessionCookieReq(token)},
		host:    httpRPID,
		headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("DELETE ended session status = %d body=%s", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("DELETE ended session problem = %+v", p)
	}
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out)
}

func TestS_55_1_HTTPFailurePaths(t *testing.T) {
	admin, app, ctx := testDB(t)
	world := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{
		GitHubLogin: "alice", GitHubID: 12345, CounterStep: 1,
	})
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	srv := apitest.NewServer(t, app, httpapi.Options{
		Now:                clock.Now,
		SignInChallengeTTL: time.Minute,
	})
	eventsCount := func() int {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id = 'acme'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	validBody := apigen.SignInFinishRequest{
		Assertion: apigen.WebAuthnAssertion{
			CredentialId:      "AQID",
			AuthenticatorData: "AQID",
			ClientDataJson:    "AQID",
			Signature:         "AQID",
		},
	}
	rawValidBody, err := json.Marshal(validBody)
	if err != nil {
		t.Fatal(err)
	}

	// Malformed request bodies and fields are 400 invalid_parameter and
	// append nothing.
	t.Run("malformed bodies", func(t *testing.T) {
		before := eventsCount()
		credID := base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3})
		cases := []struct {
			name        string
			contentType string
			body        string
		}{
			{"missing content type", "", string(rawValidBody)},
			{"wrong content type", "text/plain", string(rawValidBody)},
			{"empty body", "application/json", ""},
			{"invalid json", "application/json", "{"},
			{"non object", "application/json", `[]`},
			{"missing assertion", "application/json", `{}`},
			{"null assertion", "application/json", `{"assertion":null}`},
			{"unknown top field", "application/json", strings.TrimSuffix(string(rawValidBody), "}") + `,"extra":1}`},
			{"unknown assertion field", "application/json", `{"assertion":{"credential_id":"` + credID + `","authenticator_data":"AQID","client_data_json":"AQID","signature":"AQID","extra":"x"}}`},
			{"duplicate assertion key", "application/json", `{"assertion":{"credential_id":"` + credID + `","credential_id":"` + credID + `","authenticator_data":"AQID","client_data_json":"AQID","signature":"AQID"}}`},
			{"missing signature", "application/json", `{"assertion":{"credential_id":"` + credID + `","authenticator_data":"AQID","client_data_json":"AQID"}}`},
			{"padded base64", "application/json", `{"assertion":{"credential_id":"AQID=","authenticator_data":"AQID","client_data_json":"AQID","signature":"AQID"}}`},
			{"standard alphabet", "application/json", `{"assertion":{"credential_id":"AQID","authenticator_data":"AQ+D","client_data_json":"AQID","signature":"AQID"}}`},
			{"empty field", "application/json", `{"assertion":{"credential_id":"","authenticator_data":"AQID","client_data_json":"AQID","signature":"AQID"}}`},
			{"user_handle not string", "application/json", `{"assertion":{"credential_id":"` + credID + `","authenticator_data":"AQID","client_data_json":"AQID","signature":"AQID","user_handle":1}}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				body := []byte(tc.body)
				resp, data := doReq(t, ctx, srv.URL, reqOpts{
					method:  http.MethodPost,
					path:    "/v1/auth/sign-in/finish",
					body:    body,
					headers: map[string]string{"Content-Type": tc.contentType},
				})
				if resp.StatusCode != http.StatusBadRequest {
					t.Fatalf("status = %d body=%s, want 400", resp.StatusCode, data)
				}
				if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter || p.Status != 400 {
					t.Errorf("problem = %+v, want 400 invalid_parameter", p)
				}
			})
		}
		if got := eventsCount(); got != before {
			t.Errorf("malformed bodies appended events: %d -> %d", before, got)
		}
	})

	// Malformed/duplicate cookies are 400 invalid_parameter.
	t.Run("malformed and duplicate session cookies", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			cookies []*http.Cookie
			raw     string
		}{
			{"garbage token", []*http.Cookie{sessionCookieReq("garbage")}, ""},
			{"short token", []*http.Cookie{sessionCookieReq("mcs_short")}, ""},
			{"duplicate cookie", []*http.Cookie{sessionCookieReq("garbage"), sessionCookieReq("garbage")}, ""},
			{"malformed pair", nil, "broken"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				opts := reqOpts{method: http.MethodGet, path: "/v1/session", cookies: tc.cookies}
				if tc.raw != "" {
					opts.headers = map[string]string{"Cookie": tc.raw}
				}
				resp, data := doReq(t, ctx, srv.URL, opts)
				if resp.StatusCode != http.StatusBadRequest {
					t.Fatalf("status = %d body=%s, want 400", resp.StatusCode, data)
				}
				if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
					t.Errorf("problem = %+v", p)
				}
			})
		}
	})

	// Failed assertions burn the challenge and change no state.
	t.Run("replayed challenge and verifier failures", func(t *testing.T) {
		before := eventsCount()
		begin := httpBeginSignIn(t, ctx, srv.URL)
		bad := finishSignInBody(t, world.auth, world.rpID, world.origin, begin, webauthntest.Mutate{CorruptSignature: true})
		resp, data := postFinishSignIn(t, ctx, srv.URL, bad, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("bad signature status = %d body=%s, want 401", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
			t.Errorf("bad signature problem = %+v", p)
		}
		if _, hasCookie := resp.Header["Set-Cookie"]; hasCookie {
			t.Errorf("failed sign-in set cookie: %v", resp.Header["Set-Cookie"])
		}
		replay := finishSignInBody(t, world.auth, world.rpID, world.origin, begin, webauthntest.Mutate{})
		resp, data = postFinishSignIn(t, ctx, srv.URL, replay, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("replayed challenge status = %d body=%s, want 401", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
			t.Errorf("replayed challenge problem = %+v", p)
		}
		if got := eventsCount(); got != before {
			t.Errorf("failed verifier attempts appended events: %d -> %d", before, got)
		}

		mutations := []struct {
			name   string
			mutate webauthntest.Mutate
		}{
			{"wrong origin", webauthntest.Mutate{Origin: strPtr("https://evil.example.com")}},
			{"wrong rp", webauthntest.Mutate{RPID: strPtr("other.example.com")}},
			{"wrong challenge", webauthntest.Mutate{Challenge: []byte("01234567890123456789012345678901")}},
			{"uv false", webauthntest.Mutate{UV: boolPtr(false)}},
			{"bad signature", webauthntest.Mutate{SignWithAnotherKey: true}},
		}
		for _, tc := range mutations {
			t.Run(tc.name, func(t *testing.T) {
				b := httpBeginSignIn(t, ctx, srv.URL)
				body := finishSignInBody(t, world.auth, world.rpID, world.origin, b, tc.mutate)
				r, d := postFinishSignIn(t, ctx, srv.URL, body, nil)
				if r.StatusCode != http.StatusUnauthorized {
					t.Fatalf("status = %d body=%s, want 401", r.StatusCode, d)
				}
				if p := decodeProblemBody(t, r, d); p.Code != apigen.ProblemCodeUnauthenticated {
					t.Errorf("problem = %+v", p)
				}
			})
		}
	})

	// Expired challenge.
	t.Run("expired challenge", func(t *testing.T) {
		begin := httpBeginSignIn(t, ctx, srv.URL)
		clock.Advance(2 * time.Minute)
		body := finishSignInBody(t, world.auth, world.rpID, world.origin, begin, webauthntest.Mutate{})
		resp, data := postFinishSignIn(t, ctx, srv.URL, body, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expired challenge status = %d body=%s, want 401", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
			t.Errorf("problem = %+v", p)
		}
	})

	// Unknown credential.
	t.Run("unknown credential", func(t *testing.T) {
		before := eventsCount()
		unknownAuth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unknownAuth.MakeCredential(world.rpID, world.origin, []byte("registration"), []byte("u")); err != nil {
			t.Fatal(err)
		}
		begin := httpBeginSignIn(t, ctx, srv.URL)
		body := finishSignInBody(t, unknownAuth, world.rpID, world.origin, begin, webauthntest.Mutate{})
		resp, data := postFinishSignIn(t, ctx, srv.URL, body, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unknown credential status = %d body=%s, want 401", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
			t.Errorf("problem = %+v", p)
		}
		if got := eventsCount(); got != before {
			t.Errorf("unknown credential appended events: %d -> %d", before, got)
		}
	})

	// Malformed client_data_json is a 401 (not a 400 field error) once the
	// base64url field decodes.
	t.Run("malformed client data", func(t *testing.T) {
		badClientData := base64.RawURLEncoding.EncodeToString([]byte(`{"type":"webauthn.get"`))
		begin := httpBeginSignIn(t, ctx, srv.URL)
		body := finishSignInBody(t, world.auth, world.rpID, world.origin, begin, webauthntest.Mutate{})
		body.Assertion.ClientDataJson = badClientData
		resp, data := postFinishSignIn(t, ctx, srv.URL, body, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("malformed client data status = %d body=%s, want 401", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
			t.Errorf("problem = %+v", p)
		}
	})

	// Counter regression: recorded and refused, counter unchanged, no session.
	t.Run("counter regression", func(t *testing.T) {
		// First valid sign-in sets the stored counter above zero.
		_, _, _ = httpSignIn(t, ctx, srv.URL, world)
		var beforeCounter int64
		if err := admin.QueryRow(ctx, `SELECT sign_count FROM public.credentials WHERE org_id = 'acme' AND credential_id = $1`, world.credentialID).Scan(&beforeCounter); err != nil {
			t.Fatal(err)
		}
		var beforeSessions int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.sessions WHERE org_id = 'acme'`).Scan(&beforeSessions); err != nil {
			t.Fatal(err)
		}
		begin := httpBeginSignIn(t, ctx, srv.URL)
		zero := uint32(0)
		body := finishSignInBody(t, world.auth, world.rpID, world.origin, begin, webauthntest.Mutate{Counter: &zero})
		resp, data := postFinishSignIn(t, ctx, srv.URL, body, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("counter regression status = %d body=%s, want 401", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
			t.Errorf("problem = %+v", p)
		}
		var regressionBody []byte
		if err := admin.QueryRow(ctx, `
			SELECT body FROM public.events WHERE org_id = 'acme' AND type = $1 ORDER BY seq DESC LIMIT 1`,
			facts.TypeCredentialCounterRegression).Scan(&regressionBody); err != nil {
			t.Fatalf("counter regression event missing: %v", err)
		}
		reg, err := facts.DecodeCredentialCounterRegression(regressionBody)
		if err != nil {
			t.Fatal(err)
		}
		if reg.Nonce != begin.Options.Challenge || reg.PresentedSignCount != 0 ||
			reg.StoredSignCount != beforeCounter || reg.Purpose != facts.PurposeSignIn || reg.Action != "" {
			t.Errorf("regression payload = %+v", reg)
		}
		var afterCounter int64
		if err := admin.QueryRow(ctx, `SELECT sign_count FROM public.credentials WHERE org_id = 'acme' AND credential_id = $1`, world.credentialID).Scan(&afterCounter); err != nil {
			t.Fatal(err)
		}
		if afterCounter != beforeCounter {
			t.Errorf("sign_count changed on regression: %d -> %d", beforeCounter, afterCounter)
		}
		var afterSessions int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.sessions WHERE org_id = 'acme'`).Scan(&afterSessions); err != nil {
			t.Fatal(err)
		}
		if afterSessions != beforeSessions {
			t.Errorf("sessions after regression = %d, want %d", afterSessions, beforeSessions)
		}
	})
}

func TestS_55_1_HTTPExpiryRevocationAndUnlinkedPerson(t *testing.T) {
	admin, app, ctx := testDB(t)
	world := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{CounterStep: 1})
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now})

	token, session, _ := httpSignIn(t, ctx, srv.URL, world)
	if session.Person.GithubLogin != "" || session.Person.GithubId != nil {
		t.Errorf("unlinked person = %+v, want empty github_login and null github_id", session.Person)
	}
	resp, data := doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodGet, path: "/v1/session", cookies: []*http.Cookie{sessionCookieReq(token)},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET session status = %d body=%s", resp.StatusCode, data)
	}

	// Advance past the absolute 12h expiry; the cookie is refused.
	clock.Advance(api.DefaultSessionTTL + time.Second)
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodGet, path: "/v1/session", cookies: []*http.Cookie{sessionCookieReq(token)},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired session status = %d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("expired session problem = %+v", p)
	}

	// A fresh sign-in at the advanced clock works; revoking its credential
	// invalidates the session and refuses new sign-in.
	token2, _, _ := httpSignIn(t, ctx, srv.URL, world)
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodGet, path: "/v1/session", cookies: []*http.Cookie{sessionCookieReq(token2)},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET fresh session status = %d body=%s", resp.StatusCode, data)
	}
	revokeHTTPCredential(t, ctx, app, "acme", world.credentialID)
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodGet, path: "/v1/session", cookies: []*http.Cookie{sessionCookieReq(token2)},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked-credential session status = %d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("revoked-credential session problem = %+v", p)
	}
	begin := httpBeginSignIn(t, ctx, srv.URL)
	body := finishSignInBody(t, world.auth, world.rpID, world.origin, begin, webauthntest.Mutate{})
	resp, data = postFinishSignIn(t, ctx, srv.URL, body, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked credential sign-in status = %d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("revoked credential sign-in problem = %+v", p)
	}
	_ = admin
}
