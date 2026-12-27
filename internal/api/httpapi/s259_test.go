package httpapi_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestS_259_3_HTTPGetSetupStatusOnlyField(t *testing.T) {
	admin, app, ctx := testDB(t)
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now})
	get := func() (int, http.Header, []byte) {
		t.Helper()
		resp, data := doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/setup"})
		return resp.StatusCode, resp.Header, data
	}
	checkTrue := func(label string) {
		t.Helper()
		status, header, data := get()
		if status != http.StatusOK {
			t.Fatalf("%s: status = %d body=%s, want 200", label, status, data)
		}
		if header.Get("Content-Type") != "application/json" || header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers = %q/%q, want application/json and no-store", label, header.Get("Content-Type"), header.Get("Cache-Control"))
		}
		if string(bytes.TrimSpace(data)) != `{"setup_required":true}` {
			t.Errorf("%s: body = %s, want only setup_required true", label, data)
		}
	}
	checkFalse := func(label string) {
		t.Helper()
		status, header, data := get()
		if status != http.StatusOK {
			t.Fatalf("%s: status = %d body=%s, want 200", label, status, data)
		}
		if header.Get("Content-Type") != "application/json" || header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers = %q/%q, want application/json and no-store", label, header.Get("Content-Type"), header.Get("Cache-Control"))
		}
		if string(bytes.TrimSpace(data)) != `{"setup_required":false}` {
			t.Errorf("%s: body = %s, want only setup_required false", label, data)
		}
	}
	checkTrue("before first run")
	world := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{
		GitHubLogin: "alice", GitHubID: 42, CounterStep: 1,
	})
	// setup status flips false once any credential exists.
	checkFalse("after first key")
	revokeHTTPCredential(t, ctx, app, "acme", world.credentialID)
	checkFalse("after first key revoked")
	var creds int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.credentials WHERE org_id='acme'`).Scan(&creds); err != nil || creds != 1 {
		t.Fatalf("credentials count = %d, %v", creds, err)
	}
}

func TestS_259_4_HTTPInspectEnrollInviteNoLoginIdenticalFailuresNoConsume(t *testing.T) {
	admin, app, ctx := testDB(t)
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	res, err := enroll.Bootstrap(ctx, app, enroll.BootstrapOptions{
		Org: "acme", Actor: "init", GitHubLogin: "alice",
		RPID: httpRPID, Origin: httpOrigin, Now: clock.Now,
		InviteTTL: 15 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now})
	postInspect := func(body any) (*http.Response, []byte) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return doReq(t, ctx, srv.URL, reqOpts{
			method: http.MethodPost, path: "/v1/enroll/inspect", body: raw,
			headers: map[string]string{"Content-Type": "application/json"},
		})
	}
	beforeEvents := func() int {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := beforeEvents()
	code, ok := enroll.NormalizeSetupCode(strings.TrimPrefix(res.InviteURL, httpOrigin+"/create-organization#code="))
	if !ok {
		t.Fatalf("bootstrap code in %q invalid", res.InviteURL)
	}
	resp, data := postInspect(map[string]string{"invite_token": res.Code})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("inspect setup status=%d body=%s", resp.StatusCode, data)
	}
	if resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("inspect headers = %q/%q", resp.Header.Get("Content-Type"), resp.Header.Get("Cache-Control"))
	}
	var insp apigen.EnrollInviteInspection
	if err := json.Unmarshal(data, &insp); err != nil {
		t.Fatal(err)
	}
	if insp.Kind != apigen.CreateOrganization || insp.Org != "acme" || !insp.ExpiresAt.Equal(res.ExpiresAt) {
		t.Errorf("inspection = %+v, want create_organization acme %v", insp, res.ExpiresAt)
	}
	// Exact JSON shape: no expected login, token, hash, invite id or person id.
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 3 {
		t.Errorf("inspect JSON fields = %v, want exactly expires_at, kind and org", raw)
	}
	for _, forbidden := range []string{"alice", code, res.Code, res.InviteID, res.PersonID} {
		if forbidden != "" && bytes.Contains(data, []byte(forbidden)) {
			t.Errorf("inspect response leaked %q: %s", forbidden, data)
		}
	}
	if beforeEvents() != before {
		t.Error("inspect appended events")
	}
	var consumed pgtype.Timestamptz
	if err := admin.QueryRow(ctx, `SELECT consumed_at FROM public.enroll_invites WHERE org_id='acme' AND invite_id=$1`, res.InviteID).Scan(&consumed); err != nil {
		t.Fatal(err)
	}
	if consumed.Valid {
		t.Error("inspect consumed the setup code")
	}

	// Bad, used and expired values all get the same 401 body.
	respBad, badBody := postInspect(map[string]string{"invite_token": "0000-0000-0000-0000-0000"})
	if respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("inspect unknown status=%d body=%s, want 401", respBad.StatusCode, badBody)
	}
	respMal, malBody := postInspect(map[string]string{"invite_token": "short"})
	if respMal.StatusCode != http.StatusUnauthorized || !bytes.Equal(badBody, malBody) {
		t.Errorf("inspect malformed = %d %s, want identical 401 as unknown %s", respMal.StatusCode, malBody, badBody)
	}
	if bytes.Contains(badBody, []byte(code)) || bytes.Contains(badBody, []byte("alice")) {
		t.Errorf("inspect 401 leaked material: %s", badBody)
	}
	if p := decodeProblemBody(t, respBad, badBody); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("inspect unknown problem = %+v", p)
	}
	// Mark the row used and verify the identical 401.
	if _, err := admin.Exec(ctx, `UPDATE public.enroll_invites SET consumed_at = created_at WHERE org_id='acme' AND invite_id=$1`, res.InviteID); err != nil {
		t.Fatal(err)
	}
	respUsed, usedBody := postInspect(map[string]string{"invite_token": res.Code})
	if respUsed.StatusCode != http.StatusUnauthorized || !bytes.Equal(badBody, usedBody) {
		t.Errorf("inspect used = %d %s, want identical 401 as unknown %s", respUsed.StatusCode, usedBody, badBody)
	}
	// Expired code gives the identical 401 too.
	expiredDB := pgtest.NewDB(t)
	expiredApp := expiredDB.PoolAs(t, store.RoleApp)
	expiredRes, err := enroll.Bootstrap(ctx, expiredApp, enroll.BootstrapOptions{
		Org: "acme", Actor: "init", GitHubLogin: "alice",
		RPID: httpRPID, Origin: httpOrigin, Now: clock.Now, InviteTTL: 15 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(16 * time.Minute)
	expiredSrv := apitest.NewServer(t, expiredApp, httpapi.Options{Now: clock.Now})
	rawExp, _ := json.Marshal(map[string]string{"invite_token": expiredRes.Code})
	respExp, expBody := doReq(t, ctx, expiredSrv.URL, reqOpts{
		method: http.MethodPost, path: "/v1/enroll/inspect", body: rawExp,
		headers: map[string]string{"Content-Type": "application/json"},
	})
	if respExp.StatusCode != http.StatusUnauthorized || !bytes.Equal(badBody, expBody) {
		t.Errorf("inspect expired = %d %s, want identical 401 as unknown %s", respExp.StatusCode, expBody, badBody)
	}

	// Malformed bodies are 400 invalid_parameter.
	for _, tc := range []struct {
		name string
		body any
	}{
		{"missing field", map[string]string{}},
		{"extra field", map[string]string{"invite_token": "x", "extra": "y"}},
		{"non-string", map[string]any{"invite_token": 1}},
	} {
		resp, data := postInspect(tc.body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s status=%d body=%s, want 400", tc.name, resp.StatusCode, data)
		} else if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
			t.Errorf("%s problem=%+v, want invalid_parameter", tc.name, p)
		}
	}

	// A join invite returns kind join, org and expiry, never the login/token.
	env := newS58H(t, s58HOptions{
		extra: []httpWorldOpts{{Roles: []string{"member"}, GitHubLogin: "carol", GitHubID: 43, CounterStep: 1}},
	})
	carol := env.extras[0]
	applied := s126HApplyKeyEnroll(t, env, carol.personID)
	adminCookie := env.signIn(env.admin)
	invResp, invData := s126HInvite(t, env, adminCookie, s126HInviteBody(applied.ProposalId), nil)
	if invResp.StatusCode != http.StatusCreated {
		t.Fatalf("create join invite status=%d body=%s", invResp.StatusCode, invData)
	}
	var joinInv apigen.EnrollmentInvite
	if err := json.Unmarshal(invData, &joinInv); err != nil {
		t.Fatal(err)
	}
	joinToken := s126HInviteToken(t, joinInv.Url)
	joinEventsBefore := env.countEvents()
	rawJoin, _ := json.Marshal(map[string]string{"invite_token": joinToken})
	joinResp, joinData := doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/enroll/inspect", body: rawJoin,
		headers: map[string]string{"Content-Type": "application/json"},
	})
	if joinResp.StatusCode != http.StatusOK {
		t.Fatalf("inspect join status=%d body=%s", joinResp.StatusCode, joinData)
	}
	var joinInsp apigen.EnrollInviteInspection
	if err := json.Unmarshal(joinData, &joinInsp); err != nil {
		t.Fatal(err)
	}
	if joinInsp.Kind != apigen.Join || joinInsp.Org != "acme" || !joinInsp.ExpiresAt.Equal(joinInv.ExpiresAt) {
		t.Errorf("join inspection = %+v, want join acme %v", joinInsp, joinInv.ExpiresAt)
	}
	for _, forbidden := range []string{"carol", joinToken, joinInv.InviteId} {
		if forbidden != "" && bytes.Contains(joinData, []byte(forbidden)) {
			t.Errorf("join inspect response leaked %q: %s", forbidden, joinData)
		}
	}
	if env.countEvents() != joinEventsBefore {
		t.Error("join inspect appended events")
	}
	// Inspect does not consume: the same invite still inspects identically and
	// its row remains unconsumed.
	joinResp2, joinData2 := doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/enroll/inspect", body: rawJoin,
		headers: map[string]string{"Content-Type": "application/json"},
	})
	if joinResp2.StatusCode != http.StatusOK || !bytes.Equal(joinData, joinData2) {
		t.Errorf("second inspect join = %d %s, want identical 200 %s", joinResp2.StatusCode, joinData2, joinData)
	}
	var joinConsumed pgtype.Timestamptz
	if err := env.adminPool.QueryRow(env.ctx, `SELECT consumed_at FROM public.enroll_invites WHERE org_id='acme' AND invite_id=$1`, joinInv.InviteId).Scan(&joinConsumed); err != nil {
		t.Fatal(err)
	}
	if joinConsumed.Valid {
		t.Error("inspect consumed the join invite")
	}
}

func TestS_259_2_HTTPCrossOrgBootstrapRefusedKeepsSignInAndCode(t *testing.T) {
	t.Run("before first key", func(t *testing.T) {
		admin, app, ctx := testDB(t)
		clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
		res, err := enroll.Bootstrap(ctx, app, enroll.BootstrapOptions{
			Org: "acme", Actor: "init", GitHubLogin: "alice",
			RPID: httpRPID, Origin: httpOrigin, Now: clock.Now, InviteTTL: 15 * time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now})
		countEvents := func() int {
			t.Helper()
			var n int
			if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		beforeEvents := countEvents()
		beforeInvites := 0
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.enroll_invites`).Scan(&beforeInvites); err != nil {
			t.Fatal(err)
		}
		for _, wrongOrg := range []string{"globex", "Acme"} {
			if _, err := enroll.Bootstrap(ctx, app, enroll.BootstrapOptions{
				Org: wrongOrg, Actor: "init", GitHubLogin: "alice",
				RPID: httpRPID, Origin: httpOrigin, Now: clock.Now, InviteTTL: 15 * time.Minute,
			}); !errorsIsBootstrapConflict(err) {
				t.Fatalf("Bootstrap(%q) = %v, want ErrBootstrapConflict", wrongOrg, err)
			}
		}
		if got := countEvents(); got != beforeEvents {
			t.Errorf("cross-org bootstrap attempts appended events: %d -> %d", beforeEvents, got)
		}
		var gateCount, invites int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.gate_rp`).Scan(&gateCount); err != nil {
			t.Fatal(err)
		}
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.enroll_invites`).Scan(&invites); err != nil {
			t.Fatal(err)
		}
		if gateCount != 1 || invites != beforeInvites {
			t.Errorf("after refused cross-org attempts gate_rp=%d enroll_invites=%d, want 1 and %d", gateCount, invites, beforeInvites)
		}
		// Sign-in still starts and the leaked-equivalent first code still works.
		begin := httpBeginSignIn(t, ctx, srv.URL)
		if begin.Options.RpId != httpRPID || begin.ChallengeId == "" {
			t.Errorf("sign-in begin after refused cross-org bootstrap = %+v", begin)
		}
		raw, _ := json.Marshal(map[string]string{"invite_token": res.Code})
		resp, data := doReq(t, ctx, srv.URL, reqOpts{
			method: http.MethodPost, path: "/v1/enroll/inspect", body: raw,
			headers: map[string]string{"Content-Type": "application/json"},
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("inspect first setup code after refused cross-org bootstrap status=%d body=%s", resp.StatusCode, data)
		}
		var insp apigen.EnrollInviteInspection
		if err := json.Unmarshal(data, &insp); err != nil {
			t.Fatal(err)
		}
		if insp.Kind != apigen.CreateOrganization || insp.Org != "acme" {
			t.Errorf("inspection after refused cross-org bootstrap = %+v", insp)
		}
	})

	t.Run("after first key", func(t *testing.T) {
		admin, app, ctx := testDB(t)
		clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
		world := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{
			GitHubLogin: "alice", GitHubID: 42, CounterStep: 1,
		})
		srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now})
		countEvents := func() int {
			t.Helper()
			var n int
			if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		beforeEvents := countEvents()
		for _, wrongOrg := range []string{"globex", "Acme"} {
			if _, err := enroll.Bootstrap(ctx, app, enroll.BootstrapOptions{
				Org: wrongOrg, Actor: "init", GitHubLogin: "alice",
				RPID: httpRPID, Origin: httpOrigin, Now: clock.Now, InviteTTL: 15 * time.Minute,
			}); !errorsIsBootstrapConflict(err) {
				t.Fatalf("Bootstrap(%q) after first key = %v, want ErrBootstrapConflict", wrongOrg, err)
			}
		}
		if got := countEvents(); got != beforeEvents {
			t.Errorf("cross-org bootstrap attempts after first key appended events: %d -> %d", beforeEvents, got)
		}
		var gateCount, invites int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.gate_rp`).Scan(&gateCount); err != nil {
			t.Fatal(err)
		}
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.enroll_invites`).Scan(&invites); err != nil {
			t.Fatal(err)
		}
		if gateCount != 1 || invites != 0 {
			t.Errorf("after refused cross-org attempts gate_rp=%d enroll_invites=%d, want 1 and 0", gateCount, invites)
		}
		// Sign-in still begins and the existing key still signs in; setup stays closed.
		httpBeginSignIn(t, ctx, srv.URL)
		token, session, _ := httpSignIn(t, ctx, srv.URL, world)
		if token == "" || session.Org != "acme" {
			t.Errorf("sign-in after refused cross-org bootstrap token=%q session=%+v", token, session)
		}
		resp, data := doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/setup"})
		if resp.StatusCode != http.StatusOK || string(bytes.TrimSpace(data)) != `{"setup_required":false}` {
			t.Errorf("setup status after refused cross-org bootstrap = %d %s", resp.StatusCode, data)
		}
	})
}

func errorsIsBootstrapConflict(err error) bool {
	return errors.Is(err, enroll.ErrBootstrapConflict)
}

func TestS_198_19_HTTPSyncedPasskeyRefusedEarlyAndInviteStillUsable(t *testing.T) {
	w := newS61HTTPWorld(t)
	invite := w.issueInvite("s259-http-synced")
	proof := w.proofCookie(invite)
	resp, data := w.post("/v1/enroll/redeem", map[string]string{"invite_token": invite}, proof)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("redeem status=%d body=%s", resp.StatusCode, data)
	}
	var redeem apigen.EnrollRedeemResponse
	if err := json.Unmarshal(data, &redeem); err != nil {
		t.Fatal(err)
	}
	countEvents := func(typ string) int {
		t.Helper()
		var n int
		query := `SELECT count(*) FROM public.events WHERE org_id='acme'`
		args := []any{}
		if typ != "" {
			query += ` AND type=$1`
			args = append(args, typ)
		}
		if err := w.admin.QueryRow(w.ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeEvents := countEvents("")
	beforeEnrolled := countEvents(facts.TypeCredentialEnrolled)
	synced, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1, BackupEligible: true})
	if err != nil {
		t.Fatal(err)
	}
	resp, data = w.post("/v1/enroll/register", w.registerBody(invite, redeem, synced), proof)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("synced register status=%d body=%s, want 403", resp.StatusCode, data)
	}
	if resp.Header.Get("Content-Type") != "application/problem+json" {
		t.Errorf("synced refusal Content-Type = %q, want application/problem+json", resp.Header.Get("Content-Type"))
	}
	const syncedMessage = "This key is a synced passkey, and the current policy doesn't allow synced passkeys. Use a hardware or device-bound key, or ask an admin to allow synced passkeys."
	var problem apigen.Problem
	if err := json.Unmarshal(data, &problem); err != nil {
		t.Fatalf("decode synced problem: %v body=%s", err, data)
	}
	if problem.Code != apigen.ProblemCodeForbidden || problem.Detail == nil || *problem.Detail != syncedMessage {
		t.Errorf("synced refusal problem = %+v detail=%v, want forbidden with fixed message", problem, problem.Detail)
	}
	if got := countEvents(""); got != beforeEvents {
		t.Errorf("synced refusal appended events: %d -> %d", beforeEvents, got)
	}
	tokenHash := sha256.Sum256([]byte(invite))
	var inviteConsumed, challengeConsumed bool
	if err := w.admin.QueryRow(w.ctx, `SELECT consumed_at IS NOT NULL FROM public.enroll_invites WHERE org_id='acme' AND token_hash=$1`, tokenHash[:]).Scan(&inviteConsumed); err != nil {
		t.Fatal(err)
	}
	if err := w.admin.QueryRow(w.ctx, `SELECT consumed_at IS NOT NULL FROM public.enroll_challenges WHERE org_id='acme' AND challenge_id=$1`, redeem.ChallengeId).Scan(&challengeConsumed); err != nil {
		t.Fatal(err)
	}
	if inviteConsumed || challengeConsumed {
		t.Errorf("synced refusal consumed invite=%v challenge=%v, want both unconsumed", inviteConsumed, challengeConsumed)
	}
	// The same challenge and invite still work with a hardware key.
	resp, data = w.post("/v1/enroll/register", w.registerBody(invite, redeem, w.directAuth()), proof)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("hardware retry status=%d body=%s, want 201", resp.StatusCode, data)
	}
	if got := countEvents(facts.TypeCredentialEnrolled); got != beforeEnrolled+1 {
		t.Errorf("credential.enrolled events after hardware retry = %d, want %d", got, beforeEnrolled+1)
	}
}
