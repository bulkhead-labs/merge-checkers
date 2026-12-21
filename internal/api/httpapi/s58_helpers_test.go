package httpapi_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"sort"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

var s58BaseTime = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

type s58HEnv struct {
	t            *testing.T
	ctx          context.Context
	adminPool    *pgxpool.Pool
	appPool      *pgxpool.Pool
	admin        httpKeyWorld
	extras       []httpKeyWorld
	policy       engine.Policy
	baseHash     string
	clock        *fakeClock
	baseURL      string
	readToken    string
	proposeToken string
}

type s58HOptions struct {
	extra  []httpWorldOpts
	policy func(e *s58HEnv) engine.Policy
}

func newS58H(t *testing.T, opts s58HOptions) *s58HEnv {
	t.Helper()
	adminPool, appPool, ctx := testDB(t)
	adminWorld := seedHTTPKeyWorld(t, ctx, appPool, "acme", httpWorldOpts{
		GitHubLogin: "alice", GitHubID: 42, CounterStep: 1,
	})
	e := &s58HEnv{t: t, ctx: ctx, adminPool: adminPool, appPool: appPool, admin: adminWorld}
	approvers := []string{adminWorld.personID}
	for _, ep := range opts.extra {
		if ep.GitHubLogin == "" {
			ep.GitHubLogin = "bob"
		}
		if ep.GitHubID == 0 {
			ep.GitHubID = 43
		}
		if ep.CounterStep == 0 {
			ep.CounterStep = 1
		}
		ew := seedExtraHTTPKeyPerson(t, ctx, appPool, "acme", adminWorld.rpID, adminWorld.origin, ep)
		e.extras = append(e.extras, ew)
		approvers = append(approvers, ew.personID)
	}
	var p engine.Policy
	if opts.policy != nil {
		p = opts.policy(e)
	} else {
		p = checks.M1Policy(approvers, []string{"acme/app"})
	}
	if err := engine.ValidatePolicy(p); err != nil {
		t.Fatalf("test policy invalid: %v", err)
	}
	e.policy = p
	e.baseHash = engine.HashPolicy(p)
	appendHTTPApp(t, ctx, appPool, "acme", events.Draft{
		Type: facts.TypePolicyVersion, Actor: "init", Subject: e.baseHash,
		Payload: facts.PolicyVersion{Policy: p},
	})
	e.clock = newFakeClock(s58BaseTime)
	srv := apitest.NewServer(t, appPool, httpapi.Options{
		Now: e.clock.Now, SessionTTL: 72 * time.Hour,
		PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
	})
	e.baseURL = srv.URL
	e.readToken = issueTokenLong(t, ctx, appPool, "acme", api.ScopeRead)
	e.proposeToken = issueTokenLong(t, ctx, appPool, "acme", api.ScopePropose)
	return e
}

func issueTokenLong(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org string, scope api.Scope) string {
	t.Helper()
	token, err := apitest.IssueToken(ctx, pool, org, scope, "alice", 30*24*time.Hour)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	return token
}

func (e *s58HEnv) signIn(w httpKeyWorld) []*http.Cookie {
	e.t.Helper()
	token, _, _ := httpSignIn(e.t, e.ctx, e.baseURL, w)
	return []*http.Cookie{sessionCookieReq(token)}
}

func (e *s58HEnv) countEvents() int {
	e.t.Helper()
	var n int
	if err := e.adminPool.QueryRow(e.ctx, `SELECT count(*) FROM public.events WHERE org_id='acme'`).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *s58HEnv) countType(typ string) int {
	e.t.Helper()
	var n int
	if err := e.adminPool.QueryRow(e.ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type=$1`, typ).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *s58HEnv) postProposal(t *testing.T, body []byte, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	h := map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + e.proposeToken,
	}
	for k, v := range headers {
		if v == "" {
			delete(h, k)
			continue
		}
		h[k] = v
	}
	return doReq(t, e.ctx, e.baseURL, reqOpts{method: http.MethodPost, path: "/v1/proposals", body: body, headers: h})
}

func (e *s58HEnv) createProposal(t *testing.T, action any, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"action": action})
	if err != nil {
		t.Fatal(err)
	}
	return e.postProposal(t, body, headers)
}

func decodeS58Proposal(t *testing.T, data []byte) apigen.Proposal {
	t.Helper()
	var p apigen.Proposal
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatalf("decode Proposal %s: %v", data, err)
	}
	return p
}

func actionJSONMap(t *testing.T, action apigen.ProposalAction) map[string]any {
	t.Helper()
	raw, err := json.Marshal(action)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func s58AssertionBody(t *testing.T, w httpKeyWorld, digest string, mutate webauthntest.Mutate) []byte {
	t.Helper()
	challenge, err := base64.RawURLEncoding.DecodeString(digest)
	if err != nil || len(challenge) != 32 {
		t.Fatalf("digest %q invalid: %v", digest, err)
	}
	a, err := w.auth.GetAssertion(w.rpID, w.origin, challenge, mutate)
	if err != nil {
		t.Fatalf("GetAssertion: %v", err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire := apigen.WebAuthnAssertion{
		CredentialId:      b64(a.CredentialID),
		AuthenticatorData: b64(a.AuthenticatorData),
		ClientDataJson:    b64(a.ClientDataJSON),
		Signature:         b64(a.Signature),
	}
	if len(a.UserHandle) > 0 {
		uh := b64(a.UserHandle)
		wire.UserHandle = &uh
	}
	raw, err := json.Marshal(apigen.AssertionApprovalRequest{Assertion: wire})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (e *s58HEnv) approve(t *testing.T, cookie []*http.Cookie, proposalID string, body []byte, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	h := map[string]string{
		"Content-Type": "application/json",
		"Origin":       httpOrigin,
	}
	for k, v := range headers {
		if v == "" {
			delete(h, k)
			continue
		}
		h[k] = v
	}
	return doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/proposals/" + proposalID + "/approve",
		body: body, headers: h, cookies: cookie, host: httpRPID,
	})
}

func (e *s58HEnv) getProposal(t *testing.T, proposalID, token string) (*http.Response, []byte) {
	t.Helper()
	return doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodGet, path: "/v1/proposals/" + proposalID,
		headers: map[string]string{"Authorization": "Bearer " + token},
	})
}

func (e *s58HEnv) listProposals(t *testing.T, query, token string) (*http.Response, []byte) {
	t.Helper()
	return doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodGet, path: "/v1/proposals" + query,
		headers: map[string]string{"Authorization": "Bearer " + token},
	})
}

func (e *s58HEnv) sweep() error {
	return proposals.NewSweeperWithClock(e.appPool, e.clock.Now).RunSweep(e.ctx)
}

func s58PolicyWith(admins []string, quorum int, mutate func(*engine.Policy)) engine.Policy {
	ids := append([]string(nil), admins...)
	sort.Strings(ids)
	approvers := ids
	if len(approvers) == 0 {
		approvers = []string{"alice"}
	}
	p := checks.M1Policy(approvers, []string{"acme/app"})
	p.Governance = &engine.Governance{Admins: ids, AdminQuorum: intPtrH(quorum)}
	if mutate != nil {
		mutate(&p)
	}
	return p
}

func intPtrH(v int) *int { return &v }
