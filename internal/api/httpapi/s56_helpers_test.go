package httpapi_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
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
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

var s56BaseTime = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

type s56Options struct {
	mutatePolicy func(*engine.Policy)
	ttl          int64
	world        httpWorldOpts
	extraPeople  []httpWorldOpts
	decision     httpDecisionOpts
}

type s56Env struct {
	t            *testing.T
	ctx          context.Context
	adminPool    *pgxpool.Pool
	appPool      *pgxpool.Pool
	signerPool   *pgxpool.Pool
	world        httpKeyWorld
	extraWorlds  []httpKeyWorld
	policy       engine.Policy
	policyHash   string
	decisionID   string
	clock        *fakeClock
	baseURL      string
	readToken    string
	proposeToken string
}

func newS56Env(t *testing.T, opts s56Options) *s56Env {
	t.Helper()
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	signer := db.PoolAs(t, store.RoleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	if opts.world.GitHubLogin == "" {
		opts.world.GitHubLogin = "alice"
	}
	if opts.world.GitHubID == 0 {
		opts.world.GitHubID = 42
	}
	if opts.world.CounterStep == 0 {
		opts.world.CounterStep = 1
	}
	world := seedHTTPKeyWorld(t, ctx, app, "acme", opts.world)
	extraWorlds := make([]httpKeyWorld, 0, len(opts.extraPeople))
	approvers := []string{world.personID}
	for _, ep := range opts.extraPeople {
		if ep.GitHubLogin == "" {
			ep.GitHubLogin = "bob"
		}
		ew := seedExtraHTTPKeyPerson(t, ctx, app, "acme", world.rpID, world.origin, ep)
		extraWorlds = append(extraWorlds, ew)
		approvers = append(approvers, ew.personID)
	}
	p := checks.M1Policy(approvers, []string{"acme/app"})
	if opts.ttl != 0 {
		p.Release.RequestTTLSeconds = opts.ttl
	}
	if opts.mutatePolicy != nil {
		opts.mutatePolicy(&p)
	}
	if err := engine.ValidatePolicy(p); err != nil {
		t.Fatalf("test policy invalid: %v", err)
	}
	policyHash := engine.HashPolicy(p)
	appendHTTPApp(t, ctx, app, "acme", events.Draft{
		Type:    facts.TypePolicyVersion,
		Actor:   "init",
		Subject: policyHash,
		Payload: facts.PolicyVersion{Policy: p},
	})
	dOpts := opts.decision
	dOpts.Org = "acme"
	dOpts.Repo = "app"
	dOpts.PR = 1
	dOpts.Policy = p
	dOpts.PolicyHash = policyHash
	dOpts.Outcome = engine.OutcomeHeld
	dOpts.VerdictKind = engine.VerdictDeny
	dOpts.Recorded = true
	if !dOpts.InitiatorsComplete && dOpts.Initiators == nil {
		dOpts.InitiatorsComplete = true
	}
	decisionID := seedHTTPDecision(t, ctx, app, signer, dOpts)
	clock := newFakeClock(s56BaseTime)
	producer, err := queue.NewProducer(app)
	if err != nil {
		t.Fatalf("queue.NewProducer: %v", err)
	}
	srv := apitest.NewServer(t, app, httpapi.Options{
		Now: clock.Now, Producer: producer,
		PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
	})
	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	return &s56Env{
		t: t, ctx: ctx, adminPool: admin, appPool: app, signerPool: signer,
		world: world, extraWorlds: extraWorlds, policy: p, policyHash: policyHash, decisionID: decisionID,
		clock: clock, baseURL: srv.URL, readToken: readToken, proposeToken: proposeToken,
	}
}

func (e *s56Env) signIn(world httpKeyWorld) []*http.Cookie {
	e.t.Helper()
	token, _, _ := httpSignIn(e.t, e.ctx, e.baseURL, world)
	return []*http.Cookie{sessionCookieReq(token)}
}

func (e *s56Env) createRelease(t *testing.T, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	body, err := json.Marshal(apigen.CreateReleaseRequestJSONBody{DecisionId: e.decisionID})
	if err != nil {
		t.Fatal(err)
	}
	h := map[string]string{"Content-Type": "application/json"}
	for k, v := range headers {
		h[k] = v
	}
	return doReq(t, e.ctx, e.baseURL, reqOpts{method: http.MethodPost, path: "/v1/release-requests", body: body, headers: h})
}

func (e *s56Env) createOpenRelease(t *testing.T) apigen.ReleaseRequest {
	t.Helper()
	resp, data := e.createRelease(t, map[string]string{"Authorization": "Bearer " + e.proposeToken})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("createRelease status = %d body=%s, want 201", resp.StatusCode, data)
	}
	var view apigen.ReleaseRequest
	if err := json.Unmarshal(data, &view); err != nil {
		t.Fatalf("decode ReleaseRequest: %v", err)
	}
	return view
}

func (e *s56Env) getRelease(t *testing.T, requestID string, token string) (*http.Response, []byte) {
	t.Helper()
	return doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodGet, path: "/v1/release-requests/" + requestID,
		headers: map[string]string{"Authorization": "Bearer " + token},
	})
}

func (e *s56Env) approveReq(t *testing.T, cookie []*http.Cookie, requestID string, body []byte, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	h := map[string]string{
		"Content-Type": "application/json",
		"Origin":       httpOrigin,
	}
	for k, v := range headers {
		h[k] = v
	}
	return doReq(t, e.ctx, e.baseURL, reqOpts{
		method:  http.MethodPost,
		path:    "/v1/release-requests/" + requestID + "/approve",
		body:    body,
		headers: h,
		cookies: cookie,
		host:    httpRPID,
	})
}

func (e *s56Env) countEvents() int {
	e.t.Helper()
	var n int
	if err := e.adminPool.QueryRow(e.ctx, `SELECT count(*) FROM public.events WHERE org_id='acme'`).Scan(&n); err != nil {
		e.t.Fatalf("count events: %v", err)
	}
	return n
}

func (e *s56Env) countEventsType(typ, subject string) int {
	e.t.Helper()
	var n int
	if err := e.adminPool.QueryRow(e.ctx,
		`SELECT count(*) FROM public.events WHERE org_id='acme' AND type=$1 AND subject=$2`,
		typ, subject).Scan(&n); err != nil {
		e.t.Fatalf("count events %s: %v", typ, err)
	}
	return n
}

func (e *s56Env) lastEventBody(typ string) (int64, []byte) {
	e.t.Helper()
	var seq int64
	var body []byte
	if err := e.adminPool.QueryRow(e.ctx, `
		SELECT seq, body FROM public.events
		WHERE org_id='acme' AND type=$1 ORDER BY seq DESC LIMIT 1`, typ).Scan(&seq, &body); err != nil {
		e.t.Fatalf("load latest %s event: %v", typ, err)
	}
	return seq, body
}

func s56SignBody(t *testing.T, world httpKeyWorld, challenge []byte, mutate webauthntest.Mutate) []byte {
	t.Helper()
	a, err := world.auth.GetAssertion(world.rpID, world.origin, challenge, mutate)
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
	body, err := json.Marshal(apigen.AssertionApprovalRequest{Assertion: wire})
	if err != nil {
		t.Fatalf("marshal approval body: %v", err)
	}
	return body
}

func s56DigestBody(t *testing.T, world httpKeyWorld, digestB64 string, mutate webauthntest.Mutate) []byte {
	t.Helper()
	challenge, err := base64.RawURLEncoding.DecodeString(digestB64)
	if err != nil || len(challenge) != 32 {
		t.Fatalf("digest %q invalid: %v", digestB64, err)
	}
	return s56SignBody(t, world, challenge, mutate)
}

func decodeS56Release(t *testing.T, data []byte) apigen.ReleaseRequest {
	t.Helper()
	var view apigen.ReleaseRequest
	if err := json.Unmarshal(data, &view); err != nil {
		t.Fatalf("decode ReleaseRequest %s: %v", data, err)
	}
	return view
}

func s56ExpiredRequest(t *testing.T, e *s56Env) apigen.ReleaseRequest {
	t.Helper()
	view := e.createOpenRelease(t)
	e.clock.Advance(time.Duration(e.policy.ReleaseRequestTTL()+1) * time.Second)
	return view
}

func s56IntPtr(v int) *int          { return &v }
func s56BoolPtr(v bool) *bool       { return &v }
func s56StringPtr(v string) *string { return &v }
func s56Uint32Ptr(v uint32) *uint32 { return &v }
