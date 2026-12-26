package httpapi_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const (
	s235BetaRPID   = "beta-gate.example.com"
	s235BetaOrigin = "https://beta-gate.example.com"
)

type s235HTTPOrg struct {
	org          string
	rpID         string
	origin       string
	world        httpKeyWorld
	policy       engine.Policy
	policyHash   string
	readToken    string
	proposeToken string
	sessionToken string
	decisionID   string
	head         int64
}

type s235HTTPEnv struct {
	t       *testing.T
	ctx     context.Context
	admin   *pgxpool.Pool
	app     *pgxpool.Pool
	signer  *pgxpool.Pool
	clock   *fakeClock
	baseURL string
	acme    s235HTTPOrg
	beta    s235HTTPOrg
}

func s235AppendMarker(t *testing.T, ctx context.Context, app *pgxpool.Pool, org, kind string) int64 {
	t.Helper()
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin marker: %v", err)
	}
	defer tx.Rollback(context.Background())
	evs, err := events.NewLog().Append(ctx, tx, org, events.Draft{
		Type:    "fixture.added",
		Actor:   "tester",
		Subject: "marker-" + org,
		Payload: map[string]any{"org_marker": org, "kind": kind},
	})
	if err != nil {
		t.Fatalf("append marker %s: %v", org, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit marker %s: %v", org, err)
	}
	return evs[0].Seq
}

func s235SeedSession(t *testing.T, ctx context.Context, app *pgxpool.Pool, org, personID, credentialID string, expires time.Time) string {
	t.Helper()
	token, hash, err := api.GenerateSessionToken()
	if err != nil {
		t.Fatalf("GenerateSessionToken: %v", err)
	}
	sessionID, err := keys.NewSessionID()
	if err != nil {
		t.Fatalf("NewSessionID: %v", err)
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin session seed: %v", err)
	}
	defer tx.Rollback(context.Background())
	if _, err := keys.NewWriter(nil).StartSession(ctx, tx, org, "app", facts.SessionStarted{
		SessionID: sessionID, PersonID: personID, CredentialID: credentialID,
		TokenHash: hex.EncodeToString(hash[:]), ExpiresAt: expires.Unix(),
	}); err != nil {
		t.Fatalf("StartSession %s: %v", org, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit session %s: %v", org, err)
	}
	return token
}

func newS235HTTPEnv(t *testing.T) *s235HTTPEnv {
	t.Helper()
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	signer := db.PoolAs(t, store.RoleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	producer, err := queue.NewProducer(app)
	if err != nil {
		t.Fatalf("queue.NewProducer: %v", err)
	}
	srv := apitest.NewServer(t, app, httpapi.Options{
		Now: clock.Now, Producer: producer,
		SessionTTL:   24 * time.Hour,
		PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
	})
	e := &s235HTTPEnv{t: t, ctx: ctx, admin: admin, app: app, signer: signer, clock: clock, baseURL: srv.URL}
	e.acme = e.seedOrg("acme", "alice", 42, httpRPID, httpOrigin)
	e.beta = e.seedOrg("beta", "bob", 57, s235BetaRPID, s235BetaOrigin)
	// Give beta a larger head so acme's seq guesses past its own head are
	// exercised against a real beta event sequence.
	s235AppendMarker(t, ctx, app, "beta", "extra-1")
	s235AppendMarker(t, ctx, app, "beta", "extra-2")
	e.acme.head = e.orgHead("acme")
	e.beta.head = e.orgHead("beta")
	if e.beta.head <= e.acme.head {
		t.Fatalf("beta head %d <= acme head %d, want beta larger", e.beta.head, e.acme.head)
	}
	return e
}

func (e *s235HTTPEnv) orgHead(org string) int64 {
	e.t.Helper()
	var head int64
	if err := e.admin.QueryRow(e.ctx, `SELECT seq FROM public.event_heads WHERE org_id=$1`, org).Scan(&head); err != nil {
		e.t.Fatalf("read head %s: %v", org, err)
	}
	return head
}

func (e *s235HTTPEnv) seedOrg(org, login string, ghID int64, rpID, origin string) s235HTTPOrg {
	e.t.Helper()
	world := seedHTTPKeyWorld(e.t, e.ctx, e.app, org, httpWorldOpts{
		RPID: rpID, Origin: origin, GitHubLogin: login, GitHubID: ghID,
		UsableAfter: 0, CounterStep: 1,
	})
	p := checks.M1Policy([]string{world.personID}, []string{org + "/app"})
	quorum := 1
	p.Governance = &engine.Governance{Admins: []string{world.personID}, AdminQuorum: &quorum}
	if err := engine.ValidatePolicy(p); err != nil {
		e.t.Fatalf("policy %s invalid: %v", org, err)
	}
	hash := engine.HashPolicy(p)
	appendHTTPApp(e.t, e.ctx, e.app, org, events.Draft{
		Type: facts.TypePolicyVersion, Actor: "init", Subject: hash,
		Payload: facts.PolicyVersion{Policy: p},
	})
	decisionID, _ := seedHTTPPRContent(e.t, e.ctx, e.app, e.signer, httpContentOpts{
		Org: org, Repo: "app", PR: 1,
		Title: org + " title", Body: org + " body marker",
		DiffData: []byte("diff --git a/docs/" + org + ".md b/docs/" + org + ".md\n+marker-" + org + "\n"),
		Policy:   p, PolicyHash: hash,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
		InitiatorsComplete: true,
	})
	readToken := issueTokenLong(e.t, e.ctx, e.app, org, api.ScopeRead)
	proposeToken := issueTokenLong(e.t, e.ctx, e.app, org, api.ScopePropose)
	expires := e.clock.Now().Add(24 * time.Hour)
	sessionToken := s235SeedSession(e.t, e.ctx, e.app, org, world.personID, world.credentialID, expires)
	s235AppendMarker(e.t, e.ctx, e.app, org, "marker")
	head := e.orgHead(org)
	return s235HTTPOrg{
		org: org, rpID: rpID, origin: origin, world: world,
		policy: p, policyHash: hash,
		readToken: readToken, proposeToken: proposeToken, sessionToken: sessionToken,
		decisionID: decisionID, head: head,
	}
}

func (e *s235HTTPEnv) bearer(method, path, token string, body []byte, headers map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	h := map[string]string{"Authorization": "Bearer " + token}
	if body != nil {
		h["Content-Type"] = "application/json"
	}
	for k, v := range headers {
		h[k] = v
	}
	return doReq(e.t, e.ctx, e.baseURL, reqOpts{method: method, path: path, body: body, headers: h})
}

func (e *s235HTTPEnv) session(method, path string, o s235HTTPOrg, body []byte, headers map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	h := map[string]string{"Origin": o.origin}
	if body != nil {
		h["Content-Type"] = "application/json"
	}
	for k, v := range headers {
		h[k] = v
	}
	return doReq(e.t, e.ctx, e.baseURL, reqOpts{
		method: method, path: path, body: body, headers: h,
		cookies: []*http.Cookie{sessionCookieReq(o.sessionToken)}, host: o.rpID,
	})
}

func (e *s235HTTPEnv) public(method, path string, body []byte) (*http.Response, []byte) {
	e.t.Helper()
	var h map[string]string
	if body != nil {
		h = map[string]string{"Content-Type": "application/json"}
	}
	return doReq(e.t, e.ctx, e.baseURL, reqOpts{method: method, path: path, body: body, headers: h})
}

func (e *s235HTTPEnv) countEvents(org string) int {
	e.t.Helper()
	var n int
	if err := e.admin.QueryRow(e.ctx, `SELECT count(*) FROM public.events WHERE org_id=$1`, org).Scan(&n); err != nil {
		e.t.Fatalf("count events %s: %v", org, err)
	}
	return n
}

func s235NoLeak(t *testing.T, body []byte, forbidden ...string) {
	t.Helper()
	for _, f := range forbidden {
		if f == "" {
			continue
		}
		if strings.Contains(string(body), f) {
			t.Errorf("response leaked forbidden marker %q: %s", f, body)
		}
	}
}

func s235Forbidden(o s235HTTPOrg) []string {
	return []string{
		o.org + " title", o.org + " body marker", "marker-" + o.org,
		o.decisionID, o.policyHash, o.readToken, o.proposeToken, o.sessionToken,
		o.world.credentialID, o.world.personID, o.world.githubLogin,
	}
}

func s235ProblemEqual(t *testing.T, wantStatus int, wantBody []byte, resp *http.Response, body []byte) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Fatalf("status = %d body=%s, want %d", resp.StatusCode, body, wantStatus)
	}
	if string(body) != string(wantBody) {
		t.Errorf("problem body = %s, want identical to missing-resource body %s", body, wantBody)
	}
}

func TestS_235_2_HTTPReadOperationsSeparated(t *testing.T) {
	e := newS235HTTPEnv(t)
	orgs := []s235HTTPOrg{e.acme, e.beta}
	other := map[string]s235HTTPOrg{"acme": e.beta, "beta": e.acme}

	// Create one key.enroll proposal and one policy.change proposal per org
	// through the real API first (the policy.change one exercises the
	// getProposalPolicy read operation).
	proposals := map[string]apigen.Proposal{}
	type policyProposal struct {
		view apigen.Proposal
		hash string
	}
	policyProposals := map[string]policyProposal{}
	for _, o := range orgs {
		body, _ := json.Marshal(map[string]any{"action": map[string]any{"type": "key.enroll", "person_id": o.world.personID}})
		resp, data := e.bearer(http.MethodPost, "/v1/proposals", o.proposeToken, body, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("%s create proposal status=%d body=%s", o.org, resp.StatusCode, data)
		}
		proposals[o.org] = decodeS58Proposal(t, data)
		next := o.policy
		next.Repos = append(append([]string(nil), o.policy.Repos...), o.org+"/other")
		body, _ = json.Marshal(map[string]any{"action": map[string]any{"type": "policy.change", "policy": next}})
		resp, data = e.bearer(http.MethodPost, "/v1/proposals", o.proposeToken, body, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("%s create policy.change proposal status=%d body=%s", o.org, resp.StatusCode, data)
		}
		policyProposals[o.org] = policyProposal{view: decodeS58Proposal(t, data), hash: engine.HashPolicy(next)}
	}

	for _, o := range orgs {
		oo := other[o.org]
		t.Run(o.org+" own reads", func(t *testing.T) {
			oHead := e.orgHead(o.org)
			ooHead := e.orgHead(oo.org)
			o.head = oHead
			oo.head = ooHead
			// Policy: own hash only.
			resp, data := e.bearer(http.MethodGet, "/v1/policy", o.readToken, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("policy status=%d body=%s", resp.StatusCode, data)
			}
			var pv apigen.PolicyView
			if err := json.Unmarshal(data, &pv); err != nil {
				t.Fatal(err)
			}
			if pv.PolicyHash != o.policyHash {
				t.Errorf("policy hash = %q, want %q", pv.PolicyHash, o.policyHash)
			}
			s235NoLeak(t, data, s235Forbidden(oo)...)
			if !strings.Contains(string(data), o.org+"/app") {
				t.Errorf("policy body missing own repo: %s", data)
			}

			// PR list: own item only.
			resp, data = e.bearer(http.MethodGet, "/v1/prs", o.readToken, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("list prs status=%d body=%s", resp.StatusCode, data)
			}
			var list apigen.PRList
			if err := json.Unmarshal(data, &list); err != nil {
				t.Fatal(err)
			}
			if len(list.Items) != 1 || list.Items[0].Owner != o.org || list.Items[0].Repo != "app" ||
				list.Items[0].Number != 1 || list.Items[0].Decision.DecisionId != o.decisionID {
				t.Errorf("pr list = %+v", list)
			}
			s235NoLeak(t, data, oo.decisionID, oo.world.personID, oo.world.credentialID)
			// A repo filter matching own repo returns the item; another org's
			// owner/repo is invalid/not found and never returns the other item.
			resp, data = e.bearer(http.MethodGet, "/v1/prs?repo=app", o.readToken, nil, nil)
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), o.decisionID) {
				t.Errorf("list prs repo=app status=%d body=%s", resp.StatusCode, data)
			}
			resp, data = e.bearer(http.MethodGet, "/v1/prs?repo="+oo.org+"/app", o.readToken, nil, nil)
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("list prs cross owner status=%d body=%s, want 400", resp.StatusCode, data)
			}
			s235NoLeak(t, data, oo.decisionID)

			// PR detail: own 200; other org owner and missing PR are identical 404.
			resp, data = e.bearer(http.MethodGet, "/v1/prs/"+o.org+"/app/1", o.readToken, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("get pr status=%d body=%s", resp.StatusCode, data)
			}
			var detail apigen.PRDetail
			if err := json.Unmarshal(data, &detail); err != nil {
				t.Fatal(err)
			}
			if detail.Decision == nil || detail.Decision.DecisionId != o.decisionID {
				t.Errorf("get pr detail = %s", data)
			}
			s235NoLeak(t, data, s235Forbidden(oo)...)

			resp, crossBody := e.bearer(http.MethodGet, "/v1/prs/"+oo.org+"/app/1", o.readToken, nil, nil)
			s235NoLeak(t, crossBody, s235Forbidden(oo)...)
			respMissing, missingBody := e.bearer(http.MethodGet, "/v1/prs/"+o.org+"/app/999", o.readToken, nil, nil)
			s235ProblemEqual(t, http.StatusNotFound, missingBody, resp, crossBody)
			s235ProblemEqual(t, http.StatusNotFound, missingBody, respMissing, missingBody)

			// PR content: own title/body/diff; cross owner denied with no content.
			resp, data = e.bearer(http.MethodGet, "/v1/prs/"+o.org+"/app/1/content", o.readToken, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("get pr content status=%d body=%s", resp.StatusCode, data)
			}
			var content apigen.PRContent
			if err := json.Unmarshal(data, &content); err != nil {
				t.Fatal(err)
			}
			if content.Title != o.org+" title" || content.Body != o.org+" body marker" {
				t.Errorf("content title/body = %q/%q", content.Title, content.Body)
			}
			s235NoLeak(t, data, oo.org+" title", oo.org+" body marker", oo.org+".md", "marker-"+oo.org)
			if !strings.Contains(string(data), o.org+" title") {
				t.Errorf("content missing own title: %s", data)
			}
			resp, crossBody = e.bearer(http.MethodGet, "/v1/prs/"+oo.org+"/app/1/content", o.readToken, nil, nil)
			s235NoLeak(t, crossBody, s235Forbidden(oo)...)
			respMissing, missingBody = e.bearer(http.MethodGet, "/v1/prs/"+o.org+"/app/999/content", o.readToken, nil, nil)
			s235ProblemEqual(t, http.StatusNotFound, missingBody, resp, crossBody)
			s235ProblemEqual(t, http.StatusNotFound, missingBody, respMissing, missingBody)

			// Explain: own held decision; cross owner denied with no decision data.
			resp, data = e.bearer(http.MethodGet, "/v1/prs/"+o.org+"/app/1/explain", o.readToken, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("explain status=%d body=%s", resp.StatusCode, data)
			}
			var explain apigen.ExplainHold
			if err := json.Unmarshal(data, &explain); err != nil {
				t.Fatal(err)
			}
			if explain.DecisionId != o.decisionID || explain.Outcome != apigen.ExplainHoldOutcomeHeld {
				t.Errorf("explain = %+v", explain)
			}
			s235NoLeak(t, data, s235Forbidden(oo)...)
			resp, crossBody = e.bearer(http.MethodGet, "/v1/prs/"+oo.org+"/app/1/explain", o.readToken, nil, nil)
			respMissing, missingBody = e.bearer(http.MethodGet, "/v1/prs/"+o.org+"/app/999/explain", o.readToken, nil, nil)
			s235ProblemEqual(t, http.StatusNotFound, missingBody, resp, crossBody)
			s235ProblemEqual(t, http.StatusNotFound, missingBody, respMissing, missingBody)

			// Decision: own 200; other decision id and random missing id are identical 404.
			resp, data = e.bearer(http.MethodGet, "/v1/decisions/"+o.decisionID, o.readToken, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("get decision status=%d body=%s", resp.StatusCode, data)
			}
			var decision apigen.Decision
			if err := json.Unmarshal(data, &decision); err != nil {
				t.Fatal(err)
			}
			if decision.DecisionId != o.decisionID || decision.Number != 1 {
				t.Errorf("decision = %+v", decision)
			}
			s235NoLeak(t, data, s235Forbidden(oo)...)
			resp, crossBody = e.bearer(http.MethodGet, "/v1/decisions/"+oo.decisionID, o.readToken, nil, nil)
			respMissing, missingBody = e.bearer(http.MethodGet, "/v1/decisions/"+strings.Repeat("0", 64), o.readToken, nil, nil)
			s235ProblemEqual(t, http.StatusNotFound, missingBody, resp, crossBody)
			s235ProblemEqual(t, http.StatusNotFound, missingBody, respMissing, missingBody)

			// Keys: own key list only.
			resp, data = e.bearer(http.MethodGet, "/v1/keys", o.readToken, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("list keys status=%d body=%s", resp.StatusCode, data)
			}
			var keyList apigen.KeyList
			if err := json.Unmarshal(data, &keyList); err != nil {
				t.Fatal(err)
			}
			if len(keyList.Items) != 1 || keyList.Items[0].CredentialId != o.world.credentialID ||
				keyList.Items[0].Person.PersonId != o.world.personID ||
				keyList.Items[0].Person.GithubLogin != o.world.githubLogin {
				t.Errorf("key list = %+v", keyList)
			}
			s235NoLeak(t, data, oo.world.credentialID, oo.world.personID, oo.world.githubLogin)

			// Proposals list/get: own only; other proposal id is 404 like missing.
			resp, data = e.bearer(http.MethodGet, "/v1/proposals", o.readToken, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("list proposals status=%d body=%s", resp.StatusCode, data)
			}
			var propList apigen.ProposalList
			if err := json.Unmarshal(data, &propList); err != nil {
				t.Fatal(err)
			}
			ownIDs := map[string]bool{}
			for _, item := range propList.Items {
				ownIDs[item.ProposalId] = true
			}
			if len(propList.Items) != 2 || !ownIDs[proposals[o.org].ProposalId] || !ownIDs[policyProposals[o.org].view.ProposalId] {
				t.Errorf("proposal list = %+v", propList)
			}
			s235NoLeak(t, data, proposals[oo.org].ProposalId, policyProposals[oo.org].view.ProposalId, oo.world.personID, oo.policyHash, oo.org+"/other")
			resp, data = e.bearer(http.MethodGet, "/v1/proposals/"+proposals[o.org].ProposalId, o.readToken, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("get proposal status=%d body=%s", resp.StatusCode, data)
			}
			s235NoLeak(t, data, proposals[oo.org].ProposalId, policyProposals[oo.org].view.ProposalId, oo.world.personID, oo.policyHash, oo.org+"/other")
			resp, crossBody = e.bearer(http.MethodGet, "/v1/proposals/"+proposals[oo.org].ProposalId, o.readToken, nil, nil)
			respMissing, missingBody = e.bearer(http.MethodGet, "/v1/proposals/prp_"+strings.Repeat("0", 32), o.readToken, nil, nil)
			s235ProblemEqual(t, http.StatusNotFound, missingBody, resp, crossBody)
			s235ProblemEqual(t, http.StatusNotFound, missingBody, respMissing, missingBody)
			s235NoLeak(t, crossBody, proposals[oo.org].ProposalId, policyProposals[oo.org].view.ProposalId, oo.world.personID, oo.policyHash, oo.org+"/other")

			// getProposalPolicy: own policy.change returns its base/proposed
			// policies; the other org's proposal id is 404 like missing and
			// leaks neither policy nor repo names.
			policyPath := "/v1/proposals/" + policyProposals[o.org].view.ProposalId + "/policy"
			resp, data = e.bearer(http.MethodGet, policyPath, o.readToken, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("get proposal policy status=%d body=%s", resp.StatusCode, data)
			}
			var pp apigen.ProposalPolicy
			if err := json.Unmarshal(data, &pp); err != nil {
				t.Fatal(err)
			}
			if pp.BasePolicyHash != o.policyHash || pp.PolicyHash != policyProposals[o.org].hash {
				t.Errorf("proposal policy hashes = %s/%s, want %s/%s", pp.BasePolicyHash, pp.PolicyHash, o.policyHash, policyProposals[o.org].hash)
			}
			if pp.Proposed.Repos == nil || len(*pp.Proposed.Repos) != 2 || !strings.Contains(string(data), o.org+"/other") {
				t.Errorf("proposal policy proposed repos = %v", pp.Proposed.Repos)
			}
			s235NoLeak(t, data, s235Forbidden(oo)...)
			s235NoLeak(t, data, oo.org+"/other", policyProposals[oo.org].hash)
			resp, crossBody = e.bearer(http.MethodGet, "/v1/proposals/"+policyProposals[oo.org].view.ProposalId+"/policy", o.readToken, nil, nil)
			respMissing, missingBody = e.bearer(http.MethodGet, "/v1/proposals/prp_"+strings.Repeat("0", 32)+"/policy", o.readToken, nil, nil)
			s235ProblemEqual(t, http.StatusNotFound, missingBody, resp, crossBody)
			s235ProblemEqual(t, http.StatusNotFound, missingBody, respMissing, missingBody)
			s235NoLeak(t, crossBody, policyProposals[oo.org].view.ProposalId, oo.org+"/other", oo.policyHash, policyProposals[oo.org].hash)

			// Event JSON page: every row belongs to this org; no other payload
			// or subject marker appears; head matches this org's head.
			resp, data = e.bearer(http.MethodGet, "/v1/events?after=0&limit=500", o.readToken, nil, map[string]string{"Accept": "application/json"})
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("events json status=%d body=%s", resp.StatusCode, data)
			}
			var page apigen.EventsPage
			if err := json.Unmarshal(data, &page); err != nil {
				t.Fatal(err)
			}
			if page.Head != o.head || len(page.Events) == 0 {
				t.Errorf("events page head=%d len=%d, want head %d", page.Head, len(page.Events), o.head)
			}
			for _, ev := range page.Events {
				if ev.Org != o.org {
					t.Errorf("events page org=%q want %q", ev.Org, o.org)
				}
				if ev.Subject == "marker-"+oo.org {
					t.Errorf("events page leaked other org subject %q", ev.Subject)
				}
				raw, _ := json.Marshal(ev.Payload)
				if strings.Contains(string(raw), `"org_marker":"`+oo.org+`"`) {
					t.Errorf("events page leaked other org payload: %s", raw)
				}
			}
			s235NoLeak(t, data, proposals[oo.org].ProposalId, oo.decisionID, oo.world.personID, oo.world.credentialID)

			// Event seq guess: asking after the other org's larger head is an
			// invalid cursor, never another org's events.
			if o.org == "acme" {
				resp, data = e.bearer(http.MethodGet, "/v1/events?after="+strconvI64(oo.head)+"&limit=10", o.readToken, nil, map[string]string{"Accept": "application/json"})
				if resp.StatusCode != http.StatusBadRequest {
					t.Errorf("acme events after beta head status=%d body=%s, want 400", resp.StatusCode, data)
				}
				if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidCursor {
					t.Errorf("acme events after beta head problem=%+v", p)
				}
				resp, data = e.bearer(http.MethodGet, "/v1/events?after="+strconvI64(o.head)+"&limit=10", o.readToken, nil, map[string]string{"Accept": "application/json"})
				if resp.StatusCode != http.StatusOK {
					t.Errorf("own tail cursor status=%d body=%s", resp.StatusCode, data)
				}
			}
			// Last-Event-ID still returns only this org's events at that seq.
			resp, data = e.bearer(http.MethodGet, "/v1/events?limit=1", o.readToken, nil, map[string]string{"Accept": "application/json", "Last-Event-ID": "1"})
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("Last-Event-ID status=%d body=%s", resp.StatusCode, data)
			}
			var lastPage apigen.EventsPage
			if err := json.Unmarshal(data, &lastPage); err != nil {
				t.Fatal(err)
			}
			if len(lastPage.Events) != 1 || lastPage.Events[0].Org != o.org || lastPage.Events[0].Seq != 2 {
				t.Errorf("Last-Event-ID page = %+v", lastPage)
			}

			// SSE: read this org's events only.
			sctx, cancel := context.WithTimeout(e.ctx, 5*time.Second)
			stream, err := openStream(sctx, e.baseURL, o.readToken, "after=0", "")
			if err != nil {
				cancel()
				t.Fatalf("open stream: %v", err)
			}
			r := bufio.NewReader(stream.Body)
			read := int64(0)
			for read < o.head {
				frame, err := readSSEFrame(r)
				if err != nil {
					t.Fatalf("read SSE frame after %d/%d: %v", read, o.head, err)
				}
				if !frame.HasData {
					continue
				}
				rec := decodeRecord(t, frame.Data)
				if rec.Org != o.org {
					t.Errorf("SSE org=%q want %q", rec.Org, o.org)
				}
				if rec.Subject == "marker-"+oo.org {
					t.Errorf("SSE leaked other org subject %q", rec.Subject)
				}
				raw, _ := json.Marshal(rec.Payload)
				if strings.Contains(string(raw), `"org_marker":"`+oo.org+`"`) {
					t.Errorf("SSE leaked other org payload: %s", raw)
				}
				read++
			}
			_ = stream.Body.Close()
			cancel()

			// Session: own person only.
			resp, data = e.session(http.MethodGet, "/v1/session", o, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("session status=%d body=%s", resp.StatusCode, data)
			}
			var sess apigen.Session
			if err := json.Unmarshal(data, &sess); err != nil {
				t.Fatal(err)
			}
			if sess.Person.PersonId != o.world.personID || sess.Person.GithubLogin != o.world.githubLogin {
				t.Errorf("session person = %+v", sess.Person)
			}
			s235NoLeak(t, data, oo.world.personID, oo.world.githubLogin)

			// Doctor: other org's repo is rejected like a missing owner before
			// any dependency is touched; own repo fails closed on nil deps.
			resp, crossDoc := e.bearer(http.MethodGet, "/v1/doctor?repo="+oo.org+"/app", o.readToken, nil, nil)
			respMissingDoc, missingDoc := e.bearer(http.MethodGet, "/v1/doctor?repo=other-org/app", o.readToken, nil, nil)
			s235ProblemEqual(t, http.StatusBadRequest, missingDoc, resp, crossDoc)
			s235ProblemEqual(t, http.StatusBadRequest, missingDoc, respMissingDoc, missingDoc)
			if p := decodeProblemBody(t, resp, crossDoc); p.Code != apigen.ProblemCodeInvalidParameter {
				t.Errorf("doctor cross owner problem = %+v", p)
			}
			resp, data = e.bearer(http.MethodGet, "/v1/doctor?repo="+o.org+"/app", o.readToken, nil, nil)
			if resp.StatusCode != http.StatusInternalServerError {
				t.Errorf("doctor own nil deps status=%d body=%s, want 500", resp.StatusCode, data)
			}
			s235NoLeak(t, crossDoc, oo.org)
		})
	}
}

func strconvI64(v int64) string { return strconv.FormatInt(v, 10) }

func TestS_235_3_HTTPWriteOperationsSeparated(t *testing.T) {
	e := newS235HTTPEnv(t)
	orgs := []s235HTTPOrg{e.acme, e.beta}
	other := map[string]s235HTTPOrg{"acme": e.beta, "beta": e.acme}

	// Proposals created by each org's propose token carry that org only.
	keyEnroll := map[string]apigen.Proposal{}
	for _, o := range orgs {
		body, _ := json.Marshal(map[string]any{"action": map[string]any{"type": "key.enroll", "person_id": o.world.personID}})
		resp, data := e.bearer(http.MethodPost, "/v1/proposals", o.proposeToken, body, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("%s key.enroll proposal status=%d body=%s", o.org, resp.StatusCode, data)
		}
		p := decodeS58Proposal(t, data)
		raw, _ := json.Marshal(p.Action)
		var action map[string]any
		if err := json.Unmarshal(raw, &action); err != nil {
			t.Fatal(err)
		}
		if action["org"] != o.org || action["action"] != "key.enroll" || action["person_id"] != o.world.personID {
			t.Errorf("%s proposal action = %v", o.org, action)
		}
		s235NoLeak(t, data, s235Forbidden(other[o.org])...)
		keyEnroll[o.org] = p
	}

	// Same Idempotency-Key in two orgs creates two independent proposals;
	// within one org a different action conflicts.
	sharedProposal := map[string]apigen.Proposal{}
	for _, o := range orgs {
		body, _ := json.Marshal(map[string]any{"action": map[string]any{
			"type": "person.add", "github_login": "new-" + o.org, "roles": []string{"member"},
		}})
		resp, data := e.bearer(http.MethodPost, "/v1/proposals", o.proposeToken, body, map[string]string{"Idempotency-Key": "shared-proposal-key"})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("%s shared-key proposal status=%d body=%s", o.org, resp.StatusCode, data)
		}
		p := decodeS58Proposal(t, data)
		sharedProposal[o.org] = p
		resp, data = e.bearer(http.MethodPost, "/v1/proposals", o.proposeToken, body, map[string]string{"Idempotency-Key": "shared-proposal-key"})
		if resp.StatusCode != http.StatusOK || decodeS58Proposal(t, data).ProposalId != p.ProposalId {
			t.Errorf("%s idempotent replay status=%d body=%s", o.org, resp.StatusCode, data)
		}
	}
	if sharedProposal["acme"].ProposalId == sharedProposal["beta"].ProposalId {
		t.Errorf("shared idempotency key across orgs returned one proposal id %q", sharedProposal["acme"].ProposalId)
	}
	conflictBody, _ := json.Marshal(map[string]any{"action": map[string]any{"type": "key.enroll", "person_id": e.acme.world.personID}})
	resp, data := e.bearer(http.MethodPost, "/v1/proposals", e.acme.proposeToken, conflictBody, map[string]string{"Idempotency-Key": "shared-proposal-key"})
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("acme idempotency conflict status=%d body=%s, want 409", resp.StatusCode, data)
	}

	// Cross-org target ids in proposal create/approve are identical 404s and
	// append nothing in either org.
	beforeA, beforeB := e.countEvents("acme"), e.countEvents("beta")
	acmeTarget := e.acme.proposeToken
	for _, tc := range []struct {
		name, body, token string
	}{
		{"key.enroll beta person", `{"action":{"type":"key.enroll","person_id":"` + e.beta.world.personID + `"}}`, acmeTarget},
		{"key.revoke beta credential", `{"action":{"type":"key.revoke","credential_id":"` + e.beta.world.credentialID + `"}}`, acmeTarget},
	} {
		resp, crossBody := e.bearer(http.MethodPost, "/v1/proposals", tc.token, []byte(tc.body), nil)
		var missingBody []byte
		if tc.name == "key.enroll beta person" {
			respM, dataM := e.bearer(http.MethodPost, "/v1/proposals", tc.token, []byte(`{"action":{"type":"key.enroll","person_id":"per_`+strings.Repeat("0", 32)+`"}}`), nil)
			s235ProblemEqual(t, http.StatusNotFound, dataM, resp, crossBody)
			s235ProblemEqual(t, http.StatusNotFound, dataM, respM, dataM)
			missingBody = dataM
		} else {
			respM, dataM := e.bearer(http.MethodPost, "/v1/proposals", tc.token, []byte(`{"action":{"type":"key.revoke","credential_id":"AQID"}}`), nil)
			s235ProblemEqual(t, http.StatusNotFound, dataM, resp, crossBody)
			s235ProblemEqual(t, http.StatusNotFound, dataM, respM, dataM)
			missingBody = dataM
		}
		s235NoLeak(t, crossBody, s235Forbidden(e.beta)...)
		s235NoLeak(t, missingBody, e.acme.world.personID, e.acme.world.credentialID)
	}
	if e.countEvents("acme") != beforeA || e.countEvents("beta") != beforeB {
		t.Errorf("cross-org proposal create appended events: acme %d->%d beta %d->%d", beforeA, e.countEvents("acme"), beforeB, e.countEvents("beta"))
	}

	// Cross-org approval: acme session over a beta proposal is 404 like missing
	// and leaves beta unchanged.
	crossApproveBody := s56DigestBody(t, e.acme.world, keyEnroll["beta"].Digest, webauthntest.Mutate{})
	resp, crossBody := e.session(http.MethodPost, "/v1/proposals/"+keyEnroll["beta"].ProposalId+"/approve", e.acme, crossApproveBody, nil)
	respMissing, missingBody := e.session(http.MethodPost, "/v1/proposals/prp_"+strings.Repeat("0", 32)+"/approve", e.acme, crossApproveBody, nil)
	s235ProblemEqual(t, http.StatusNotFound, missingBody, resp, crossBody)
	s235ProblemEqual(t, http.StatusNotFound, missingBody, respMissing, missingBody)
	resp, data = e.bearer(http.MethodGet, "/v1/proposals/"+keyEnroll["beta"].ProposalId, e.beta.readToken, nil, nil)
	if resp.StatusCode != http.StatusOK || decodeS58Proposal(t, data).Status != apigen.ProposalStatusPending {
		t.Errorf("beta proposal changed by acme approve: status=%d body=%s", resp.StatusCode, data)
	}
	if e.countEvents("beta") != beforeB {
		t.Errorf("cross-org approve appended beta events: %d -> %d", beforeB, e.countEvents("beta"))
	}

	// Each org approves its own key.enroll proposal; both become applied.
	for _, o := range orgs {
		body := s56DigestBody(t, o.world, keyEnroll[o.org].Digest, webauthntest.Mutate{})
		resp, data := e.session(http.MethodPost, "/v1/proposals/"+keyEnroll[o.org].ProposalId+"/approve", o, body, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s approve key.enroll status=%d body=%s", o.org, resp.StatusCode, data)
		}
		if got := decodeS58Proposal(t, data); got.Status != apigen.ProposalStatusApplied {
			t.Errorf("%s key.enroll status = %q, want applied", o.org, got.Status)
		}
		s235NoLeak(t, data, s235Forbidden(other[o.org])...)
	}

	// Enrollment invites: cross-org proposal is 404; own invites redeem to
	// their own org's person only.
	inviteTokens := map[string]string{}
	inviteRowsBefore := map[string]int{}
	for _, org := range []string{"acme", "beta"} {
		var n int
		if err := e.admin.QueryRow(e.ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id=$1`, org).Scan(&n); err != nil {
			t.Fatal(err)
		}
		inviteRowsBefore[org] = n
	}
	for _, o := range orgs {
		o2 := other[o.org]
		body, _ := json.Marshal(map[string]string{"proposal_id": keyEnroll[o.org].ProposalId})
		resp, data := e.session(http.MethodPost, "/v1/enroll/invites", o, body, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("%s create enroll invite status=%d body=%s", o.org, resp.StatusCode, data)
		}
		var inv apigen.EnrollmentInvite
		if err := json.Unmarshal(data, &inv); err != nil {
			t.Fatal(err)
		}
		if inv.Person.PersonId != o.world.personID || inv.Person.GithubLogin != o.world.githubLogin {
			t.Errorf("%s invite person = %+v", o.org, inv.Person)
		}
		_, tok, ok := strings.Cut(inv.Url, "#token=")
		if !ok || len(tok) != 43 {
			t.Fatalf("%s invite url = %q", o.org, inv.Url)
		}
		inviteTokens[o.org] = tok
		s235NoLeak(t, data, s235Forbidden(o2)...)

		// acme cannot mint an invite for beta's proposal and vice versa.
		crossBodyJSON, _ := json.Marshal(map[string]string{"proposal_id": keyEnroll[o2.org].ProposalId})
		resp, crossBody := e.session(http.MethodPost, "/v1/enroll/invites", o, crossBodyJSON, nil)
		respMissing, missingBody := e.session(http.MethodPost, "/v1/enroll/invites", o, []byte(`{"proposal_id":"prp_`+strings.Repeat("0", 32)+`"}`), nil)
		s235ProblemEqual(t, http.StatusNotFound, missingBody, resp, crossBody)
		s235ProblemEqual(t, http.StatusNotFound, missingBody, respMissing, missingBody)
	}
	for _, org := range []string{"acme", "beta"} {
		var n int
		if err := e.admin.QueryRow(e.ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id=$1`, org).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != inviteRowsBefore[org]+1 {
			t.Errorf("%s enroll invite rows = %d, want %d", org, n, inviteRowsBefore[org]+1)
		}
	}
	// Public redeem resolves each invite token to its own org's person only.
	for _, o := range orgs {
		body, _ := json.Marshal(map[string]string{"invite_token": inviteTokens[o.org]})
		resp, data := e.public(http.MethodPost, "/v1/enroll/redeem", body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s redeem invite status=%d body=%s", o.org, resp.StatusCode, data)
		}
		var redeemed apigen.EnrollRedeemResponse
		if err := json.Unmarshal(data, &redeemed); err != nil {
			t.Fatal(err)
		}
		if redeemed.Person.PersonId != o.world.personID || redeemed.Person.GithubLogin != o.world.githubLogin {
			t.Errorf("%s redeem person = %+v", o.org, redeemed.Person)
		}
		s235NoLeak(t, data, s235Forbidden(other[o.org])...)
	}
	unknownInvite := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, tc := range []struct {
		name, path string
		body       []byte
		status     int
		code       apigen.ProblemCode
	}{
		{"redeem unknown", "/v1/enroll/redeem", []byte(`{"invite_token":"` + unknownInvite + `"}`), http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated},
		{"register unknown", "/v1/enroll/register", []byte(`{"invite_token":"` + unknownInvite + `","challenge_id":"chl_` + strings.Repeat("0", 32) + `","attestation":{"credential_id":"AQID","client_data_json":"e30","attestation_object":"AAAA"}}`), http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated},
		{"github start malformed", "/v1/enroll/github/start", []byte(`{"invite_token":"short"}`), http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
		{"github finish no cookie", "/v1/enroll/github/finish", []byte(`{"invite_token":"` + inviteTokens["beta"] + `","code":"c","state":"s"}`), http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated},
	} {
		resp, data := e.public(http.MethodPost, tc.path, tc.body)
		if resp.StatusCode != tc.status {
			t.Errorf("%s status=%d body=%s, want %d", tc.name, resp.StatusCode, data, tc.status)
			continue
		}
		if p := decodeProblemBody(t, resp, data); p.Code != tc.code {
			t.Errorf("%s problem=%+v", tc.name, p)
		}
		s235NoLeak(t, data, e.acme.world.personID, e.beta.world.personID, inviteTokens["acme"], inviteTokens["beta"])
	}
	for _, token := range []string{inviteTokens["acme"], inviteTokens["beta"], unknownInvite} {
		body, _ := json.Marshal(map[string]string{"invite_token": token})
		resp, data := e.public(http.MethodPost, "/v1/enroll/github/start", body)
		// OAuth is not configured in this test server: every valid invite token
		// fails closed with the same internal problem, never an org difference.
		if resp.StatusCode != http.StatusInternalServerError {
			t.Errorf("github start status=%d body=%s, want 500", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInternal {
			t.Errorf("github start problem=%+v", p)
		}
		s235NoLeak(t, data, e.acme.world.personID, e.beta.world.personID, token)
	}

	// Release requests: same Idempotency-Key in both orgs is independent.
	releases := map[string]apigen.ReleaseRequest{}
	for _, o := range orgs {
		body, _ := json.Marshal(map[string]string{"decision_id": o.decisionID})
		resp, data := e.bearer(http.MethodPost, "/v1/release-requests", o.proposeToken, body, map[string]string{"Idempotency-Key": "shared-release-key"})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("%s create release status=%d body=%s", o.org, resp.StatusCode, data)
		}
		r := decodeS56Release(t, data)
		if r.Action.Org != o.org || r.Action.Decision != o.decisionID {
			t.Errorf("%s release action = %+v", o.org, r.Action)
		}
		releases[o.org] = r
		resp, data = e.bearer(http.MethodPost, "/v1/release-requests", o.proposeToken, body, map[string]string{"Idempotency-Key": "shared-release-key"})
		if resp.StatusCode != http.StatusOK || decodeS56Release(t, data).ReleaseRequestId != r.ReleaseRequestId {
			t.Errorf("%s release idempotent replay status=%d body=%s", o.org, resp.StatusCode, data)
		}
		s235NoLeak(t, data, s235Forbidden(other[o.org])...)
	}
	if releases["acme"].ReleaseRequestId == releases["beta"].ReleaseRequestId {
		t.Errorf("shared release idempotency key across orgs returned one request id %q", releases["acme"].ReleaseRequestId)
	}
	conflictRelBody, _ := json.Marshal(map[string]string{"decision_id": e.beta.decisionID})
	resp, data = e.bearer(http.MethodPost, "/v1/release-requests", e.acme.proposeToken, conflictRelBody, map[string]string{"Idempotency-Key": "shared-release-key"})
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("acme release idempotency conflict status=%d body=%s, want 409", resp.StatusCode, data)
	}

	// Cross-org release get/create/approve ids are identical 404s and leave
	// beta unchanged.
	resp, crossBody = e.bearer(http.MethodGet, "/v1/release-requests/"+releases["beta"].ReleaseRequestId, e.acme.readToken, nil, nil)
	respMissing, missingBody = e.bearer(http.MethodGet, "/v1/release-requests/rrq_"+strings.Repeat("0", 32), e.acme.readToken, nil, nil)
	s235ProblemEqual(t, http.StatusNotFound, missingBody, resp, crossBody)
	s235ProblemEqual(t, http.StatusNotFound, missingBody, respMissing, missingBody)
	s235NoLeak(t, crossBody, releases["beta"].ReleaseRequestId, e.beta.world.personID)

	crossCreateBody, _ := json.Marshal(map[string]string{"decision_id": e.beta.decisionID})
	resp, crossBody = e.bearer(http.MethodPost, "/v1/release-requests", e.acme.proposeToken, crossCreateBody, nil)
	missingCreateBody, _ := json.Marshal(map[string]string{"decision_id": strings.Repeat("0", 64)})
	respMissing, missingBody = e.bearer(http.MethodPost, "/v1/release-requests", e.acme.proposeToken, missingCreateBody, nil)
	s235ProblemEqual(t, http.StatusNotFound, missingBody, resp, crossBody)
	s235ProblemEqual(t, http.StatusNotFound, missingBody, respMissing, missingBody)
	s235NoLeak(t, crossBody, e.beta.decisionID)

	betaReleaseBefore := e.countEvents("beta")
	crossApprovalBody := s56DigestBody(t, e.acme.world, releases["beta"].Digest, webauthntest.Mutate{})
	resp, crossBody = e.session(http.MethodPost, "/v1/release-requests/"+releases["beta"].ReleaseRequestId+"/approve", e.acme, crossApprovalBody, nil)
	respMissing, missingBody = e.session(http.MethodPost, "/v1/release-requests/rrq_"+strings.Repeat("0", 32)+"/approve", e.acme, crossApprovalBody, nil)
	s235ProblemEqual(t, http.StatusNotFound, missingBody, resp, crossBody)
	s235ProblemEqual(t, http.StatusNotFound, missingBody, respMissing, missingBody)
	if e.countEvents("beta") != betaReleaseBefore {
		t.Errorf("cross-org release approve appended beta events: %d -> %d", betaReleaseBefore, e.countEvents("beta"))
	}
	resp, data = e.bearer(http.MethodGet, "/v1/release-requests/"+releases["beta"].ReleaseRequestId, e.beta.readToken, nil, nil)
	if resp.StatusCode != http.StatusOK || decodeS56Release(t, data).Status != apigen.ReleaseRequestStatusOpen {
		t.Errorf("beta release after acme cross-approve status=%d body=%s, want open", resp.StatusCode, data)
	}

	// Each org approves its own release request.
	for _, o := range orgs {
		body := s56DigestBody(t, o.world, releases[o.org].Digest, webauthntest.Mutate{})
		resp, data := e.session(http.MethodPost, "/v1/release-requests/"+releases[o.org].ReleaseRequestId+"/approve", o, body, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s approve release status=%d body=%s", o.org, resp.StatusCode, data)
		}
		if got := decodeS56Release(t, data); got.Status != apigen.ReleaseRequestStatusReleased {
			t.Errorf("%s release status = %q, want released", o.org, got.Status)
		}
		s235NoLeak(t, data, s235Forbidden(other[o.org])...)
	}

	// Key revoke: cross-org credential id is 404 like missing; own revoke
	// creates an org-scoped proposal.
	beforeRevokeA, beforeRevokeB := e.countEvents("acme"), e.countEvents("beta")
	resp, crossBody = e.session(http.MethodPost, "/v1/keys/"+url.PathEscape(e.beta.world.credentialID)+"/revoke", e.acme, nil, nil)
	respMissing, missingBody = e.session(http.MethodPost, "/v1/keys/AQID/revoke", e.acme, nil, nil)
	s235ProblemEqual(t, http.StatusNotFound, missingBody, resp, crossBody)
	s235ProblemEqual(t, http.StatusNotFound, missingBody, respMissing, missingBody)
	s235NoLeak(t, crossBody, e.beta.world.credentialID)
	if e.countEvents("acme") != beforeRevokeA || e.countEvents("beta") != beforeRevokeB {
		t.Errorf("cross-org revoke appended events")
	}
	resp, data = e.session(http.MethodPost, "/v1/keys/"+url.PathEscape(e.acme.world.credentialID)+"/revoke", e.acme, nil, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("own revoke key status=%d body=%s", resp.StatusCode, data)
	}
	ownRevoke := decodeS58Proposal(t, data)
	if got := actionJSONMap(t, ownRevoke.Action); got["action"] != "key.revoke" || got["org"] != "acme" {
		t.Errorf("own revoke action = %v", got)
	}
	resp, data = e.bearer(http.MethodGet, "/v1/proposals/"+ownRevoke.ProposalId, e.beta.readToken, nil, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("beta token saw acme revoke proposal: status=%d body=%s", resp.StatusCode, data)
	}

	// Mutually exclusive credentials are refused before org resolution.
	resp, data = doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodGet, path: "/v1/keys",
		cookies: []*http.Cookie{sessionCookieReq(e.acme.sessionToken)},
		headers: map[string]string{"Authorization": "Bearer " + e.beta.readToken},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("cookie+bearer status=%d body=%s, want 400", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
		t.Errorf("cookie+bearer problem=%+v", p)
	}

	// Ending acme's session affects only acme; beta's session stays valid.
	resp, data = e.session(http.MethodDelete, "/v1/session", e.acme, nil, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("end acme session status=%d body=%s", resp.StatusCode, data)
	}
	resp, _ = e.session(http.MethodGet, "/v1/session", e.acme, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("ended acme session status=%d, want 401", resp.StatusCode)
	}
	resp, data = e.session(http.MethodGet, "/v1/session", e.beta, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("beta session after acme end status=%d body=%s", resp.StatusCode, data)
	}
}

func TestS_235_4_HTTPSignInAndSessionSeparation(t *testing.T) {
	t.Run("two orgs configured refuse public sign-in", func(t *testing.T) {
		db := pgtest.NewDB(t)
		app := db.PoolAs(t, store.RoleApp)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
		seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{RPID: httpRPID, Origin: httpOrigin, GitHubLogin: "alice", GitHubID: 42, CounterStep: 1})
		seedHTTPKeyWorld(t, ctx, app, "beta", httpWorldOpts{RPID: s235BetaRPID, Origin: s235BetaOrigin, GitHubLogin: "bob", GitHubID: 57, CounterStep: 1})
		srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now})
		resp, data := doReq(t, ctx, srv.URL, reqOpts{method: http.MethodPost, path: "/v1/auth/sign-in/begin"})
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("begin sign-in with two orgs status=%d body=%s, want 500", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInternal {
			t.Errorf("two-org sign-in problem=%+v", p)
		}
		if len(resp.Cookies()) != 0 {
			t.Errorf("two-org sign-in set cookies: %+v", resp.Cookies())
		}
		for _, marker := range []string{"acme", "beta", httpRPID, httpOrigin, s235BetaRPID, s235BetaOrigin} {
			if strings.Contains(string(data), marker) {
				t.Errorf("two-org sign-in error leaked %q: %s", marker, data)
			}
		}
	})

	t.Run("other org credential refused and own org signs in", func(t *testing.T) {
		db := pgtest.NewDB(t)
		admin := db.Pool(t)
		app := db.PoolAs(t, store.RoleApp)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
		acmeWorld := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{RPID: httpRPID, Origin: httpOrigin, GitHubLogin: "alice", GitHubID: 42, CounterStep: 1})
		betaWorld := seedHTTPKeyWorld(t, ctx, app, "beta", httpWorldOpts{RPID: httpRPID, Origin: httpOrigin, GitHubLogin: "bob", GitHubID: 57, CounterStep: 1})
		// Make only acme's relying party visible to public sign-in; beta still
		// owns a valid, non-revoked credential.
		if _, err := admin.Exec(ctx, `DELETE FROM public.gate_rp WHERE org_id='beta'`); err != nil {
			t.Fatal(err)
		}
		srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now, SessionTTL: 24 * time.Hour})

		// Beta credential assertion against acme's challenge is refused, and
		// no beta session row or cookie is created.
		begin := httpBeginSignIn(t, ctx, srv.URL)
		betaBody := finishSignInBody(t, betaWorld.auth, betaWorld.rpID, betaWorld.origin, begin, webauthntest.Mutate{})
		resp, data := postFinishSignIn(t, ctx, srv.URL, betaBody, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("beta credential sign-in status=%d body=%s, want 401", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
			t.Errorf("beta credential sign-in problem=%+v", p)
		}
		for _, c := range resp.Cookies() {
			if c.Name == api.SessionCookieName {
				t.Errorf("beta cross-org sign-in set session cookie")
			}
		}
		var betaSessions, acmeSessions int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.sessions WHERE org_id='beta'`).Scan(&betaSessions); err != nil {
			t.Fatal(err)
		}
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.sessions WHERE org_id='acme'`).Scan(&acmeSessions); err != nil {
			t.Fatal(err)
		}
		if betaSessions != 0 || acmeSessions != 0 {
			t.Errorf("sessions after refused sign-in acme=%d beta=%d, want 0/0", acmeSessions, betaSessions)
		}

		// Acme's own credential signs in and the session sees acme only.
		begin = httpBeginSignIn(t, ctx, srv.URL)
		acmeBody := finishSignInBody(t, acmeWorld.auth, acmeWorld.rpID, acmeWorld.origin, begin, webauthntest.Mutate{})
		resp, data = postFinishSignIn(t, ctx, srv.URL, acmeBody, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("acme sign-in status=%d body=%s", resp.StatusCode, data)
		}
		sessionToken, raw := sessionSetCookie(t, resp)
		if !strings.Contains(raw, "HttpOnly") || !strings.Contains(raw, "Secure") {
			t.Errorf("session Set-Cookie = %q", raw)
		}
		cookie := []*http.Cookie{sessionCookieReq(sessionToken)}
		resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/session", cookies: cookie})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("acme session status=%d body=%s", resp.StatusCode, data)
		}
		var sess apigen.Session
		if err := json.Unmarshal(data, &sess); err != nil {
			t.Fatal(err)
		}
		if sess.Person.PersonId != acmeWorld.personID || sess.Person.GithubLogin != "alice" {
			t.Errorf("acme session person = %+v", sess.Person)
		}
		s235NoLeak(t, data, betaWorld.personID, betaWorld.credentialID, "bob")
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type='session.started'`).Scan(&acmeSessions); err != nil {
			t.Fatal(err)
		}
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='beta' AND type='session.started'`).Scan(&betaSessions); err != nil {
			t.Fatal(err)
		}
		if acmeSessions != 1 || betaSessions != 0 {
			t.Errorf("session.started events acme=%d beta=%d, want 1/0", acmeSessions, betaSessions)
		}
	})

	t.Run("ambiguous credential id in two orgs fails closed", func(t *testing.T) {
		db := pgtest.NewDB(t)
		admin := db.Pool(t)
		app := db.PoolAs(t, store.RoleApp)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
		acmeWorld := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{RPID: httpRPID, Origin: httpOrigin, GitHubLogin: "alice", GitHubID: 42, CounterStep: 1})
		credBytes, err := base64.RawURLEncoding.DecodeString(acmeWorld.credentialID)
		if err != nil {
			t.Fatal(err)
		}
		betaAuth, err := webauthntest.New(webauthntest.Options{CredentialID: credBytes, UV: true, UP: true, CounterStep: 1})
		if err != nil {
			t.Fatal(err)
		}
		reg, err := betaAuth.MakeCredential(httpRPID, httpOrigin, []byte("registration-challenge-00000000000"), []byte("user-handle"))
		if err != nil {
			t.Fatal(err)
		}
		betaPerson, err := keys.NewPersonID()
		if err != nil {
			t.Fatal(err)
		}
		tx, err := app.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		writer := keys.NewWriter(nil)
		if _, err := writer.ConfigureRP(ctx, tx, "beta", "init", httpRPID, httpOrigin); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.AddPerson(ctx, tx, "beta", "init", betaPerson, []string{"admin"}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.LinkGitHub(ctx, tx, "beta", "init", betaPerson, "bob", 57); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.EnrollCredential(ctx, tx, "beta", "init", facts.CredentialEnrolled{
			CredentialID: acmeWorld.credentialID, PersonID: betaPerson, Alg: facts.AlgES256,
			PublicKey: base64.RawURLEncoding.EncodeToString(reg.SPKI), AAGUID: hex.EncodeToString(reg.AAGUID[:]),
			BackupEligible: false, UsableAfter: 0,
		}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, `DELETE FROM public.gate_rp WHERE org_id='beta'`); err != nil {
			t.Fatal(err)
		}
		srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now})
		begin := httpBeginSignIn(t, ctx, srv.URL)
		body := finishSignInBody(t, acmeWorld.auth, acmeWorld.rpID, acmeWorld.origin, begin, webauthntest.Mutate{})
		resp, data := postFinishSignIn(t, ctx, srv.URL, body, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("ambiguous credential sign-in status=%d body=%s, want 401", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
			t.Errorf("ambiguous credential problem=%+v", p)
		}
		for _, c := range resp.Cookies() {
			if c.Name == api.SessionCookieName {
				t.Errorf("ambiguous credential sign-in set session cookie")
			}
		}
		var sessions int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.sessions`).Scan(&sessions); err != nil {
			t.Fatal(err)
		}
		if sessions != 0 {
			t.Errorf("sessions after ambiguous sign-in = %d, want 0", sessions)
		}
	})
}

// TestS_235_9_HTTPEnrollmentCrossOrg exercises the public enrollment and
// GitHub-link HTTP endpoints with two orgs: cross-org OAuth cookies, invites
// and challenges are refused without consuming state, and the cross-org
// duplicate credential refusal is reached over HTTP.
func TestS_235_9_HTTPEnrollmentCrossOrg(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	gh := ghfaketest.Start(t)
	gh.User(t, "alice")
	gh.User(t, "bob")
	appGH := gh.NewApp(t, ghfaketest.DesignPermissions())
	clientID, secret := gh.EnableOAuth(t, appGH, []string{
		httpOrigin + "/enroll/github/callback",
		s235BetaOrigin + "/enroll/github/callback",
	})
	oauth, err := github.NewOAuth(gh.APIURL, gh.URL, clientID, []byte(secret), nil)
	if err != nil {
		t.Fatal(err)
	}
	bootA, err := enroll.Bootstrap(ctx, app, enroll.BootstrapOptions{
		Org: "acme", Actor: "init", GitHubLogin: "alice",
		RPID: httpRPID, Origin: httpOrigin, Now: clock.Now, InviteTTL: 15 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Bootstrap acme: %v", err)
	}
	bootB, err := enroll.Bootstrap(ctx, app, enroll.BootstrapOptions{
		Org: "beta", Actor: "init", GitHubLogin: "bob",
		RPID: s235BetaRPID, Origin: s235BetaOrigin, Now: clock.Now, InviteTTL: 15 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Bootstrap beta: %v", err)
	}
	srv := apitest.NewServer(t, app, httpapi.Options{
		Now: clock.Now, OAuth: oauth, InviteTTL: 15 * time.Minute,
		EnrollChallengeTTL: 10 * time.Minute, OAuthCookieTTL: 10 * time.Minute,
	})
	tokenFromURL := func(inviteURL, origin string) string {
		t.Helper()
		prefix := origin + "/enroll#token="
		if !strings.HasPrefix(inviteURL, prefix) {
			t.Fatalf("invite URL %q does not start with %q", inviteURL, prefix)
		}
		tok := strings.TrimPrefix(inviteURL, prefix)
		if len(tok) != 43 {
			t.Fatalf("invite token length = %d, want 43", len(tok))
		}
		return tok
	}
	tokenA := tokenFromURL(bootA.InviteURL, httpOrigin)
	tokenB := tokenFromURL(bootB.InviteURL, s235BetaOrigin)
	post := func(path string, body any, cookie *http.Cookie) (*http.Response, []byte) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		var cookies []*http.Cookie
		if cookie != nil {
			cookies = []*http.Cookie{cookie}
		}
		return doReq(t, ctx, srv.URL, reqOpts{
			method: http.MethodPost, path: path, body: raw,
			headers: map[string]string{"Content-Type": "application/json"},
			cookies: cookies,
		})
	}
	oauthCookie := func(resp *http.Response) *http.Cookie {
		t.Helper()
		for _, c := range resp.Cookies() {
			if c.Name == enroll.OAuthCookieName && c.Value != "" {
				return &http.Cookie{Name: c.Name, Value: c.Value}
			}
		}
		t.Fatalf("no %s Set-Cookie in headers %v", enroll.OAuthCookieName, resp.Header.Values("Set-Cookie"))
		return nil
	}
	startLink := func(token string) (*http.Cookie, string, string) {
		t.Helper()
		resp, data := post("/v1/enroll/github/start", map[string]string{"invite_token": token}, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("github start status=%d body=%s", resp.StatusCode, data)
		}
		var begin apigen.EnrollGitHubStartResponse
		if err := json.Unmarshal(data, &begin); err != nil {
			t.Fatal(err)
		}
		return oauthCookie(resp), begin.AuthorizeUrl, begin.AuthorizeUrl
	}
	cookieA, authURLA, _ := startLink(tokenA)
	cbA := gh.OAuthSignIn(t, authURLA, "alice")
	codeA, stateA := cbA.Query().Get("code"), cbA.Query().Get("state")
	cookieB, authURLB, _ := startLink(tokenB)
	cbB := gh.OAuthSignIn(t, authURLB, "bob")
	codeB, stateB := cbB.Query().Get("code"), cbB.Query().Get("state")
	if codeA == "" || stateA == "" || codeB == "" || stateB == "" {
		t.Fatalf("OAuth callbacks incomplete: %v %v", cbA, cbB)
	}

	// Each org's sealed OAuth cookie is bound to its own invite: using acme's
	// cookie with beta's invite (matching acme state/code) and vice versa is
	// refused and links nothing.
	for _, tc := range []struct {
		name, token, code, state string
		cookie                   *http.Cookie
	}{
		{"acme cookie with beta invite", tokenB, codeA, stateA, cookieA},
		{"beta cookie with acme invite", tokenA, codeB, stateB, cookieB},
	} {
		resp, data := post("/v1/enroll/github/finish", map[string]string{
			"invite_token": tc.token, "code": tc.code, "state": tc.state,
		}, tc.cookie)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s status=%d body=%s, want 401", tc.name, resp.StatusCode, data)
			continue
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
			t.Errorf("%s problem=%+v", tc.name, p)
		}
		s235NoLeak(t, data, tokenA, tokenB, bootA.PersonID, bootB.PersonID)
	}
	for _, org := range []string{"acme", "beta"} {
		var links int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2`, org, facts.TypePersonGitHubLinked).Scan(&links); err != nil {
			t.Fatal(err)
		}
		if links != 0 {
			t.Errorf("%s person.github_linked events after cross-cookie refusals = %d, want 0", org, links)
		}
	}
	resp, data := post("/v1/enroll/github/finish", map[string]string{
		"invite_token": tokenA, "code": codeA, "state": stateA,
	}, cookieA)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("own acme github finish status=%d body=%s", resp.StatusCode, data)
	}
	resp, data = post("/v1/enroll/github/finish", map[string]string{
		"invite_token": tokenB, "code": codeB, "state": stateB,
	}, cookieB)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("own beta github finish status=%d body=%s", resp.StatusCode, data)
	}

	// Redeem both invites to get one live registration challenge per org.
	redeem := func(token string) apigen.EnrollRedeemResponse {
		t.Helper()
		resp, data := post("/v1/enroll/redeem", map[string]string{"invite_token": token}, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("redeem status=%d body=%s", resp.StatusCode, data)
		}
		var out apigen.EnrollRedeemResponse
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	redeemA := redeem(tokenA)
	redeemB := redeem(tokenB)
	challengeA, _ := base64.RawURLEncoding.DecodeString(redeemA.Options.Challenge)
	challengeB, _ := base64.RawURLEncoding.DecodeString(redeemB.Options.Challenge)
	handleA, _ := base64.RawURLEncoding.DecodeString(redeemA.Options.UserId)
	handleB, _ := base64.RawURLEncoding.DecodeString(redeemB.Options.UserId)
	authA, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	authB, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	regA, err := authA.MakeCredential(redeemA.Options.RpId, httpOrigin, challengeA, handleA)
	if err != nil {
		t.Fatal(err)
	}
	regB, err := authB.MakeCredential(redeemB.Options.RpId, s235BetaOrigin, challengeB, handleB)
	if err != nil {
		t.Fatal(err)
	}
	registerBody := func(token, challengeID string, reg webauthntest.Registration) apigen.EnrollRegisterRequest {
		b64 := base64.RawURLEncoding.EncodeToString
		return apigen.EnrollRegisterRequest{
			InviteToken: token,
			ChallengeId: challengeID,
			Attestation: apigen.WebAuthnAttestation{
				CredentialId:      b64(reg.CredentialID),
				ClientDataJson:    b64(reg.ClientDataJSON),
				AttestationObject: b64(reg.AttestationObject),
			},
		}
	}

	// A challenge belongs to the invite's org: each org's invite with the
	// other org's challenge_id is 401 (not found in the invite's org), appends
	// nothing and leaves both challenges usable.
	for _, tc := range []struct {
		name string
		body apigen.EnrollRegisterRequest
	}{
		{"acme invite with beta challenge", registerBody(tokenA, redeemB.ChallengeId, regA)},
		{"beta invite with acme challenge", registerBody(tokenB, redeemA.ChallengeId, regB)},
	} {
		resp, data := post("/v1/enroll/register", tc.body, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s status=%d body=%s, want 401", tc.name, resp.StatusCode, data)
			continue
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
			t.Errorf("%s problem=%+v", tc.name, p)
		}
		s235NoLeak(t, data, tokenA, tokenB, bootA.PersonID, bootB.PersonID)
	}
	var enrolledA, enrolledB int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.credentials WHERE org_id='acme'`).Scan(&enrolledA); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.credentials WHERE org_id='beta'`).Scan(&enrolledB); err != nil {
		t.Fatal(err)
	}
	if enrolledA != 0 || enrolledB != 0 {
		t.Errorf("credentials after cross-challenge refusals acme=%d beta=%d, want 0/0", enrolledA, enrolledB)
	}

	// Acme enrolls its own key.
	resp, data = post("/v1/enroll/register", registerBody(tokenA, redeemA.ChallengeId, regA), nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("acme own register status=%d body=%s", resp.StatusCode, data)
	}

	// Beta cannot enroll acme's credential id (409 conflict over HTTP), and
	// its own invite/challenge remain usable for beta's distinct key.
	acmeCredID := base64.RawURLEncoding.EncodeToString(regA.CredentialID)
	dupAuth, err := webauthntest.New(webauthntest.Options{CredentialID: regA.CredentialID, UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	dupReg, err := dupAuth.MakeCredential(redeemB.Options.RpId, s235BetaOrigin, challengeB, handleB)
	if err != nil {
		t.Fatal(err)
	}
	resp, data = post("/v1/enroll/register", registerBody(tokenB, redeemB.ChallengeId, dupReg), nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("beta duplicate acme credential register status=%d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeConflict {
		t.Errorf("duplicate credential problem=%+v", p)
	}
	s235NoLeak(t, data, tokenA, tokenB)
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.credentials WHERE org_id='beta'`).Scan(&enrolledB); err != nil {
		t.Fatal(err)
	}
	if enrolledB != 0 {
		t.Errorf("beta credentials after duplicate refusal = %d, want 0", enrolledB)
	}

	// Beta then enrolls its own distinct key with the same invite/challenge.
	resp, data = post("/v1/enroll/register", registerBody(tokenB, redeemB.ChallengeId, regB), nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("beta own register status=%d body=%s", resp.StatusCode, data)
	}
	betaCredID := base64.RawURLEncoding.EncodeToString(regB.CredentialID)
	var crossA, crossB, totalA, totalB int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.credentials WHERE org_id='acme' AND credential_id=$1`, betaCredID).Scan(&crossA); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.credentials WHERE org_id='beta' AND credential_id=$1`, acmeCredID).Scan(&crossB); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.credentials WHERE org_id='acme'`).Scan(&totalA); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.credentials WHERE org_id='beta'`).Scan(&totalB); err != nil {
		t.Fatal(err)
	}
	if crossA != 0 || crossB != 0 || totalA != 1 || totalB != 1 {
		t.Errorf("credentials total acme=%d beta=%d cross acme/beta=%d/%d, want 1/1 and 0/0", totalA, totalB, crossA, crossB)
	}
}
