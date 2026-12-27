package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/demo"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/tokenadmin"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const s56Org = "local"

type s56Event struct {
	Seq     int64
	Type    string
	Subject string
	Writer  string
	Payload map[string]any
}

type s56World struct {
	t            *testing.T
	ctx          context.Context
	stack        *devstacktest.Stack
	sf           *devstack.StackFile
	adminPool    *pgxpool.Pool
	appPool      *pgxpool.Pool
	baseURL      string
	rpID         string
	origin       string
	hostHeader   string
	ghAPIURL     string
	controlBase  string
	controlToken string
	userToken    string
	appID        int64
	personID     string
	credentialID string
	auth         *webauthntest.Authenticator
	policy       engine.Policy
	policyHash   string
	pusher       *demo.GitPusher
	readToken    string
	proposeToken string
}

func s56Control(t *testing.T, base, token, method, path string, body any, want int) []byte {
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, base+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("control %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != want {
		t.Fatalf("control %s %s status = %d body=%s, want %d", method, path, resp.StatusCode, data, want)
	}
	return data
}

func s56REST(t *testing.T, base, token, method, path string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, strings.TrimRight(base, "/")+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, data
}

func newS56World(t *testing.T) *s56World {
	t.Helper()
	st := devstacktest.StartStack(t, devstacktest.Options{})
	sf := st.File()
	if sf.App == nil || sf.App.URL == "" || sf.Signer == nil || sf.Signer.URL == "" || sf.AppID == "" {
		t.Fatalf("stack.json incomplete: %+v", sf)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)
	u, err := url.Parse(sf.App.URL)
	if err != nil || u.Port() == "" {
		t.Fatalf("parse app URL %q: %v", sf.App.URL, err)
	}
	w := &s56World{
		t: t, ctx: ctx, stack: st, sf: sf,
		baseURL: sf.App.URL, rpID: "localhost", origin: "http://localhost:" + u.Port(),
		hostHeader: "localhost:" + u.Port(), ghAPIURL: sf.Ghfake.APIURL,
	}
	controlRaw, err := os.ReadFile(filepath.Join(sf.StackDir, "ghfake", "control.token"))
	if err != nil {
		t.Fatal(err)
	}
	w.controlToken = strings.TrimSpace(string(controlRaw))
	st.AddRedactSecret(w.controlToken)
	w.controlBase = strings.TrimSuffix(sf.Ghfake.APIURL, "/api/v3/") + "/_ghfake/v1"
	s56Control(t, w.controlBase, w.controlToken, http.MethodPost, "/orgs", map[string]string{"login": s56Org}, http.StatusCreated)
	s56Control(t, w.controlBase, w.controlToken, http.MethodPost, "/users", map[string]string{"login": "alice"}, http.StatusCreated)
	s56Control(t, w.controlBase, w.controlToken, http.MethodPut, "/roles", map[string]string{"user": "alice", "org": s56Org, "role": "owner"}, http.StatusOK)
	tokData := s56Control(t, w.controlBase, w.controlToken, http.MethodPost, "/users/alice/token", nil, http.StatusCreated)
	var tokResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokData, &tokResp); err != nil || tokResp.Token == "" {
		t.Fatalf("user token: %v %s", err, tokData)
	}
	w.userToken = tokResp.Token
	st.AddRedactSecret(w.userToken)
	s56Control(t, w.controlBase, w.controlToken, http.MethodPost, "/repos", map[string]any{"owner": s56Org, "name": "app", "private": true}, http.StatusCreated)
	w.appID, err = strconv.ParseInt(sf.AppID, 10, 64)
	if err != nil || w.appID <= 0 {
		t.Fatalf("app id %q: %v", sf.AppID, err)
	}
	s56Control(t, w.controlBase, w.controlToken, http.MethodPost, "/installations", map[string]any{
		"app_id": w.appID, "account": s56Org, "repos": []string{s56Org + "/app"},
	}, http.StatusCreated)

	appDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatal(err)
	}
	w.adminPool, err = pgxpool.New(ctx, sf.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.adminPool.Close)
	w.appPool, err = pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.appPool.Close)

	if err := w.adminPool.QueryRow(ctx, `SELECT person_id FROM public.persons WHERE org_id=$1 ORDER BY added_seq LIMIT 1`, s56Org).Scan(&w.personID); err != nil {
		t.Fatalf("load bootstrap person: %v", err)
	}
	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth.MakeCredential(w.rpID, w.origin, []byte("01234567890123456789012345678901"), []byte("user"))
	if err != nil {
		t.Fatal(err)
	}
	w.auth = auth
	w.credentialID = base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	tx, err := w.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	log := events.NewLog(append(append(keys.Projectors(), flow.Projectors()...), release.Projectors()...)...)
	kw := keys.NewWriter(log)
	if _, err := kw.LinkGitHub(ctx, tx, s56Org, "init", w.personID, "alice", 12345); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("LinkGitHub: %v", err)
	}
	if _, err := kw.EnrollCredential(ctx, tx, s56Org, "init", facts.CredentialEnrolled{
		CredentialID:   w.credentialID,
		PersonID:       w.personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: false,
		UsableAfter:    0,
	}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("EnrollCredential: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	policy := checks.M1Policy([]string{w.personID}, []string{s56Org + "/app"})
	hash := engine.HashPolicy(policy)
	if hash == "" {
		t.Fatal("policy hash empty")
	}
	w.policy, w.policyHash = policy, hash
	pTx, err := w.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pLog := events.NewLog(append(flow.Projectors(), release.Projectors()...)...)
	if _, err := pLog.Append(ctx, pTx, s56Org, events.Draft{
		Type: facts.TypePolicyVersion, Actor: "init", Subject: hash, Payload: facts.PolicyVersion{Policy: policy},
	}); err != nil {
		_ = pTx.Rollback(ctx)
		t.Fatalf("seed policy: %v", err)
	}
	if err := pTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// Base commit on main before the ruleset makes main pushes enforce the
	// gate.
	w.pusher = demo.NewGitPusher(sf.Ghfake.GitURL, w.userToken, filepath.Join(sf.StackDir, "s56-work"), nil)
	if _, err := w.pusher.Push(ctx, s56Org, "app", "main", map[string]string{"README.md": "base\n"}, "base"); err != nil {
		t.Fatalf("push base: %v", err)
	}
	rulesetBody := map[string]any{
		"name": "gate", "target": "branch", "enforcement": "active",
		"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"refs/heads/main"}, "exclude": []any{}}},
		"bypass_actors": []any{},
		"rules": []any{map[string]any{
			"type": "required_status_checks",
			"parameters": map[string]any{
				"required_status_checks":               []any{map[string]any{"context": checkname.ContextFor("main"), "integration_id": w.appID}},
				"strict_required_status_checks_policy": false,
			},
		}},
	}
	status, data := s56REST(t, w.ghAPIURL, w.userToken, http.MethodPost, "/repos/"+s56Org+"/app/rulesets", rulesetBody)
	if status != http.StatusCreated {
		t.Fatalf("create ruleset status=%d body=%s", status, data)
	}

	admin, err := tokenadmin.New(w.appPool, tokenadmin.ActorHostCLI)
	if err != nil {
		t.Fatal(err)
	}
	issuedRead, err := admin.Issue(ctx, s56Org, api.ScopeRead, "s56-read", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	issuedPropose, err := admin.Issue(ctx, s56Org, api.ScopePropose, "s56-propose", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	w.readToken, w.proposeToken = issuedRead.Token, issuedPropose.Token
	st.AddRedactSecret(w.readToken)
	st.AddRedactSecret(w.proposeToken)
	return w
}

func (w *s56World) openWorkflowPR(branch, title string) (int, string) {
	w.t.Helper()
	head, err := w.pusher.Push(w.ctx, s56Org, "app", branch, map[string]string{
		".github/workflows/ci.yml": "name: ci-" + branch + "\non: push\njobs: {}\n",
		"docs/" + branch + ".md":   title + "\n",
	}, title)
	if err != nil {
		w.t.Fatalf("push %s: %v", branch, err)
	}
	status, data := s56REST(w.t, w.ghAPIURL, w.userToken, http.MethodPost, "/repos/"+s56Org+"/app/pulls",
		map[string]string{"title": title, "head": branch, "base": "main"})
	if status != http.StatusCreated {
		w.t.Fatalf("create PR status=%d body=%s", status, data)
	}
	var out struct {
		Number int `json:"number"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Number <= 0 {
		w.t.Fatalf("create PR decode: %v %s", err, data)
	}
	return out.Number, head
}

func (w *s56World) events() []s56Event {
	w.t.Helper()
	rows, err := w.adminPool.Query(w.ctx, `
		SELECT seq, type, subject, writer, body FROM public.events
		WHERE org_id=$1 ORDER BY seq ASC`, s56Org)
	if err != nil {
		w.t.Fatalf("query events: %v", err)
	}
	defer rows.Close()
	var out []s56Event
	for rows.Next() {
		var ev s56Event
		var body []byte
		if err := rows.Scan(&ev.Seq, &ev.Type, &ev.Subject, &ev.Writer, &body); err != nil {
			w.t.Fatal(err)
		}
		var env struct {
			Payload map[string]any `json:"payload"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			w.t.Fatal(err)
		}
		ev.Payload = env.Payload
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		w.t.Fatal(err)
	}
	return out
}

func (w *s56World) waitEvents(desc string, pred func([]s56Event) bool) []s56Event {
	w.t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		evs := w.events()
		if pred(evs) {
			return evs
		}
		if time.Now().After(deadline) {
			var types []string
			for _, ev := range evs {
				types = append(types, ev.Type)
			}
			w.t.Fatalf("timed out waiting for %s; events=%v", desc, types)
		}
		<-ticker.C
	}
}

func (w *s56World) waitHeldSettle(minOpened int, seen map[string]bool) string {
	w.t.Helper()
	var newID string
	w.waitEvents("held decision settled", func(evs []s56Event) bool {
		opened := map[string]bool{}
		for _, ev := range evs {
			if ev.Type == facts.TypeDecisionOpened {
				opened[ev.Subject] = true
			}
		}
		if len(opened) < minOpened {
			return false
		}
		newID = ""
		for id := range opened {
			if !seen[id] {
				newID = id
			}
		}
		if newID == "" {
			return false
		}
		recorded, settled := false, false
		for _, ev := range evs {
			if ev.Subject != newID {
				continue
			}
			if ev.Type == facts.TypeDecisionRecorded && ev.Payload["passes"] == false {
				recorded = true
			}
			if ev.Type == facts.TypeSignerSettled && ev.Payload["conclusion"] == "failure" {
				settled = true
			}
		}
		return recorded && settled
	})
	seen[newID] = true
	return newID
}

func (w *s56World) signIn() string {
	w.t.Helper()
	resp, err := http.Post(w.baseURL+"/v1/auth/sign-in/begin", "application/json", nil)
	if err != nil {
		w.t.Fatal(err)
	}
	var begin apigen.SignInBeginResponse
	if err := json.NewDecoder(resp.Body).Decode(&begin); err != nil {
		resp.Body.Close()
		w.t.Fatalf("decode beginSignIn: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		w.t.Fatalf("beginSignIn status = %d", resp.StatusCode)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(begin.Options.Challenge)
	if err != nil {
		w.t.Fatal(err)
	}
	a, err := w.auth.GetAssertion(w.rpID, w.origin, challenge, webauthntest.Mutate{})
	if err != nil {
		w.t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	uh := b64(a.UserHandle)
	finishBody, err := json.Marshal(apigen.SignInFinishRequest{Assertion: apigen.WebAuthnAssertion{
		CredentialId: b64(a.CredentialID), AuthenticatorData: b64(a.AuthenticatorData),
		ClientDataJson: b64(a.ClientDataJSON), Signature: b64(a.Signature), UserHandle: &uh,
	}})
	if err != nil {
		w.t.Fatal(err)
	}
	resp, err = http.Post(w.baseURL+"/v1/auth/sign-in/finish", "application/json", bytes.NewReader(finishBody))
	if err != nil {
		w.t.Fatal(err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		w.t.Fatalf("finishSignIn status = %d body=%s", resp.StatusCode, buf.String())
	}
	token := ""
	for _, c := range resp.Cookies() {
		if c.Name == api.SessionCookieName {
			token = c.Value
		}
	}
	if token == "" {
		w.t.Fatal("finishSignIn did not set session cookie")
	}
	w.stack.AddRedactSecret(token)
	return token
}

func (w *s56World) doJSON(method, path string, body []byte, headers map[string]string, cookies []*http.Cookie) (*http.Response, []byte) {
	w.t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(w.ctx, method, w.baseURL+path, reader)
	if err != nil {
		w.t.Fatal(err)
	}
	if host := headers["Host"]; host != "" {
		req.Host = host
		delete(headers, "Host")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func (w *s56World) createRelease(decisionID string) (int, apigen.ReleaseRequest, []byte) {
	w.t.Helper()
	body, _ := json.Marshal(apigen.CreateReleaseRequestJSONBody{DecisionId: decisionID})
	resp, data := w.doJSON(http.MethodPost, "/v1/release-requests", body, map[string]string{
		"Content-Type": "application/json", "Authorization": "Bearer " + w.proposeToken,
	}, nil)
	var view apigen.ReleaseRequest
	if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(data, &view); err != nil {
			w.t.Fatalf("decode release request: %v body=%s", err, data)
		}
	}
	return resp.StatusCode, view, data
}

func (w *s56World) getRelease(requestID string) (int, apigen.ReleaseRequest, []byte) {
	w.t.Helper()
	resp, data := w.doJSON(http.MethodGet, "/v1/release-requests/"+requestID, nil, map[string]string{
		"Authorization": "Bearer " + w.readToken,
	}, nil)
	var view apigen.ReleaseRequest
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(data, &view); err != nil {
			w.t.Fatalf("decode release request: %v body=%s", err, data)
		}
	}
	return resp.StatusCode, view, data
}

func (w *s56World) approve(sessionToken, requestID, digestB64 string) (int, apigen.ReleaseRequest, []byte) {
	w.t.Helper()
	digest, err := base64.RawURLEncoding.DecodeString(digestB64)
	if err != nil {
		w.t.Fatal(err)
	}
	a, err := w.auth.GetAssertion(w.rpID, w.origin, digest, webauthntest.Mutate{})
	if err != nil {
		w.t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire := apigen.WebAuthnAssertion{
		CredentialId: b64(a.CredentialID), AuthenticatorData: b64(a.AuthenticatorData),
		ClientDataJson: b64(a.ClientDataJSON), Signature: b64(a.Signature),
	}
	if len(a.UserHandle) > 0 {
		uh := b64(a.UserHandle)
		wire.UserHandle = &uh
	}
	body, _ := json.Marshal(apigen.AssertionApprovalRequest{Assertion: wire})
	resp, data := w.doJSON(http.MethodPost, "/v1/release-requests/"+requestID+"/approve", body, map[string]string{
		"Content-Type": "application/json", "Origin": w.origin, "Host": w.hostHeader,
	}, []*http.Cookie{{Name: api.SessionCookieName, Value: sessionToken}})
	var view apigen.ReleaseRequest
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(data, &view); err != nil {
			w.t.Fatalf("decode approved release: %v body=%s", err, data)
		}
	}
	return resp.StatusCode, view, data
}

func (w *s56World) merge(pr int) (int, []byte) {
	w.t.Helper()
	return s56REST(w.t, w.ghAPIURL, w.userToken, http.MethodPut, fmt.Sprintf("/repos/%s/app/pulls/%d/merge", s56Org, pr),
		map[string]string{"merge_method": "merge"})
}

func (w *s56World) assertNoTokensInLogs() {
	w.t.Helper()
	for _, name := range []string{"serve.log", "worker.log", "signer.log"} {
		data, err := os.ReadFile(filepath.Join(w.sf.StackDir, "logs", name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			w.t.Fatal(err)
		}
		for label, tok := range map[string]string{
			"read token": w.readToken, "propose token": w.proposeToken, "user token": w.userToken,
		} {
			if strings.Contains(string(data), tok) {
				w.t.Errorf("%s contains %s", name, label)
			}
		}
		if strings.Contains(string(data), "mcs_") || strings.Contains(string(data), "mct_") {
			w.t.Errorf("%s contains token material", name)
		}
	}
}

func TestS_56_1_RealStackReleaseRequest(t *testing.T) {
	w := newS56World(t)
	w.openWorkflowPR("feature", "release request")
	seen := map[string]bool{}
	decisionID := w.waitHeldSettle(1, seen)
	status, view, data := w.createRelease(decisionID)
	if status != http.StatusCreated {
		t.Fatalf("create release status = %d body=%s, want 201", status, data)
	}
	if view.Action.Decision != decisionID || view.Action.Org != s56Org || view.Action.Repo != "app" ||
		view.Action.PolicyHash != w.policyHash || view.Action.Action != "release" {
		t.Errorf("release action = %+v", view.Action)
	}
	if view.Status != apigen.ReleaseRequestStatusOpen || view.ApproveUrl != "/release-requests/"+view.ReleaseRequestId ||
		len(view.Approvals) != 0 || view.Quorum.RequiredPeople != 1 || view.Quorum.ApprovedPeople != 0 {
		t.Errorf("release view = %+v", view)
	}
	if status, got, data := w.getRelease(view.ReleaseRequestId); status != http.StatusOK || got.ReleaseRequestId != view.ReleaseRequestId {
		t.Fatalf("get release status=%d body=%s", status, data)
	}
	sessionToken := w.signIn()
	status, approved, data := w.approve(sessionToken, view.ReleaseRequestId, view.Digest)
	if status != http.StatusOK {
		t.Fatalf("approve status = %d body=%s", status, data)
	}
	if approved.Status != apigen.ReleaseRequestStatusReleased || len(approved.Approvals) != 1 ||
		approved.Quorum != (apigen.QuorumState{RequiredPeople: 1, ApprovedPeople: 1, Satisfied: true}) {
		t.Errorf("approved view = %+v", approved)
	}
	evs := w.waitEvents("release events", func(evs []s56Event) bool {
		var reqEv, asserted, releaseEv bool
		for _, ev := range evs {
			if ev.Type == facts.TypeReleaseRequested && ev.Subject == view.ReleaseRequestId {
				reqEv = true
			}
			if ev.Type == facts.TypeCredentialAsserted && ev.Payload["purpose"] == "release" &&
				ev.Payload["action"] == decisionID && ev.Payload["nonce"] == view.Action.Nonce {
				asserted = true
			}
			if ev.Type == facts.TypeReleaseRecorded && ev.Subject == decisionID {
				releaseEv = true
			}
		}
		return reqEv && asserted && releaseEv
	})
	var releaseSeq int64
	for _, ev := range evs {
		if ev.Type == facts.TypeReleaseRecorded && ev.Subject == decisionID {
			releaseSeq = ev.Seq
		}
	}
	var combineJobs int
	if err := w.adminPool.QueryRow(w.ctx, `
		SELECT count(*) FROM public.river_job
		WHERE kind='decision.combine' AND args->>'org'=$1 AND args->>'decision_id'=$2`,
		s56Org, decisionID).Scan(&combineJobs); err != nil {
		t.Fatal(err)
	}
	if combineJobs < 1 {
		t.Errorf("decision.combine jobs = %d, want >= 1", combineJobs)
	}
	if releaseSeq == 0 {
		t.Error("release.recorded seq not found")
	}
	w.assertNoTokensInLogs()
	stackData, err := os.ReadFile(filepath.Join(w.sf.StackDir, "stack.json"))
	if err == nil {
		for _, tok := range []string{w.readToken, w.proposeToken, sessionToken} {
			if strings.Contains(string(stackData), tok) {
				t.Error("stack.json contains a token")
			}
		}
	}
}

func TestS_56_3_RealStackReleaseSettlesAndNewPushHolds(t *testing.T) {
	w := newS56World(t)
	pr1, head1 := w.openWorkflowPR("feature", "release settles")
	seen := map[string]bool{}
	decisionID := w.waitHeldSettle(1, seen)
	status, view, data := w.createRelease(decisionID)
	if status != http.StatusCreated {
		t.Fatalf("create release status = %d body=%s", status, data)
	}
	sessionToken := w.signIn()
	status, approved, data := w.approve(sessionToken, view.ReleaseRequestId, view.Digest)
	if status != http.StatusOK {
		t.Fatalf("approve status = %d body=%s", status, data)
	}
	if approved.Status != apigen.ReleaseRequestStatusReleased {
		t.Errorf("approved status = %q", approved.Status)
	}
	evs := w.waitEvents("released decision settled", func(evs []s56Event) bool {
		var recorded, settled bool
		for _, ev := range evs {
			if ev.Subject != decisionID {
				continue
			}
			if ev.Type == facts.TypeDecisionRecorded && ev.Payload["passes"] == true && ev.Payload["outcome"] == "held" {
				recorded = true
			}
			if ev.Type == facts.TypeSignerSettled && ev.Payload["conclusion"] == "success" && ev.Payload["passes"] == true {
				settled = true
			}
		}
		return recorded && settled
	})
	var recordedCount int
	for _, ev := range evs {
		if ev.Subject == decisionID && ev.Type == facts.TypeDecisionRecorded {
			recordedCount++
		}
	}
	if recordedCount != 2 {
		t.Errorf("decision.recorded events for decision = %d, want 2", recordedCount)
	}
	var totalSettle, trueSettle int
	if err := w.adminPool.QueryRow(w.ctx, `
		SELECT count(*), count(*) FILTER (WHERE args->>'passes'='true')
		FROM public.river_job WHERE kind='settle' AND args->>'decision_id'=$1`, decisionID).
		Scan(&totalSettle, &trueSettle); err != nil {
		t.Fatal(err)
	}
	if totalSettle != 2 || trueSettle != 1 {
		t.Errorf("settle jobs total=%d passes_true=%d, want 2 and 1", totalSettle, trueSettle)
	}
	// Check the success check run in ghfake's state for the released head.
	stateData, err := os.ReadFile(filepath.Join(w.sf.StackDir, "ghfake", "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ghState struct {
		CheckRuns map[string]struct {
			Name       string  `json:"name"`
			HeadSHA    string  `json:"head_sha"`
			Status     string  `json:"status"`
			Conclusion *string `json:"conclusion"`
			ExternalID *string `json:"external_id"`
			Output     *struct {
				Title string `json:"title"`
			} `json:"output"`
		} `json:"check_runs"`
	}
	if err := json.Unmarshal(stateData, &ghState); err != nil {
		t.Fatal(err)
	}
	foundReleased := false
	for _, r := range ghState.CheckRuns {
		if r.Conclusion != nil && *r.Conclusion == "neutral" {
			t.Error("check run posted neutral")
		}
		if r.Name == checkname.ContextFor("main") && r.HeadSHA == head1 && r.Status == "completed" &&
			r.Conclusion != nil && *r.Conclusion == "success" && r.Output != nil && strings.HasPrefix(r.Output.Title, "Released") &&
			r.ExternalID != nil && *r.ExternalID == decisionID {
			foundReleased = true
		}
	}
	if !foundReleased {
		t.Error("ghfake missing success Released check run")
	}
	status, data = w.merge(pr1)
	if status != http.StatusOK {
		t.Fatalf("merge after release status=%d body=%s, want 200", status, data)
	}

	// New workflow PR: fresh decision held, signer failure and merge refused.
	pr2, _ := w.openWorkflowPR("feature2", "new push holds")
	id2 := w.waitHeldSettle(2, seen)
	if id2 == decisionID {
		t.Fatalf("new PR reused decision id %s", id2)
	}
	if status, data := w.merge(pr2); status == http.StatusOK {
		t.Errorf("merge of held new PR succeeded: %s", data)
	}
	w.assertNoTokensInLogs()
}
