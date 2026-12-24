package httpapi_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_160_4_HTTPExplainHoldDetailAndStrictRunDoctor(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	signer := db.PoolAs(t, store.RoleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	policy, policyHash := seedHTTPPolicy(t, ctx, app, "acme")
	seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{GitHubLogin: "alice", GitHubID: 42})
	res := pathrule.Workflows().Evaluate(pathrule.Input{
		Entries:  []pathrule.Entry{{Status: "modified", Path: ".github/workflows/ci.yml"}},
		Complete: true,
	})
	output, err := jcs.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	decisionID, _ := seedHTTPPRContent(t, ctx, app, signer, httpContentOpts{
		Org: "acme", Repo: "app", PR: 1, Policy: policy, PolicyHash: policyHash,
		Output: output, Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
		Now: clock.Now,
	})
	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)

	countEvents := func() int {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme'`).Scan(&n); err != nil {
			t.Fatalf("count events: %v", err)
		}
		return n
	}
	before := countEvents()

	do := func(method, path, token string, body []byte) (*http.Response, []byte) {
		t.Helper()
		var r *strings.Reader
		if body != nil {
			r = strings.NewReader(string(body))
		} else {
			r = strings.NewReader("")
		}
		req, err := http.NewRequestWithContext(ctx, method, srv.URL+path, r)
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
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp, data
	}

	// Small explain matches the verified decision/policy facts.
	resp, data := do(http.MethodGet, "/v1/prs/acme/app/1/explain", readToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("explain status=%d body=%s", resp.StatusCode, data)
	}
	if ct, cc := resp.Header.Get("Content-Type"), resp.Header.Get("Cache-Control"); ct != "application/json" || cc != "no-store" {
		t.Errorf("explain headers = %q %q", ct, cc)
	}
	var small apigen.ExplainHold
	if err := json.Unmarshal(data, &small); err != nil {
		t.Fatal(err)
	}
	if small.Repo != "app" || small.Number != 1 || small.DecisionId != decisionID ||
		small.Outcome != apigen.ExplainHoldOutcomeHeld || !small.Held || small.Passes || !small.RequiresPerson {
		t.Errorf("explain small = %+v", small)
	}
	if len(small.Reasons) != 1 || small.Reasons[0].CheckId != "ci-workflow-edits" ||
		small.Reasons[0].Verdict != apigen.ExplainHoldReasonVerdictDeny || small.Reasons[0].Weight != 1 {
		t.Errorf("explain reasons = %+v", small.Reasons)
	}
	if !small.Release.Allowed || small.Release.RequiredApprovals != 1 ||
		small.Release.InitiatorRule != apigen.InitiatorsExcluded || small.Release.ApproveUrl != nil {
		t.Errorf("explain release = %+v", small.Release)
	}
	if small.Findings != nil || small.FindingsTruncated != nil {
		t.Errorf("small explain included detail fields: %+v", small)
	}

	// detail=true adds the verified path-rule findings.
	resp, data = do(http.MethodGet, "/v1/prs/ACME/app/1/explain?detail=true", readToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("explain detail status=%d body=%s", resp.StatusCode, data)
	}
	var detail apigen.ExplainHold
	if err := json.Unmarshal(data, &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Findings == nil || len(*detail.Findings) != 1 || detail.FindingsTruncated == nil || *detail.FindingsTruncated {
		t.Fatalf("explain detail findings = %v truncated=%v", detail.Findings, detail.FindingsTruncated)
	}
	f := (*detail.Findings)[0]
	if f.Check != pathrule.CheckName || f.Kind != pathrule.KindProtectedPath || f.Path != ".github/workflows/ci.yml" {
		t.Errorf("explain finding = %+v", f)
	}

	// Parameters and errors.
	checkProblem := func(t *testing.T, resp *http.Response, data []byte, status int, code apigen.ProblemCode) {
		t.Helper()
		if resp.StatusCode != status {
			t.Fatalf("status = %d body=%s, want %d", resp.StatusCode, data, status)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != code {
			t.Errorf("problem = %+v, want %s", p, code)
		}
	}
	resp, data = do(http.MethodGet, "/v1/prs/acme/app/1/explain?detail=maybe", readToken, nil)
	checkProblem(t, resp, data, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter)
	resp, data = do(http.MethodGet, "/v1/prs/acme/app/999/explain", readToken, nil)
	checkProblem(t, resp, data, http.StatusNotFound, apigen.ProblemCodeNotFound)
	resp, data = do(http.MethodGet, "/v1/prs/other/app/1/explain", readToken, nil)
	checkProblem(t, resp, data, http.StatusNotFound, apigen.ProblemCodeNotFound)
	resp, data = do(http.MethodGet, "/v1/prs/acme/app/0/explain", readToken, nil)
	checkProblem(t, resp, data, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter)
	resp, data = do(http.MethodGet, "/v1/prs/acme/app/1/explain", proposeToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("propose token explain status = %d, want 200", resp.StatusCode)
	}

	// runDoctor strict query validation and fail-closed missing deps.
	for _, path := range []string{
		"/v1/doctor?repo=other/app",
		"/v1/doctor?repo=bad",
		"/v1/doctor?branch=../main",
		"/v1/doctor?branch=main&branch=main",
		"/v1/doctor?repo=acme/app&repo=other/app",
		"/v1/doctor?unknown=1",
		"/v1/doctor?repo=",
		"/v1/doctor?branch=",
	} {
		resp, data = do(http.MethodGet, path, readToken, nil)
		checkProblem(t, resp, data, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter)
	}
	buildDoctorQuery := func(n int) string {
		parts := make([]string, 0, n)
		for i := 0; i < n; i++ {
			parts = append(parts, "branch=b"+strconv.Itoa(i))
		}
		return "/v1/doctor?" + strings.Join(parts, "&")
	}
	resp, data = do(http.MethodGet, buildDoctorQuery(api.MaxDoctorBranches+1), readToken, nil)
	checkProblem(t, resp, data, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter)
	// Exactly the cap is accepted by validation and fails closed on the
	// missing doctor dependencies below.
	resp, data = do(http.MethodGet, buildDoctorQuery(api.MaxDoctorBranches), readToken, nil)
	checkProblem(t, resp, data, http.StatusInternalServerError, apigen.ProblemCodeInternal)
	resp, data = do(http.MethodGet, "/v1/doctor?repo=acme/app&branch=main", readToken, nil)
	checkProblem(t, resp, data, http.StatusInternalServerError, apigen.ProblemCodeInternal)
	resp, data = do(http.MethodGet, "/v1/doctor", readToken, nil)
	checkProblem(t, resp, data, http.StatusInternalServerError, apigen.ProblemCodeInternal)

	// Neither token can approve, release, enroll, revoke or change settings.
	proposalID := "prp_" + strings.Repeat("a", 32)
	requestID := "rrq_" + strings.Repeat("b", 32)
	for _, tc := range []struct {
		method, path string
		token        string
	}{
		{http.MethodPost, "/v1/proposals/" + proposalID + "/approve", readToken},
		{http.MethodPost, "/v1/proposals/" + proposalID + "/approve", proposeToken},
		{http.MethodPost, "/v1/release-requests/" + requestID + "/approve", readToken},
		{http.MethodPost, "/v1/release-requests/" + requestID + "/approve", proposeToken},
		{http.MethodPost, "/v1/enroll/invites", readToken},
		{http.MethodPost, "/v1/enroll/invites", proposeToken},
		{http.MethodPost, "/v1/keys/AQID/revoke", readToken},
		{http.MethodPost, "/v1/keys/AQID/revoke", proposeToken},
		{http.MethodPost, "/v1/proposals", readToken},
		{http.MethodPost, "/v1/release-requests", readToken},
	} {
		resp, data = do(tc.method, tc.path, tc.token, []byte(`{}`))
		checkProblem(t, resp, data, http.StatusForbidden, apigen.ProblemCodeInsufficientScope)
	}
	if after := countEvents(); after != before {
		t.Errorf("explain/doctor/scoped-token requests appended events: %d -> %d", before, after)
	}

	// A tampered decision.recorded fact fails explain closed chain_invalid.
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `UPDATE public.events SET body = body || ' ' WHERE org_id='acme' AND type=$1 AND subject=$2`,
		facts.TypeDecisionRecorded, decisionID); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	resp, data = do(http.MethodGet, "/v1/prs/acme/app/1/explain", readToken, nil)
	checkProblem(t, resp, data, http.StatusInternalServerError, apigen.ProblemCodeChainInvalid)
}
