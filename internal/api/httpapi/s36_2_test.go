package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func doJSONGet(t *testing.T, baseURL, path, token, accept string) *http.Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return resp
}

func TestS_36_2_ReadEndpointsHTTP(t *testing.T) {
	db := pgtest.NewDB(t)
	app := db.PoolAs(t, store.RoleApp)
	signer := db.PoolAs(t, store.RoleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	policy, policyHash := seedHTTPPolicy(t, ctx, app, "acme")
	reasons := []engine.Reason{
		{Code: "deny_threshold"},
		{Code: "check_error", Subject: "ci-workflow-edits", Run: "run-reason"},
	}
	decisionID := seedHTTPDecision(t, ctx, app, signer, httpDecisionOpts{
		Org: "acme", Repo: "app", PR: 1,
		Policy: policy, PolicyHash: policyHash,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
		Recorded: true, Settle: true, Conclusion: "failure", CheckRunID: 999, Reasons: reasons,
	})
	token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
	})

	// GET /v1/prs
	resp := doJSONGet(t, srv.URL, "/v1/prs", token, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/prs status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("GET /v1/prs Content-Type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("GET /v1/prs Cache-Control = %q", cc)
	}
	var list apigen.PRList
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatalf("decode PRList: %v", err)
	}
	resp.Body.Close()
	if len(list.Items) != 1 || list.NextCursor != nil {
		t.Fatalf("PRList = %+v", list)
	}
	item := list.Items[0]
	if item.Owner != "acme" || item.Repo != "app" || item.Number != 1 ||
		item.Decision.DecisionId != decisionID || item.Decision.Status != apigen.DecisionSummaryStatusHeld ||
		item.Decision.Class != apigen.DecisionSummaryClassOrdinary || item.Decision.RecordedSeq == nil ||
		len(item.Decision.Verdicts) != 1 || item.Decision.Verdicts[0].Check != "ci-workflow-edits" ||
		item.Decision.Verdicts[0].Kind != apigen.VerdictSummaryKindDeny {
		t.Errorf("PRSummary = %+v", item)
	}

	// Parameter and cursor errors are problem+json.
	for _, tc := range []struct {
		path string
		code apigen.ProblemCode
	}{
		{"/v1/prs?limit=0", apigen.ProblemCodeInvalidParameter},
		{"/v1/prs?limit=101", apigen.ProblemCodeInvalidParameter},
		{"/v1/prs?limit=abc", apigen.ProblemCodeInvalidParameter},
		{"/v1/prs?status=nope", apigen.ProblemCodeInvalidParameter},
		{"/v1/prs?repo=bad%2Frepo", apigen.ProblemCodeInvalidParameter},
		{"/v1/prs?cursor=!!!", apigen.ProblemCodeInvalidCursor},
		{"/v1/prs/acme/app/abc", apigen.ProblemCodeInvalidParameter},
		{"/v1/prs/acme/app/0", apigen.ProblemCodeInvalidParameter},
		{"/v1/prs/bad_owner/app/1", apigen.ProblemCodeInvalidParameter},
		{"/v1/prs/acme/app/999", apigen.ProblemCodeNotFound},
		{"/v1/prs/other/app/1", apigen.ProblemCodeNotFound},
		{"/v1/decisions/nothex", apigen.ProblemCodeInvalidParameter},
		{"/v1/decisions/" + strings.Repeat("0", 64), apigen.ProblemCodeNotFound},
	} {
		resp := doJSONGet(t, srv.URL, tc.path, token, "")
		checkProblem(t, resp, problemStatus(tc.code), tc.code)
	}

	// GET /v1/prs/{owner}/{repo}/{number}
	resp = doJSONGet(t, srv.URL, "/v1/prs/ACME/APP/1", token, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET detail status = %d", resp.StatusCode)
	}
	var detail apigen.PRDetail
	if err := json.NewDecoder(resp.Body).Decode(&detail); err != nil {
		t.Fatalf("decode PRDetail: %v", err)
	}
	resp.Body.Close()
	if detail.Owner != "acme" || detail.Repo != "app" || detail.Number != 1 || !detail.Current ||
		detail.Snapshot == nil || detail.Input == nil || detail.Decision == nil || len(detail.History) != 1 || detail.HistoryTruncated {
		t.Errorf("PRDetail = %+v", detail)
	}
	if detail.Decision.DecisionId != decisionID || detail.Decision.Passes == nil || *detail.Decision.Passes ||
		detail.Decision.Reasons == nil || len(*detail.Decision.Reasons) != 2 ||
		detail.Decision.Settlement == nil || detail.Decision.Settlement.Conclusion != apigen.Failure ||
		detail.Decision.Settlement.CheckRunId != 999 {
		t.Errorf("PRDetail decision = %+v", detail.Decision)
	}
	if len(detail.Decision.Verdicts) != 1 || detail.Decision.Verdicts[0].Run == nil ||
		detail.Decision.Verdicts[0].Run.Provider != "test-provider" ||
		detail.Decision.Verdicts[0].Run.Outcome != apigen.DecisionRunOutcomeDeny {
		t.Errorf("PRDetail verdicts = %+v", detail.Decision.Verdicts)
	}

	// GET /v1/decisions/{id}
	resp = doJSONGet(t, srv.URL, "/v1/decisions/"+decisionID, token, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET decision status = %d", resp.StatusCode)
	}
	var decision apigen.Decision
	if err := json.NewDecoder(resp.Body).Decode(&decision); err != nil {
		t.Fatalf("decode Decision: %v", err)
	}
	resp.Body.Close()
	if decision.DecisionId != decisionID || decision.Status != apigen.DecisionStatusHeld ||
		decision.Settlement == nil || decision.Settlement.CheckRunId != 999 ||
		decision.Reasons == nil || len(*decision.Reasons) != 2 {
		t.Errorf("Decision = %+v", decision)
	}
}

func problemStatus(code apigen.ProblemCode) int {
	switch code {
	case apigen.ProblemCodeUnauthenticated:
		return http.StatusUnauthorized
	case apigen.ProblemCodeInsufficientScope:
		return http.StatusForbidden
	case apigen.ProblemCodeInvalidParameter, apigen.ProblemCodeInvalidCursor:
		return http.StatusBadRequest
	case apigen.ProblemCodeNotFound:
		return http.StatusNotFound
	case apigen.ProblemCodeMethodNotAllowed:
		return http.StatusMethodNotAllowed
	case apigen.ProblemCodeNotAcceptable:
		return http.StatusNotAcceptable
	case apigen.ProblemCodeTooManyStreams:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

func TestS_36_2_ChainInvalidIs500Problem(t *testing.T) {
	t.Run("PR snapshot", func(t *testing.T) {
		db := pgtest.NewDB(t)
		admin := db.Pool(t)
		app := db.PoolAs(t, store.RoleApp)
		signer := db.PoolAs(t, store.RoleSigner)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		policy, policyHash := seedHTTPPolicy(t, ctx, app, "acme")
		seedHTTPDecision(t, ctx, app, signer, httpDecisionOpts{
			Org: "acme", Repo: "app", PR: 1, Policy: policy, PolicyHash: policyHash,
			Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny, Recorded: true, Settle: true,
		})
		token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
		srv := apitest.NewServer(t, app, httpapi.Options{})
		if _, err := admin.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, `
			UPDATE public.events SET body = body || ' '
			WHERE org_id='acme' AND type=$1 AND subject=$2`, facts.TypePRSnapshot, "app#1"); err != nil {
			t.Fatal(err)
		}
		resp := doJSONGet(t, srv.URL, "/v1/prs/acme/app/1", token, "")
		checkProblem(t, resp, http.StatusInternalServerError, apigen.ProblemCodeChainInvalid)
	})
	t.Run("decision recorded", func(t *testing.T) {
		db := pgtest.NewDB(t)
		admin := db.Pool(t)
		app := db.PoolAs(t, store.RoleApp)
		signer := db.PoolAs(t, store.RoleSigner)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		policy, policyHash := seedHTTPPolicy(t, ctx, app, "acme")
		decisionID := seedHTTPDecision(t, ctx, app, signer, httpDecisionOpts{
			Org: "acme", Repo: "app", PR: 1, Policy: policy, PolicyHash: policyHash,
			Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny, Recorded: true, Settle: true,
		})
		token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
		srv := apitest.NewServer(t, app, httpapi.Options{})
		if _, err := admin.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, `
			UPDATE public.events SET body = body || ' '
			WHERE org_id='acme' AND type=$1 AND subject=$2`, facts.TypeDecisionRecorded, decisionID); err != nil {
			t.Fatal(err)
		}
		resp := doJSONGet(t, srv.URL, "/v1/decisions/"+decisionID, token, "")
		checkProblem(t, resp, http.StatusInternalServerError, apigen.ProblemCodeChainInvalid)
	})
}
