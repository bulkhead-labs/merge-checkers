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
	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_59_1_HTTPGetPRContentVerifiedAccessAndFailures(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	signer := db.PoolAs(t, store.RoleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	policy, policyHash := seedHTTPPolicy(t, ctx, app, "acme")
	world := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{
		GitHubLogin: "alice", GitHubID: 42, CounterStep: 1, UsableAfter: 4102444800,
	})
	hostileTitle := `<script>alert("title")</script>`
	hostileBody := `<img src=x onerror=alert(1)>`
	diffText := "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n+run: evil\n"
	res := pathrule.Workflows().Evaluate(pathrule.Input{
		Entries:  []pathrule.Entry{{Status: "modified", Path: ".github/workflows/ci.yml"}},
		Complete: true,
	})
	output, err := jcs.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	decisionID, manifest := seedHTTPPRContent(t, ctx, app, signer, httpContentOpts{
		Org: "acme", Repo: "app", PR: 1,
		Title: hostileTitle, Body: hostileBody,
		DiffData: []byte(diffText), Output: output,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
		Policy: policy, PolicyHash: policyHash,
	})
	if decisionID == "" || manifest.Repo != "app" {
		t.Fatalf("seed content fixture = %q %+v", decisionID, manifest)
	}
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now})
	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	revokedToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	if err := apitest.RevokeToken(ctx, app, "acme", revokedToken); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	sessionToken, _, _ := httpSignIn(t, ctx, srv.URL, world)

	for _, tc := range []struct {
		name string
		opts reqOpts
	}{
		{"read bearer", reqOpts{method: http.MethodGet, path: "/v1/prs/ACME/app/1/content", headers: map[string]string{"Authorization": "Bearer " + readToken}}},
		{"propose bearer", reqOpts{method: http.MethodGet, path: "/v1/prs/acme/app/1/content", headers: map[string]string{"Authorization": "Bearer " + proposeToken}}},
		{"session", reqOpts{method: http.MethodGet, path: "/v1/prs/acme/app/1/content", cookies: []*http.Cookie{sessionCookieReq(sessionToken)}}},
	} {
		resp, data := doReq(t, ctx, srv.URL, tc.opts)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d body=%s, want 200", tc.name, resp.StatusCode, data)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("%s Content-Type = %q", tc.name, ct)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s Cache-Control = %q", tc.name, cc)
		}
		var content apigen.PRContent
		if err := json.Unmarshal(data, &content); err != nil {
			t.Fatalf("%s decode: %v", tc.name, err)
		}
		if content.Owner != "acme" || content.Repo != "app" || content.Number != 1 ||
			content.InputHash == "" || content.Title != hostileTitle || content.Body != hostileBody ||
			content.Diff.State != apigen.Ok || content.Diff.Text != diffText || content.Diff.Truncated {
			t.Errorf("%s content = %+v", tc.name, content)
		}
		if len(content.Runs) != 1 || content.Runs[0].Check != pathrule.CheckName ||
			content.Runs[0].RunId == "" || content.Runs[0].Output != string(output) ||
			len(content.Runs[0].Findings) != 1 {
			t.Errorf("%s runs = %+v", tc.name, content.Runs)
		}
		f := content.Runs[0].Findings[0]
		if f.Check != pathrule.CheckName || f.Kind != pathrule.KindProtectedPath ||
			f.Side != pathrule.SideNew || f.Status != "modified" ||
			f.Path != ".github/workflows/ci.yml" || f.Protected != ".github/workflows" || f.Line != 0 {
			t.Errorf("%s finding = %+v", tc.name, f)
		}
	}

	// Missing, revoked, both credentials and malformed parameters.
	checkProblem := func(t *testing.T, resp *http.Response, data []byte, status int, code apigen.ProblemCode) {
		t.Helper()
		if resp.StatusCode != status {
			t.Fatalf("status = %d body=%s, want %d", resp.StatusCode, data, status)
		}
		p := decodeProblemBody(t, resp, data)
		if p.Code != code {
			t.Errorf("problem = %+v, want code %s", p, code)
		}
	}
	resp, data := doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/prs/acme/app/1/content"})
	checkProblem(t, resp, data, http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/prs/acme/app/1/content", headers: map[string]string{"Authorization": "Bearer " + revokedToken}})
	checkProblem(t, resp, data, http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodGet, path: "/v1/prs/acme/app/1/content",
		cookies: []*http.Cookie{sessionCookieReq(sessionToken)},
		headers: map[string]string{"Authorization": "Bearer " + readToken},
	})
	checkProblem(t, resp, data, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter)
	for _, tc := range []struct {
		path string
		code apigen.ProblemCode
	}{
		{"/v1/prs/other/app/1/content", apigen.ProblemCodeNotFound},
		{"/v1/prs/acme/app/999/content", apigen.ProblemCodeNotFound},
		{"/v1/prs/acme/app/0/content", apigen.ProblemCodeInvalidParameter},
		{"/v1/prs/bad_owner/app/1/content", apigen.ProblemCodeInvalidParameter},
	} {
		resp, data := doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: tc.path, headers: map[string]string{"Authorization": "Bearer " + readToken}})
		if resp.StatusCode == http.StatusNotFound {
			checkProblem(t, resp, data, http.StatusNotFound, tc.code)
		} else {
			checkProblem(t, resp, data, http.StatusBadRequest, tc.code)
		}
	}

	// A snapshot without pr.input is 404 not_found.
	appendHTTPApp(t, ctx, app, "acme", events.Draft{
		Type: facts.TypePRSnapshot, Actor: "ingest", Subject: "app#5",
		Payload: facts.PRSnapshot{
			Repo: "app", PR: 5, Head: strings.Repeat("a", 40), Base: strings.Repeat("b", 40),
			Entries: []facts.SnapshotEntry{{Status: "modified", Path: "docs/readme.md"}},
			Links:   []facts.SnapshotLink{}, Complete: true,
			Initiators: []int64{101}, InitiatorsComplete: true,
			BaseRef: "main",
		},
	})
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/prs/acme/app/5/content", headers: map[string]string{"Authorization": "Bearer " + readToken}})
	checkProblem(t, resp, data, http.StatusNotFound, apigen.ProblemCodeNotFound)

	// Tampered manifest blob fails closed with 500 chain_invalid.
	if _, err := admin.Exec(ctx, `ALTER TABLE public.blobs DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	var oldManifest []byte
	if err := admin.QueryRow(ctx, `SELECT data FROM public.blobs WHERE org_id = 'acme' AND digest = $1`,
		mustHTTPDigest(t, contentInputHash(t, ctx, srv.URL, readToken))).Scan(&oldManifest); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `UPDATE public.blobs SET data = $1 WHERE org_id = 'acme' AND digest = $2`,
		[]byte(strings.Repeat("x", len(oldManifest))), mustHTTPDigest(t, contentInputHash(t, ctx, srv.URL, readToken))); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `ALTER TABLE public.blobs ENABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/prs/acme/app/1/content", headers: map[string]string{"Authorization": "Bearer " + readToken}})
	checkProblem(t, resp, data, http.StatusInternalServerError, apigen.ProblemCodeChainInvalid)
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("tampered Cache-Control = %q, want no-store", cc)
	}
}

func contentInputHash(t *testing.T, ctx context.Context, baseURL, token string) string {
	t.Helper()
	resp, data := doReq(t, ctx, baseURL, reqOpts{method: http.MethodGet, path: "/v1/prs/acme/app/1/content", headers: map[string]string{"Authorization": "Bearer " + token}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("content status = %d body=%s", resp.StatusCode, data)
	}
	var content apigen.PRContent
	if err := json.Unmarshal(data, &content); err != nil {
		t.Fatal(err)
	}
	return content.InputHash
}

func mustHTTPDigest(t *testing.T, hexDigest string) []byte {
	t.Helper()
	d, err := blob.ParseDigest(hexDigest)
	if err != nil {
		t.Fatal(err)
	}
	return d[:]
}
