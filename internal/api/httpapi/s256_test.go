package httpapi_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

// S-256 over HTTP: the wire shape of title, passes, needs_release and viewer.
func TestS_256_HTTPListAndViewer(t *testing.T) {
	const title = `<b>Edit</b> "CI" & more`
	e := newS56Env(t, s56Options{decision: httpDecisionOpts{Title: title}})
	get := func(path string, cookies []*http.Cookie) map[string]any {
		t.Helper()
		opts := reqOpts{method: http.MethodGet, path: path, cookies: cookies, host: httpRPID}
		if cookies == nil {
			opts.headers = map[string]string{"Authorization": "Bearer " + e.readToken}
		}
		resp, data := doReq(t, e.ctx, e.baseURL, opts)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, resp.StatusCode, data)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("GET %s Cache-Control = %q, want no-store", path, cc)
		}
		var out map[string]any
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	cookie := e.signIn(e.world)
	const explain = "/v1/prs/acme/app/1/explain"
	for _, path := range []string{"/v1/prs", "/v1/prs?status=needs_release", "/v1/prs?status=held"} {
		items, _ := get(path, nil)["items"].([]any)
		if len(items) != 1 {
			t.Fatalf("%s items = %v, want one", path, items)
		}
		item := items[0].(map[string]any)
		if item["title"] != title || item["passes"] != false {
			t.Errorf("%s item title=%v passes=%v", path, item["title"], item["passes"])
		}
	}
	if got := get(explain, cookie)["viewer"]; got != "can_sign" {
		t.Errorf("session viewer = %v, want can_sign", got)
	}
	if got, ok := get(explain, nil)["viewer"]; ok {
		t.Errorf("bearer explainHold has viewer %v, want no such key", got)
	}

	// Once released, a session sees the released view and no viewer key.
	view := e.createOpenRelease(t)
	resp, data := e.approveReq(t, cookie, view.ReleaseRequestId, s56DigestBody(t, e.world, view.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve = %d %s", resp.StatusCode, data)
	}
	out := get(explain, cookie)
	if _, ok := out["viewer"]; ok || out["passes"] != true || !strings.HasPrefix(out["summary"].(string), "Released:") {
		t.Errorf("released explainHold = %v", out)
	}

	// A tampered title blob is a problem+json chain_invalid, not a null title.
	if _, err := e.adminPool.Exec(e.ctx, `ALTER TABLE public.blobs DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.adminPool.Exec(e.ctx, `UPDATE public.blobs SET data=decode(repeat('78', octet_length(data)), 'hex') WHERE org_id='acme'`); err != nil {
		t.Fatal(err)
	}
	resp, data = doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodGet, path: "/v1/prs", headers: map[string]string{"Authorization": "Bearer " + e.readToken},
	})
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("tampered list = %d %s, want 500", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeChainInvalid {
		t.Errorf("tampered list problem = %+v, want chain_invalid", p)
	}
}
