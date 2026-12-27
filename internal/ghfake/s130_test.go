package ghfake_test

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
)

const s130ManifestState = "state-abcdef0123456789"

func s130ManifestForm() map[string]any {
	return map[string]any{
		"name": "Merge Checkers",
		"url":  "http://127.0.0.1:43210",
		"hook_attributes": map[string]any{
			"url": "http://127.0.0.1:43210/webhooks/github", "active": true,
		},
		"redirect_url":             "http://127.0.0.1:5555/manifest/callback",
		"callback_urls":            []string{"http://127.0.0.1:43210/enroll/github/callback"},
		"public":                   false,
		"request_oauth_on_install": false,
		"default_permissions": map[string]string{
			"checks": "write", "pull_requests": "write", "contents": "read",
			"members": "read", "administration": "read", "organization_administration": "read",
			"organization_rulesets": "read",
		},
		"default_events": []string{"push", "pull_request", "pull_request_review", "check_run", "repository_ruleset"},
	}
}

func s130PostForm(t *testing.T, rawURL string, form url.Values) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, body
}

func s130ManifestCode(t *testing.T, env *ghfaketest.Env, manifest map[string]any, state string) (string, string) {
	t.Helper()
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	status, headers, body := s130PostForm(t, env.URL+"/organizations/acme/settings/apps/new?state="+url.QueryEscape(state), url.Values{"manifest": {string(data)}})
	if status != http.StatusFound {
		t.Fatalf("manifest POST status = %d, body=%s", status, body)
	}
	loc, err := url.Parse(headers.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Scheme != "http" || loc.Host != "127.0.0.1:5555" || loc.Path != "/manifest/callback" {
		t.Fatalf("manifest redirect = %s", loc)
	}
	if loc.Query().Get("state") != state {
		t.Fatalf("manifest redirect state = %q, want %q", loc.Query().Get("state"), state)
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("manifest redirect missing code: %s", loc)
	}
	return code, loc.String()
}

func TestS_127_5_GhfakeManifestRegistrationAndConversion(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")

	// Registration page: GET requires state, org must exist.
	res := doHTTP(t, "GET", env.URL+"/organizations/acme/settings/apps/new?state="+s130ManifestState, nil, nil)
	if res.Status != http.StatusOK || !strings.Contains(string(res.Body), `method="post"`) || !strings.Contains(string(res.Body), s130ManifestState) {
		t.Fatalf("manifest page = %d %s", res.Status, res.Body)
	}
	for header, want := range map[string]string{
		"Cache-Control":           "no-store",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
		"Content-Security-Policy": "default-src 'none'; form-action 'self' http://127.0.0.1:* http://localhost:* https://127.0.0.1:* https://localhost:*",
	} {
		if got := res.Header.Get(header); got != want {
			t.Errorf("manifest page %s = %q, want %q", header, got, want)
		}
	}
	if got := doHTTP(t, "GET", env.URL+"/organizations/acme/settings/apps/new", nil, nil).Status; got != http.StatusBadRequest {
		t.Errorf("manifest GET without state = %d, want 400", got)
	}
	if got := doHTTP(t, "GET", env.URL+"/organizations/missing/settings/apps/new?state="+s130ManifestState, nil, nil).Status; got != http.StatusNotFound {
		t.Errorf("manifest GET unknown org = %d, want 404", got)
	}

	// Invalid manifests are refused by the registration form.
	for name, mutate := range map[string]func(map[string]any){
		"public": func(m map[string]any) { m["public"] = true },
		"unknown-permission": func(m map[string]any) {
			m["default_permissions"].(map[string]string)["bogus_permission"] = "read"
		},
		"non-loopback-hook": func(m map[string]any) {
			m["hook_attributes"].(map[string]any)["url"] = "https://example.com/webhooks/github"
		},
		"extra-field": func(m map[string]any) { m["unexpected"] = true },
		"bad-event":   func(m map[string]any) { m["default_events"] = []string{"push", "bogus_event"} },
	} {
		m := s130ManifestForm()
		mutate(m)
		data, _ := json.Marshal(m)
		status, _, body := s130PostForm(t, env.URL+"/organizations/acme/settings/apps/new?state="+s130ManifestState, url.Values{"manifest": {string(data)}})
		if status != http.StatusUnprocessableEntity {
			t.Errorf("invalid manifest %s status = %d, want 422; body=%s", name, status, body)
		}
	}
	// The query state is authoritative; a supplied hidden state must be one
	// matching value, while forms without the hidden field remain valid.
	data, _ := json.Marshal(s130ManifestForm())
	for name, form := range map[string]url.Values{
		"mismatched hidden state": {"manifest": {string(data)}, "state": {"wrong-state"}},
		"empty hidden state":      {"manifest": {string(data)}, "state": {""}},
		"duplicate hidden state":  {"manifest": {string(data)}, "state": {s130ManifestState, s130ManifestState}},
	} {
		status, _, _ := s130PostForm(t, env.URL+"/organizations/acme/settings/apps/new?state="+s130ManifestState, form)
		if status != http.StatusBadRequest {
			t.Errorf("%s status = %d, want 400", name, status)
		}
	}
	if got := doHTTP(t, "GET", env.URL+"/organizations/acme/settings/apps/new?state="+s130ManifestState+"&state=other", nil, nil).Status; got != http.StatusBadRequest {
		t.Errorf("duplicate query state status = %d, want 400", got)
	}

	code, _ := s130ManifestCode(t, env, s130ManifestForm(), s130ManifestState)

	// Conversion is unauthenticated, creates the App once, and consumes the code.
	res = doAPI(t, env, "POST", "/app-manifests/"+url.PathEscape(code)+"/conversions", "", nil, nil)
	if res.Status != http.StatusCreated {
		t.Fatalf("conversion status = %d, body=%s", res.Status, res.Body)
	}
	var conv struct {
		ID            int64             `json:"id"`
		Slug          string            `json:"slug"`
		Name          string            `json:"name"`
		ClientID      string            `json:"client_id"`
		ClientSecret  string            `json:"client_secret"`
		WebhookSecret string            `json:"webhook_secret"`
		PEM           string            `json:"pem"`
		Permissions   map[string]string `json:"permissions"`
		Events        []string          `json:"events"`
	}
	decodeJSON(t, res.Body, &conv)
	if conv.ID <= 0 || conv.Slug == "" || conv.Name != "Merge Checkers" || conv.ClientID == "" || conv.ClientSecret == "" || conv.WebhookSecret == "" {
		t.Fatalf("conversion response = %+v", conv)
	}
	if conv.Permissions["checks"] != "write" || conv.Permissions["pull_requests"] != "write" ||
		conv.Permissions["contents"] != "read" || conv.Permissions["members"] != "read" ||
		conv.Permissions["administration"] != "read" || conv.Permissions["organization_administration"] != "read" ||
		conv.Permissions["organization_rulesets"] != "read" || conv.Permissions["metadata"] != "read" {
		t.Errorf("conversion permissions = %v", conv.Permissions)
	}
	if strings.Join(conv.Events, ",") != "push,pull_request,pull_request_review,check_run,repository_ruleset" {
		t.Errorf("conversion events = %v", conv.Events)
	}
	block, _ := pem.Decode([]byte(conv.PEM))
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		t.Fatalf("conversion PEM invalid")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil || key.N.BitLen() < 2048 {
		t.Fatalf("conversion private key invalid: %v", err)
	}

	// The manifest code is single use.
	res = doAPI(t, env, "POST", "/app-manifests/"+url.PathEscape(code)+"/conversions", "", nil, nil)
	if res.Status != http.StatusNotFound {
		t.Errorf("second conversion status = %d, want 404", res.Status)
	}

	// State and App state never persist private key or secrets.
	stateBytes, err := os.ReadFile(filepath.Join(env.Dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{conv.ClientSecret, conv.WebhookSecret, "BEGIN RSA PRIVATE KEY", conv.PEM} {
		if strings.Contains(string(stateBytes), secret) {
			t.Errorf("state.json persisted secret material (%d bytes)", len(secret))
		}
	}

	// GET /app with the new private key returns the manifest permissions/events.
	app, err := env.Fake.AppBySlug(conv.Slug)
	if err != nil {
		t.Fatal(err)
	}
	parsed := &ghfaketest.App{App: app, PrivateKey: key, Perms: conv.Permissions}
	jwt := ghfaketest.AppJWT(parsed, time.Now())
	res = doAPI(t, env, "GET", "/app", jwt, nil, nil)
	if res.Status != http.StatusOK {
		t.Fatalf("GET /app = %d %s", res.Status, res.Body)
	}
	var appResp struct {
		ID          int64             `json:"id"`
		Slug        string            `json:"slug"`
		Permissions map[string]string `json:"permissions"`
		Events      []string          `json:"events"`
	}
	decodeJSON(t, res.Body, &appResp)
	if appResp.ID != conv.ID || appResp.Slug != conv.Slug || appResp.Permissions["checks"] != "write" || len(appResp.Events) != 5 {
		t.Errorf("GET /app = %+v", appResp)
	}

	// Install page: GET form, POST creates an installation on the org, page shows it.
	res = doHTTP(t, "GET", env.URL+"/apps/"+conv.Slug+"/installations/new", nil, nil)
	if res.Status != http.StatusOK || !strings.Contains(string(res.Body), conv.Slug) {
		t.Fatalf("install page = %d %s", res.Status, res.Body)
	}
	status, headers, body := s130PostForm(t, env.URL+"/apps/"+conv.Slug+"/installations/new", url.Values{"account": {"acme"}})
	if status != http.StatusFound || !strings.HasPrefix(headers.Get("Location"), "/settings/installations/") {
		t.Fatalf("install POST = %d location=%q body=%s", status, headers.Get("Location"), body)
	}
	res = doHTTP(t, "GET", env.URL+headers.Get("Location"), nil, nil)
	if res.Status != http.StatusOK || !strings.Contains(string(res.Body), "acme") {
		t.Errorf("installation page = %d %s", res.Status, res.Body)
	}
	res = doAPI(t, env, "GET", "/orgs/acme/installation", jwt, nil, nil)
	if res.Status != http.StatusOK || !strings.Contains(string(res.Body), `"account"`) || !strings.Contains(string(res.Body), `"events"`) {
		t.Fatalf("GET org installation = %d %s", res.Status, res.Body)
	}
	var instResp struct {
		ID          int64             `json:"id"`
		AppID       int64             `json:"app_id"`
		Permissions map[string]string `json:"permissions"`
		Events      []string          `json:"events"`
		Selection   string            `json:"repository_selection"`
	}
	decodeJSON(t, res.Body, &instResp)
	if instResp.AppID != conv.ID || instResp.Selection != "all" || instResp.Permissions["checks"] != "write" || len(instResp.Events) != 5 {
		t.Errorf("installation response = %+v", instResp)
	}
	if got := doHTTP(t, "GET", env.URL+"/apps/unknown-app/installations/new", nil, nil).Status; got != http.StatusNotFound {
		t.Errorf("unknown app install page = %d, want 404", got)
	}
	if got := doAPI(t, env, "POST", "/app-manifests/unknown-code/conversions", "", nil, nil).Status; got != http.StatusNotFound {
		t.Errorf("unknown code conversion = %d, want 404", got)
	}
}

func TestS_127_7_GhfakeManifestCodeExpiry(t *testing.T) {
	clock := newTestClock(time.Now())
	env := startEnvAt(t, clock)
	env.CreateOrg(t, "acme")

	code, _ := s130ManifestCode(t, env, s130ManifestForm(), s130ManifestState)
	clock.Advance(11 * time.Minute)
	res := doAPI(t, env, "POST", "/app-manifests/"+url.PathEscape(code)+"/conversions", "", nil, nil)
	if res.Status != http.StatusNotFound {
		t.Errorf("expired manifest code conversion = %d, want 404; body=%s", res.Status, res.Body)
	}
	// The expired code did not create an App.
	res = doAPI(t, env, "GET", "/app-manifests/"+url.PathEscape(code)+"/conversions", "", nil, nil)
	if res.Status != http.StatusNotFound {
		t.Errorf("GET conversion = %d, want 404", res.Status)
	}
	var state struct {
		Apps map[string]json.RawMessage `json:"apps"`
	}
	stateBytes, err := os.ReadFile(filepath.Join(env.Dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(stateBytes, &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Apps) != 0 {
		t.Errorf("expired code created an App: %s", stateBytes)
	}
}
