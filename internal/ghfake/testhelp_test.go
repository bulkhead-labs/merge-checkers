package ghfake_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"golang.org/x/oauth2"
)

type recordedResponse struct {
	Method      string
	Path        string
	OperationID string
	Pattern     string
	StatusCode  int
	ContentType string
	Body        []byte
}

type responseRecorder struct {
	mu      sync.Mutex
	records []recordedResponse
}

func (rr *responseRecorder) add(rec recordedResponse) {
	rr.mu.Lock()
	defer rr.mu.Unlock()
	rr.records = append(rr.records, rec)
}

func (rr *responseRecorder) snapshot() []recordedResponse {
	rr.mu.Lock()
	defer rr.mu.Unlock()
	out := make([]recordedResponse, len(rr.records))
	copy(out, rr.records)
	return out
}

var apiRecorder = &responseRecorder{}

func recordingWrapper(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		for k, vals := range rec.Header() {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(rec.Code)
		body := rec.Body.Bytes()
		_, _ = w.Write(body)
		if strings.HasPrefix(r.URL.Path, "/api/v3") {
			apiPath := strings.TrimPrefix(r.URL.Path, "/api/v3")
			if apiPath == "" {
				apiPath = "/"
			}
			op, pattern, _ := ghfake.MatchRouteForTest(r.Method, apiPath)
			apiRecorder.add(recordedResponse{
				Method:      r.Method,
				Path:        r.URL.Path,
				OperationID: op,
				Pattern:     pattern,
				StatusCode:  rec.Code,
				ContentType: rec.Header().Get("Content-Type"),
				Body:        append([]byte(nil), body...),
			})
		}
	})
}

func startEnv(t *testing.T) *ghfaketest.Env {
	t.Helper()
	return ghfaketest.StartWithHandler(t, ghfake.Config{}, recordingWrapper)
}

func startEnvConfig(t *testing.T, cfg ghfake.Config) *ghfaketest.Env {
	t.Helper()
	return ghfaketest.StartWithHandler(t, cfg, recordingWrapper)
}

var testNow = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

// testClock is a goroutine-safe clock for tests that advance time while the
// fake HTTP server is handling requests.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(t time.Time) *testClock {
	return &testClock{now: t}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func startEnvAt(t *testing.T, clock *testClock) *ghfaketest.Env {
	t.Helper()
	return startEnvConfig(t, ghfake.Config{Now: clock.Now})
}

type httpResult struct {
	Status int
	Header http.Header
	Body   []byte
}

func doHTTP(t *testing.T, method, url string, headers map[string]string, body []byte) httpResult {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return httpResult{Status: resp.StatusCode, Header: resp.Header, Body: data}
}

func doAPI(t *testing.T, env *ghfaketest.Env, method, apiPath, token string, headers map[string]string, body any) httpResult {
	t.Helper()
	h := map[string]string{}
	for k, v := range headers {
		h[k] = v
	}
	if token != "" {
		h["Authorization"] = "Bearer " + token
	}
	var raw []byte
	if body != nil {
		switch b := body.(type) {
		case []byte:
			raw = b
		case string:
			raw = []byte(b)
		default:
			var err error
			raw, err = json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			if _, ok := h["Content-Type"]; !ok {
				h["Content-Type"] = "application/json"
			}
		}
	}
	return doHTTP(t, method, env.APIURL+strings.TrimPrefix(apiPath, "/"), h, raw)
}

func mustStatus(t *testing.T, res httpResult, want int) {
	t.Helper()
	if res.Status != want {
		t.Fatalf("status = %d, want %d; body: %s", res.Status, want, res.Body)
	}
}

func decodeJSON(t *testing.T, data []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("decode JSON: %v; body: %s", err, data)
	}
}

// oauthSignInAndToken runs the full ghfake OAuth flow for login and returns
// the resulting ghu_ token.
func oauthSignInAndToken(t *testing.T, env *ghfaketest.Env, clientID, clientSecret, redirectURI, login string) string {
	t.Helper()
	verifier := oauth2.GenerateVerifier()
	cfg := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  redirectURI,
		Endpoint:     env.OAuthEndpoint(),
	}
	authURL := cfg.AuthCodeURL("state", oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("login", login))
	callback := env.OAuthSignIn(t, authURL, login)
	code := callback.Query().Get("code")
	if code == "" {
		t.Fatalf("OAuth callback has no code: %s", callback)
	}
	tok, err := cfg.Exchange(context.Background(), code, oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatalf("OAuth exchange: %v", err)
	}
	if tok.AccessToken == "" {
		t.Fatal("OAuth exchange returned empty access token")
	}
	return tok.AccessToken
}

func setupRepoWithMainCommit(t *testing.T, env *ghfaketest.Env, org, repo, user string) string {
	t.Helper()
	env.CreateOrg(t, org)
	env.User(t, user)
	env.SetOrgRole(t, user, org, "owner")
	env.CreateRepo(t, org, repo, true)
	return env.Push(t, user, org, repo, "main", map[string]any{
		"README.md": "hello\nworld\n",
	}, "initial commit")
}
