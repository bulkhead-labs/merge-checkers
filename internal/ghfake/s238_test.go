package ghfake_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
	"golang.org/x/oauth2"
)

func s238ResponseStatus(resp *github.Response, err error) int {
	if resp != nil {
		return resp.StatusCode
	}
	if err == nil {
		return 0
	}
	return -1
}

func s238CheckRunBody(name, sha, status, conclusion string) map[string]any {
	body := map[string]any{"name": name, "head_sha": sha, "status": status}
	if conclusion != "" {
		body["conclusion"] = conclusion
	}
	return body
}

func TestS_238_1_UserLoginThroughGateAppCanPostCheckRun(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.User(t, "bob")
	env.User(t, "carol")
	env.CreateRepo(t, "acme", "r1", true)
	env.SetRepoRole(t, "bob", "acme", "r1", "write")
	env.SetRepoRole(t, "carol", "acme", "r1", "read")
	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	featureSHA := env.Push(t, "bob", "acme", "r1", "feature", map[string]any{"README.md": "feature\n"}, "feature")

	gate := env.NewApp(t, ghfaketest.DesignPermissions())
	env.InstallApp(t, gate, "acme", nil, nil)
	const cb = "http://127.0.0.1:1/oauth/callback"
	clientID, secret := env.EnableOAuth(t, gate, []string{cb})
	gateID := gate.ID
	env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{},
		requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &gateID}}, false, nil)))
	prNumber := env.CreatePR(t, "bob", "acme", "r1", "feature", "", "feature", "main")
	owner := env.Client(t, env.Token(t, "alice"))

	// A held PR cannot merge before any passing check exists.
	if _, status, err := mergePR(owner, "acme", "r1", prNumber, nil); status != http.StatusMethodNotAllowed || err == nil {
		t.Fatalf("merge before check: status=%d err=%v, want 405", status, err)
	}

	// The attack the fake must model: a writer's user login through the gate
	// App can post the gate's passing check because the App has checks:write,
	// the writer has access, and the App is installed on the repo.
	bobToken := oauthSignInAndToken(t, env, clientID, secret, cb, "bob")
	run, resp, err := env.Client(t, bobToken).Checks.CreateCheckRun(context.Background(), "acme", "r1", github.CreateCheckRunOptions{
		Name:       "merge-checkers",
		HeadSHA:    featureSHA,
		Status:     github.String("completed"),
		Conclusion: github.String("success"),
	})
	if err != nil || s238ResponseStatus(resp, err) != http.StatusCreated {
		t.Fatalf("writer login check run: status=%d err=%v, want 201", s238ResponseStatus(resp, err), err)
	}
	if run.GetApp().GetID() != gateID {
		t.Errorf("check run belongs to app %d, want gate app %d", run.GetApp().GetID(), gateID)
	}
	if run.GetConclusion() != "success" || run.GetStatus() != "completed" {
		t.Errorf("check run conclusion=%q status=%q, want success/completed", run.GetConclusion(), run.GetStatus())
	}

	// The check is visible through the App-pinned check-run listing and belongs
	// to the gate App.
	listRes := doAPI(t, env, "GET", "/repos/acme/r1/commits/"+featureSHA+"/check-runs", bobToken, nil, nil)
	mustStatus(t, listRes, http.StatusOK)
	var listed struct {
		TotalCount int `json:"total_count"`
		CheckRuns  []struct {
			ID  int64 `json:"id"`
			App struct {
				ID int64 `json:"id"`
			} `json:"app"`
		} `json:"check_runs"`
	}
	decodeJSON(t, listRes.Body, &listed)
	if listed.TotalCount != 1 || len(listed.CheckRuns) != 1 || listed.CheckRuns[0].ID != run.GetID() || listed.CheckRuns[0].App.ID != gateID {
		t.Errorf("listed check runs = %+v, want one run %d belonging to app %d", listed, run.GetID(), gateID)
	}

	// The writer's App login can also update a check run it created, and the
	// run still belongs to the gate App.
	queued, resp, err := env.Client(t, bobToken).Checks.CreateCheckRun(context.Background(), "acme", "r1", github.CreateCheckRunOptions{
		Name: "merge-checkers-update", HeadSHA: featureSHA, Status: github.String("queued"),
	})
	if err != nil || s238ResponseStatus(resp, err) != http.StatusCreated || queued.GetApp().GetID() != gateID {
		t.Fatalf("writer login queued check run: status=%d err=%v app=%d, want 201/gate", s238ResponseStatus(resp, err), err, queued.GetApp().GetID())
	}
	patchRes := doAPI(t, env, "PATCH", "/repos/acme/r1/check-runs/"+strconv.FormatInt(queued.GetID(), 10), bobToken, nil,
		map[string]any{"status": "completed", "conclusion": "success"})
	mustStatus(t, patchRes, http.StatusOK)
	var updated struct {
		Conclusion string `json:"conclusion"`
		Status     string `json:"status"`
		App        struct {
			ID int64 `json:"id"`
		} `json:"app"`
	}
	decodeJSON(t, patchRes.Body, &updated)
	if updated.Conclusion != "success" || updated.Status != "completed" || updated.App.ID != gateID {
		t.Errorf("updated check run = %+v, want success/completed by gate app %d", updated, gateID)
	}

	// With the passing check posted by the gate App, the held PR merges.
	if res, status, err := mergePR(owner, "acme", "r1", prNumber, nil); err != nil || status != http.StatusOK || !res.GetMerged() {
		t.Fatalf("merge after writer-login check: status=%d err=%v", status, err)
	}

	// A read-only person cannot create or update a check run through the same
	// gate App login, even though the App itself has checks:write.
	carolToken := oauthSignInAndToken(t, env, clientID, secret, cb, "carol")
	refusedRes := doAPI(t, env, "POST", "/repos/acme/r1/check-runs", carolToken, nil,
		s238CheckRunBody("other-check", featureSHA, "completed", "success"))
	mustStatus(t, refusedRes, http.StatusForbidden)
	if !strings.Contains(string(refusedRes.Body), "Resource not accessible by integration") {
		t.Errorf("read-only create refusal body = %s", refusedRes.Body)
	}
	updateRes := doAPI(t, env, "PATCH", "/repos/acme/r1/check-runs/"+strconv.FormatInt(run.GetID(), 10), carolToken, nil,
		map[string]any{"status": "completed", "conclusion": "failure"})
	mustStatus(t, updateRes, http.StatusForbidden)

	// Classic user tokens still cannot use check-run routes at all.
	plainToken := env.Token(t, "bob")
	plainRes := doAPI(t, env, "POST", "/repos/acme/r1/check-runs", plainToken, nil,
		s238CheckRunBody("plain", featureSHA, "completed", "success"))
	mustStatus(t, plainRes, http.StatusForbidden)
	if !strings.Contains(string(plainRes.Body), "You must authenticate via a GitHub App.") {
		t.Errorf("plain user token refusal body = %s", plainRes.Body)
	}

	// Other routes stay refused for App user logins; the fake is stricter than
	// GitHub here because product flows only need check runs and GET /user.
	for name, res := range map[string]httpResult{
		"get repo":  doAPI(t, env, "GET", "/repos/acme/r1", bobToken, nil, nil),
		"create pr": doAPI(t, env, "POST", "/repos/acme/r1/pulls", bobToken, nil, map[string]any{"title": "x", "head": "feature", "base": "main"}),
		"get pulls": doAPI(t, env, "GET", "/repos/acme/r1/pulls", bobToken, nil, nil),
		"get user":  doAPI(t, env, "GET", "/user", bobToken, nil, nil),
	} {
		if name == "get user" {
			mustStatus(t, res, http.StatusOK)
			continue
		}
		if res.Status != http.StatusForbidden {
			t.Errorf("%s with gate App user login status = %d, want 403; body=%s", name, res.Status, res.Body)
		}
	}
}

func TestS_238_1_UserCheckRunRequiresAppInstallationAndPermission(t *testing.T) {
	const cb = "http://127.0.0.1:1/oauth/callback"
	newEnv := func(t *testing.T) (*ghfaketest.Env, [2]string) {
		t.Helper()
		env := startEnv(t)
		env.CreateOrg(t, "acme")
		env.User(t, "bob")
		env.SetOrgRole(t, "bob", "acme", "write")
		env.CreateRepo(t, "acme", "r1", true)
		env.CreateRepo(t, "acme", "r2", true)
		shas := [2]string{
			env.Push(t, "bob", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base"),
			env.Push(t, "bob", "acme", "r2", "main", map[string]any{"README.md": "base\n"}, "base"),
		}
		return env, shas
	}

	t.Run("app not installed or not covering repo", func(t *testing.T) {
		env, shas := newEnv(t)
		app := env.NewApp(t, ghfaketest.DesignPermissions())
		clientID, secret := env.EnableOAuth(t, app, []string{cb})
		token := oauthSignInAndToken(t, env, clientID, secret, cb, "bob")
		res := doAPI(t, env, "POST", "/repos/acme/r1/check-runs", token, nil,
			s238CheckRunBody("merge-checkers", shas[0], "completed", "success"))
		mustStatus(t, res, http.StatusNotFound)

		// Installed on selected repo r2 only: r1 is not covered.
		env.InstallApp(t, app, "acme", []string{"r2"}, nil)
		res = doAPI(t, env, "POST", "/repos/acme/r1/check-runs", token, nil,
			s238CheckRunBody("merge-checkers", shas[0], "completed", "success"))
		mustStatus(t, res, http.StatusNotFound)
		res = doAPI(t, env, "POST", "/repos/acme/r2/check-runs", token, nil,
			s238CheckRunBody("merge-checkers", shas[1], "completed", "success"))
		mustStatus(t, res, http.StatusCreated)
	})

	t.Run("suspended installation", func(t *testing.T) {
		env, shas := newEnv(t)
		app := env.NewApp(t, ghfaketest.DesignPermissions())
		inst := env.InstallApp(t, app, "acme", nil, nil)
		clientID, secret := env.EnableOAuth(t, app, []string{cb})
		token := oauthSignInAndToken(t, env, clientID, secret, cb, "bob")
		res := doAPI(t, env, "POST", "/repos/acme/r1/check-runs", token, nil,
			s238CheckRunBody("merge-checkers", shas[0], "completed", "success"))
		mustStatus(t, res, http.StatusCreated)

		if err := env.Fake.SuspendInstallation(inst.ID); err != nil {
			t.Fatalf("SuspendInstallation: %v", err)
		}
		for i, repo := range []string{"r1", "r2"} {
			res = doAPI(t, env, "POST", "/repos/acme/"+repo+"/check-runs", token, nil,
				s238CheckRunBody("merge-checkers", shas[i], "completed", "success"))
			mustStatus(t, res, http.StatusForbidden)
			if !strings.Contains(string(res.Body), "suspended") {
				t.Errorf("%s suspended refusal body = %s", repo, res.Body)
			}
		}
	})

	t.Run("installation lacks checks write", func(t *testing.T) {
		env, shas := newEnv(t)
		app := env.NewApp(t, ghfaketest.DesignPermissions())
		env.InstallApp(t, app, "acme", nil, map[string]string{
			"checks": "read", "pull_requests": "write", "contents": "read",
		})
		clientID, secret := env.EnableOAuth(t, app, []string{cb})
		token := oauthSignInAndToken(t, env, clientID, secret, cb, "bob")
		res := doAPI(t, env, "POST", "/repos/acme/r1/check-runs", token, nil,
			s238CheckRunBody("merge-checkers", shas[0], "completed", "success"))
		mustStatus(t, res, http.StatusForbidden)
		if got := res.Header.Get("X-Accepted-GitHub-Permissions"); got != "checks=write" {
			t.Errorf("X-Accepted-GitHub-Permissions = %q, want checks=write", got)
		}
	})

	t.Run("app itself lacks checks write even when installation allows", func(t *testing.T) {
		env, shas := newEnv(t)
		app := env.NewApp(t, ghfaketest.DesignPermissions())
		// Installed with checks:write, then the App's own permissions are
		// lowered to metadata only, so the installation and the person's repo
		// access allow the check run but the App's own grant does not. This
		// independently covers the App-level permission check on user logins.
		env.InstallApp(t, app, "acme", nil, nil)
		clientID, secret := env.EnableOAuth(t, app, []string{cb})
		token := oauthSignInAndToken(t, env, clientID, secret, cb, "bob")
		if err := env.Fake.SetAppPermissionsForTest(app.ID, map[string]string{"metadata": "read"}); err != nil {
			t.Fatalf("SetAppPermissionsForTest: %v", err)
		}
		res := doAPI(t, env, "POST", "/repos/acme/r1/check-runs", token, nil,
			s238CheckRunBody("merge-checkers", shas[0], "completed", "success"))
		mustStatus(t, res, http.StatusForbidden)
		if got := res.Header.Get("X-Accepted-GitHub-Permissions"); got != "checks=write" {
			t.Errorf("X-Accepted-GitHub-Permissions = %q, want checks=write", got)
		}
		if !strings.Contains(string(res.Body), "Resource not accessible by integration") {
			t.Errorf("app permission refusal body = %s", res.Body)
		}
	})
}

func TestS_238_2_MetadataReadAppLoginRefusedOnMutatingRoutes(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "owner")
	env.SetOrgRole(t, "owner", "acme", "owner")
	env.User(t, "admin")
	env.User(t, "writer")
	env.User(t, "reader")
	env.CreateRepo(t, "acme", "r1", true)
	env.SetRepoRole(t, "admin", "acme", "r1", "admin")
	env.SetRepoRole(t, "writer", "acme", "r1", "write")
	env.SetRepoRole(t, "reader", "acme", "r1", "read")
	mainSHA := env.Push(t, "owner", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	env.Push(t, "writer", "acme", "r1", "feature", map[string]any{"README.md": "feature\n"}, "feature")

	metaApp := env.NewApp(t, map[string]string{"metadata": "read"})
	inst := env.InstallApp(t, metaApp, "acme", nil, nil)
	const cb = "http://127.0.0.1:1/oauth/callback"
	clientID, secret := env.EnableOAuth(t, metaApp, []string{cb})

	tokens := map[string]string{}
	for _, login := range []string{"owner", "admin", "writer", "reader"} {
		tokens[login] = oauthSignInAndToken(t, env, clientID, secret, cb, login)
		if res := doAPI(t, env, "GET", "/user", tokens[login], nil, nil); res.Status != http.StatusOK {
			t.Fatalf("GET /user for %s status = %d; body=%s", login, res.Status, res.Body)
		}
	}

	tested := 0
	for _, route := range ghfake.RoutesForTest() {
		if route.Method == http.MethodGet || route.Auth == "app_basic" || route.Auth == "none" {
			continue
		}
		tested++
		t.Run(route.Method+" "+route.Pattern, func(t *testing.T) {
			path := fixtureRoutePath(t, env, route.Pattern, "r1", inst.ID, 1)
			var body any
			if route.Method == http.MethodPost || route.Method == http.MethodPatch || route.Method == http.MethodPut {
				body = map[string]any{}
			}
			for _, login := range []string{"reader", "writer", "admin", "owner"} {
				res := doAPI(t, env, route.Method, path, tokens[login], nil, body)
				if res.Status != http.StatusForbidden {
					t.Errorf("%s token on %s %s status = %d, want 403; body=%s", login, route.Method, route.Pattern, res.Status, res.Body)
				}
			}
		})
	}
	if tested == 0 {
		t.Fatal("no mutating routes tested")
	}

	// Even read routes other than GET /user stay refused for App user logins.
	for _, login := range []string{"reader", "writer", "admin", "owner"} {
		res := doAPI(t, env, "GET", "/repos/acme/r1", tokens[login], nil, nil)
		if res.Status != http.StatusForbidden {
			t.Errorf("%s metadata-app login GET repo status = %d, want 403; body=%s", login, res.Status, res.Body)
		}
	}

	// No check runs were created by any refused mutation.
	gate := env.NewApp(t, ghfaketest.DesignPermissions())
	gateInst := env.InstallApp(t, gate, "acme", nil, nil)
	checkToken := newTokenMinter(t, env, gate, gateInst.ID).token(map[string]string{"checks": "read"}, []string{"r1"})
	checkRuns := doAPI(t, env, "GET", "/repos/acme/r1/commits/"+mainSHA+"/check-runs", checkToken, nil, nil)
	mustStatus(t, checkRuns, http.StatusOK)
	var listed struct {
		TotalCount int `json:"total_count"`
	}
	decodeJSON(t, checkRuns.Body, &listed)
	if listed.TotalCount != 0 {
		t.Errorf("refused mutations created %d check runs, want 0", listed.TotalCount)
	}
}

func TestS_238_3_ManifestURLRequiredAndOptionalSections(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	const state = "state-238-manifest"
	minimal := func() map[string]any {
		return map[string]any{
			"name":                "Minimal App",
			"url":                 "https://gate.example.com",
			"redirect_url":        "http://127.0.0.1:5555/manifest/callback",
			"default_permissions": map[string]string{"metadata": "read"},
		}
	}
	postManifest := func(m map[string]any, state string) (int, http.Header, []byte) {
		t.Helper()
		data, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return s130PostForm(t, env.URL+"/organizations/acme/settings/apps/new?state="+url.QueryEscape(state), url.Values{"manifest": {string(data)}})
	}

	var tooManyCallbacks []string
	for i := 0; i < 11; i++ {
		tooManyCallbacks = append(tooManyCallbacks, "http://127.0.0.1:"+strconv.Itoa(40000+i)+"/cb")
	}
	for name, mutate := range map[string]func(map[string]any){
		"missing-url":      func(m map[string]any) { delete(m, "url") },
		"empty-url":        func(m map[string]any) { m["url"] = "" },
		"bad-url-scheme":   func(m map[string]any) { m["url"] = "ftp://gate.example.com" },
		"url-userinfo":     func(m map[string]any) { m["url"] = "https://user@gate.example.com" },
		"url-fragment":     func(m map[string]any) { m["url"] = "https://gate.example.com/#top" },
		"hook-without-url": func(m map[string]any) { m["hook_attributes"] = map[string]any{"active": true} },
		"inactive-hook": func(m map[string]any) {
			m["hook_attributes"] = map[string]any{"url": "http://127.0.0.1:43210/webhooks/github", "active": false}
		},
		"too-many-callbacks": func(m map[string]any) { m["callback_urls"] = tooManyCallbacks },
		"unknown-event":      func(m map[string]any) { m["default_events"] = []string{"bogus"} },
		"bad-callback":       func(m map[string]any) { m["callback_urls"] = []string{"https://example.com/cb#frag"} },
	} {
		m := minimal()
		mutate(m)
		status, _, body := postManifest(m, state)
		if status != http.StatusUnprocessableEntity {
			t.Errorf("%s status = %d, want 422; body=%s", name, status, body)
		}
	}

	// Minimal manifest: url present, no webhook, events or callbacks. It is
	// accepted and its conversion returns a null webhook_secret with no events
	// or hook config.
	code, _ := s130ManifestCode(t, env, minimal(), state)
	res := doAPI(t, env, "POST", "/app-manifests/"+url.PathEscape(code)+"/conversions", "", nil, nil)
	if res.Status != http.StatusCreated {
		t.Fatalf("minimal conversion status = %d; body=%s", res.Status, res.Body)
	}
	var raw map[string]json.RawMessage
	decodeJSON(t, res.Body, &raw)
	if got := strings.TrimSpace(string(raw["webhook_secret"])); got != "null" {
		t.Errorf("minimal conversion webhook_secret = %s, want null", got)
	}
	var conv struct {
		ID           int64             `json:"id"`
		Slug         string            `json:"slug"`
		ExternalURL  string            `json:"external_url"`
		ClientSecret string            `json:"client_secret"`
		PEM          string            `json:"pem"`
		Permissions  map[string]string `json:"permissions"`
		Events       []string          `json:"events"`
	}
	decodeJSON(t, res.Body, &conv)
	if conv.ID <= 0 || conv.Slug == "" || conv.ExternalURL != "https://gate.example.com" ||
		conv.ClientSecret == "" || conv.PEM == "" {
		t.Fatalf("minimal conversion response = %+v", conv)
	}
	if conv.Permissions["metadata"] != "read" || len(conv.Events) != 0 {
		t.Errorf("minimal conversion perms=%v events=%v, want metadata:read and no events", conv.Permissions, conv.Events)
	}

	// State keeps no hook config for an App without a webhook, and events stay
	// an empty array rather than ghfake's old default list.
	stateBytes, err := os.ReadFile(filepath.Join(env.Dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stateDoc struct {
		Apps          map[string]map[string]any `json:"apps"`
		AppHookConfig map[string]any            `json:"app_hook_config"`
	}
	if err := json.Unmarshal(stateBytes, &stateDoc); err != nil {
		t.Fatal(err)
	}
	if len(stateDoc.AppHookConfig) != 0 {
		t.Errorf("state has AppHookConfig for no-webhook manifest: %v", stateDoc.AppHookConfig)
	}
	appState := stateDoc.Apps[strconv.FormatInt(conv.ID, 10)]
	if appState == nil {
		t.Fatalf("state missing app %d", conv.ID)
	}
	if events, ok := appState["events"].([]any); !ok || len(events) != 0 {
		t.Errorf("stored app events = %#v, want []", appState["events"])
	}

	app, err := env.Fake.AppBySlug(conv.Slug)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(conv.PEM))
	if block == nil {
		t.Fatal("conversion PEM invalid")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	jwt := ghfaketest.AppJWT(&ghfaketest.App{App: app, PrivateKey: key, Perms: conv.Permissions}, time.Now())
	res = doAPI(t, env, "GET", "/app", jwt, nil, nil)
	if res.Status != http.StatusOK {
		t.Fatalf("GET /app minimal status = %d; body=%s", res.Status, res.Body)
	}
	var appResp struct {
		ExternalURL string            `json:"external_url"`
		Events      []string          `json:"events"`
		Permissions map[string]string `json:"permissions"`
	}
	decodeJSON(t, res.Body, &appResp)
	if appResp.ExternalURL != "https://gate.example.com" || len(appResp.Events) != 0 || appResp.Permissions["metadata"] != "read" {
		t.Errorf("GET /app minimal = %+v, want external_url https://gate.example.com, no events and metadata:read", appResp)
	}
	res = doAPI(t, env, "GET", "/app/hook/config", jwt, nil, nil)
	if res.Status != http.StatusOK {
		t.Fatalf("GET /app/hook/config minimal status = %d; body=%s", res.Status, res.Body)
	}
	if strings.Contains(string(res.Body), `"url"`) || strings.Contains(string(res.Body), `"secret"`) {
		t.Errorf("no-webhook App hook config = %s, want no url/secret", res.Body)
	}

	// A manifest with a webhook still gets a webhook secret and hook config.
	withHook := minimal()
	withHook["hook_attributes"] = map[string]any{
		"url": "http://127.0.0.1:43210/webhooks/github", "active": true,
	}
	withHook["callback_urls"] = []string{"http://127.0.0.1:43210/enroll/github/callback"}
	withHook["default_events"] = []string{"push"}
	code2, _ := s130ManifestCode(t, env, withHook, "state-238-hook")
	res = doAPI(t, env, "POST", "/app-manifests/"+url.PathEscape(code2)+"/conversions", "", nil, nil)
	if res.Status != http.StatusCreated {
		t.Fatalf("hook conversion status = %d; body=%s", res.Status, res.Body)
	}
	var conv2 struct {
		WebhookSecret string   `json:"webhook_secret"`
		Events        []string `json:"events"`
	}
	decodeJSON(t, res.Body, &conv2)
	if conv2.WebhookSecret == "" || len(conv2.Events) != 1 || conv2.Events[0] != "push" {
		t.Errorf("hook conversion webhook_secret=%q events=%v", conv2.WebhookSecret, conv2.Events)
	}
}

func s238DevicePost(t *testing.T, env *ghfaketest.Env, form url.Values, jsonMode bool) httpResult {
	t.Helper()
	headers := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	if jsonMode {
		headers["Accept"] = "application/json"
	}
	return doHTTP(t, http.MethodPost, env.URL+"/login/device/code", headers, []byte(form.Encode()))
}

func TestS_238_3_DeviceFlowRouteAndControl(t *testing.T) {
	env := startEnvConfig(t, ghfake.Config{ControlToken: "ctl_secret"})
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	other := env.NewApp(t, ghfaketest.DesignPermissions())

	if got := doHTTP(t, http.MethodGet, env.URL+"/login/device/code?client_id="+url.QueryEscape(app.ClientID), nil, nil).Status; got != http.StatusNotFound {
		t.Errorf("GET device code status = %d, want 404", got)
	}

	// Unknown or missing client_id is refused.
	for name, clientID := range map[string]string{"missing": "", "unknown": "Iv1.unknown"} {
		res := s238DevicePost(t, env, url.Values{"client_id": {clientID}}, true)
		mustStatus(t, res, http.StatusOK)
		var body struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		decodeJSON(t, res.Body, &body)
		if body.Error != "incorrect_client_credentials" || body.ErrorDescription == "" {
			t.Errorf("%s client_id device response = %+v, want incorrect_client_credentials", name, body)
		}
	}

	// Device flow is off by default, in JSON and form responses.
	res := s238DevicePost(t, env, url.Values{"client_id": {app.ClientID}}, true)
	mustStatus(t, res, http.StatusOK)
	var errBody struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	decodeJSON(t, res.Body, &errBody)
	if errBody.Error != "device_flow_disabled" || errBody.ErrorDescription == "" {
		t.Errorf("disabled device response = %+v, want device_flow_disabled", errBody)
	}
	res = s238DevicePost(t, env, url.Values{"client_id": {app.ClientID}}, false)
	mustStatus(t, res, http.StatusOK)
	vals, err := url.ParseQuery(string(res.Body))
	if err != nil {
		t.Fatalf("parse form device error: %v; body=%s", err, res.Body)
	}
	if vals.Get("error") != "device_flow_disabled" || vals.Get("error_description") == "" {
		t.Errorf("form disabled device response = %v, want device_flow_disabled", vals)
	}

	controlPath := env.URL + "/_ghfake/v1/apps/" + strconv.FormatInt(app.ID, 10) + "/device-flow"
	enableBody, _ := json.Marshal(map[string]any{"enabled": true})
	if got := doControl(t, http.MethodPut, controlPath, "wrong", enableBody); got.Status != http.StatusUnauthorized {
		t.Errorf("device-flow control bad token status = %d, want 401", got.Status)
	}
	if got := doControl(t, http.MethodPut, env.URL+"/_ghfake/v1/apps/99999/device-flow", "ctl_secret", enableBody); got.Status != http.StatusNotFound {
		t.Errorf("device-flow control unknown app status = %d, want 404; body=%s", got.Status, got.Body)
	}
	if got := doControl(t, http.MethodPut, controlPath, "ctl_secret", []byte("{")); got.Status != http.StatusBadRequest {
		t.Errorf("device-flow control bad body status = %d, want 400", got.Status)
	}
	got := doControl(t, http.MethodPut, controlPath, "ctl_secret", enableBody)
	mustStatus(t, got, http.StatusOK)
	var controlResp struct {
		AppID             int64 `json:"app_id"`
		DeviceFlowEnabled bool  `json:"device_flow_enabled"`
	}
	decodeJSON(t, got.Body, &controlResp)
	if controlResp.AppID != app.ID || !controlResp.DeviceFlowEnabled {
		t.Errorf("device-flow control response = %+v", controlResp)
	}
	stateBytes, err := os.ReadFile(filepath.Join(env.Dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stateBytes), `"device_flow_enabled": true`) {
		t.Errorf("state.json missing device_flow_enabled: true")
	}

	// Enabled: JSON and form responses carry the expected device-flow fields.
	res = s238DevicePost(t, env, url.Values{"client_id": {app.ClientID}}, true)
	mustStatus(t, res, http.StatusOK)
	var device struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
	}
	decodeJSON(t, res.Body, &device)
	if len(device.DeviceCode) != 40 || !regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}$`).MatchString(device.UserCode) ||
		device.VerificationURI != env.URL+"/login/device" || device.ExpiresIn != 900 || device.Interval != 5 {
		t.Errorf("device code response = %+v", device)
	}
	res = s238DevicePost(t, env, url.Values{"client_id": {app.ClientID}}, false)
	mustStatus(t, res, http.StatusOK)
	vals, err = url.ParseQuery(string(res.Body))
	if err != nil {
		t.Fatalf("parse form device success: %v; body=%s", err, res.Body)
	}
	if len(vals.Get("device_code")) != 40 || !regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}$`).MatchString(vals.Get("user_code")) ||
		vals.Get("verification_uri") != env.URL+"/login/device" || vals.Get("expires_in") != "900" || vals.Get("interval") != "5" {
		t.Errorf("form device code response = %v", vals)
	}

	// The setting is per App; another App stays disabled.
	res = s238DevicePost(t, env, url.Values{"client_id": {other.ClientID}}, true)
	mustStatus(t, res, http.StatusOK)
	decodeJSON(t, res.Body, &errBody)
	if errBody.Error != "device_flow_disabled" {
		t.Errorf("other app device response = %+v, want device_flow_disabled", errBody)
	}

	disableBody, _ := json.Marshal(map[string]any{"enabled": false})
	mustStatus(t, doControl(t, http.MethodPut, controlPath, "ctl_secret", disableBody), http.StatusOK)
	res = s238DevicePost(t, env, url.Values{"client_id": {app.ClientID}}, true)
	mustStatus(t, res, http.StatusOK)
	decodeJSON(t, res.Body, &errBody)
	if errBody.Error != "device_flow_disabled" {
		t.Errorf("after disabling device response = %+v, want device_flow_disabled", errBody)
	}
}

func s238BrowserDo(t *testing.T, client *http.Client, method, rawURL string, form url.Values, headers map[string]string) httpResult {
	t.Helper()
	var body io.Reader
	h := map[string]string{}
	for k, v := range headers {
		h[k] = v
	}
	if form != nil {
		body = strings.NewReader(form.Encode())
		h["Content-Type"] = "application/x-www-form-urlencoded"
	}
	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return httpResult{Status: resp.StatusCode, Header: resp.Header, Body: data}
}

func TestS_238_3_AccountPickerRemembersSignedInUser(t *testing.T) {
	env := startEnv(t)
	env.User(t, "alice")
	env.User(t, "bob")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	const cb = "http://127.0.0.1:1/oauth/callback"
	clientID, secret := env.EnableOAuth(t, app, []string{cb})
	cfg := oauthTestConfig(env, clientID, secret, cb)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	authURL := func(state string, extra url.Values) (string, string) {
		verifier := oauth2.GenerateVerifier()
		u := cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))
		if extra != nil {
			parsed, err := url.Parse(u)
			if err != nil {
				t.Fatal(err)
			}
			q := parsed.Query()
			for k, vals := range extra {
				for _, v := range vals {
					q.Add(k, v)
				}
			}
			parsed.RawQuery = q.Encode()
			u = parsed.String()
		}
		return u, verifier
	}
	exchangeLogin := func(t *testing.T, callbackURL *url.URL, verifier string) string {
		t.Helper()
		if callbackURL.Query().Get("state") == "" {
			t.Fatalf("callback missing state: %s", callbackURL)
		}
		code := callbackURL.Query().Get("code")
		if code == "" {
			t.Fatalf("callback has no code: %s", callbackURL)
		}
		tok, err := cfg.Exchange(context.Background(), code, oauth2.VerifierOption(verifier))
		if err != nil {
			t.Fatalf("Exchange: %v", err)
		}
		res := doAPI(t, env, "GET", "/user", tok.AccessToken, nil, nil)
		mustStatus(t, res, http.StatusOK)
		var me struct {
			Login string `json:"login"`
		}
		decodeJSON(t, res.Body, &me)
		return me.Login
	}
	callbackFrom := func(t *testing.T, res httpResult) *url.URL {
		t.Helper()
		if res.Status != http.StatusFound {
			t.Fatalf("authorize status = %d, want 302; body=%s", res.Status, res.Body)
		}
		u, err := url.Parse(res.Header.Get("Location"))
		if err != nil {
			t.Fatalf("parse Location: %v", err)
		}
		return u
	}

	// First visit: no browser cookie, so the picker is shown and signing in as
	// bob remembers bob in the browser cookie.
	u1, verifier1 := authURL("state-picker-1", nil)
	page := s238BrowserDo(t, client, http.MethodGet, u1, nil, nil)
	mustStatus(t, page, http.StatusOK)
	m1 := s50PendingIDPattern.FindSubmatch(page.Body)
	if m1 == nil {
		t.Fatalf("picker page has no pending_id: %s", page.Body)
	}
	res := s238BrowserDo(t, client, http.MethodPost, env.URL+"/login/oauth/authorize",
		url.Values{"pending_id": {string(m1[1])}, "login": {"bob"}}, nil)
	callback := callbackFrom(t, res)
	if got := exchangeLogin(t, callback, verifier1); got != "bob" {
		t.Fatalf("first sign-in login = %q, want bob", got)
	}
	if got := callback.Query().Get("state"); got != "state-picker-1" {
		t.Errorf("first callback state = %q", got)
	}
	if len(res.Header.Values("Set-Cookie")) == 0 {
		t.Errorf("picker sign-in did not set a browser cookie")
	}

	// Later visit without prompt=select_account skips the picker and signs in
	// as the remembered bob.
	u2, verifier2 := authURL("state-picker-2", nil)
	res = s238BrowserDo(t, client, http.MethodGet, u2, nil, nil)
	callback = callbackFrom(t, res)
	if got := callback.Query().Get("state"); got != "state-picker-2" {
		t.Errorf("remembered callback state = %q", got)
	}
	if got := exchangeLogin(t, callback, verifier2); got != "bob" {
		t.Errorf("remembered sign-in login = %q, want bob", got)
	}

	// prompt=select_account forces the picker even with the cookie, and the
	// new selection replaces the remembered user.
	u3, verifier3 := authURL("state-picker-3", url.Values{"prompt": {"select_account"}})
	page = s238BrowserDo(t, client, http.MethodGet, u3, nil, nil)
	mustStatus(t, page, http.StatusOK)
	if !strings.Contains(string(page.Body), `name="login" value="bob" autofocus data-selected="true"`) {
		t.Errorf("prompt=select_account picker did not preselect remembered bob:\n%s", page.Body)
	}
	m3 := s50PendingIDPattern.FindSubmatch(page.Body)
	if m3 == nil {
		t.Fatalf("prompt picker page has no pending_id: %s", page.Body)
	}
	res = s238BrowserDo(t, client, http.MethodPost, env.URL+"/login/oauth/authorize",
		url.Values{"pending_id": {string(m3[1])}, "login": {"alice"}}, nil)
	callback = callbackFrom(t, res)
	if got := exchangeLogin(t, callback, verifier3); got != "alice" {
		t.Fatalf("prompt sign-in login = %q, want alice", got)
	}

	u4, verifier4 := authURL("state-picker-4", nil)
	res = s238BrowserDo(t, client, http.MethodGet, u4, nil, nil)
	callback = callbackFrom(t, res)
	if got := exchangeLogin(t, callback, verifier4); got != "alice" {
		t.Errorf("remembered sign-in after switch login = %q, want alice", got)
	}

	// A stale cookie naming an unknown user falls back to the picker instead
	// of failing sign-in.
	u5, _ := authURL("state-picker-5", nil)
	page = s50HTTPNoRedirect(t, http.MethodGet, u5, map[string]string{"Cookie": "ghfake_signed_in=ghost"}, nil)
	mustStatus(t, page, http.StatusOK)
	if m := s50PendingIDPattern.FindSubmatch(page.Body); m == nil {
		t.Fatalf("unknown remembered user did not show picker: %s", page.Body)
	}
}

func TestS_238_3_OrgInstallationsListPermissionsAndPaging(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.CreateOrg(t, "other")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.User(t, "bob")
	env.SetOrgRole(t, "bob", "acme", "read")
	env.User(t, "admin")
	env.SetOrgRole(t, "admin", "acme", "admin")
	env.User(t, "outsider")
	env.CreateRepo(t, "acme", "r1", true)
	env.CreateRepo(t, "other", "r2", true)

	gate := env.NewApp(t, ghfaketest.DesignPermissions())
	gateInst := env.InstallApp(t, gate, "acme", nil, nil)
	signIn := env.NewApp(t, map[string]string{"metadata": "read"})
	signInst := env.InstallApp(t, signIn, "acme", nil, nil)
	suspended := env.NewApp(t, map[string]string{"metadata": "read"})
	suspInst := env.InstallApp(t, suspended, "acme", nil, nil)
	if err := env.Fake.SuspendInstallation(suspInst.ID); err != nil {
		t.Fatalf("SuspendInstallation: %v", err)
	}
	otherApp := env.NewApp(t, ghfaketest.DesignPermissions())
	otherInst := env.InstallApp(t, otherApp, "other", nil, nil)

	minter := newTokenMinter(t, env, gate, gateInst.ID)
	orgRead := minter.token(map[string]string{"organization_administration": "read"}, []string{"r1"})

	// Installation token with organization_administration:read lists acme's
	// installations only, sorted by id, paged with Link headers.
	res := doAPI(t, env, "GET", "/orgs/acme/installations?per_page=1&page=1", orgRead, nil, nil)
	mustStatus(t, res, http.StatusOK)
	validateResponseAgainstSlice(t, "orgs/list-app-installations", http.StatusOK, res.Body)
	var page1 struct {
		TotalCount    int `json:"total_count"`
		Installations []struct {
			ID                  int64             `json:"id"`
			AppID               int64             `json:"app_id"`
			AppSlug             string            `json:"app_slug"`
			RepositorySelection string            `json:"repository_selection"`
			Permissions         map[string]string `json:"permissions"`
			Events              []string          `json:"events"`
			SuspendedAt         *string           `json:"suspended_at"`
		} `json:"installations"`
	}
	decodeJSON(t, res.Body, &page1)
	if page1.TotalCount != 3 || len(page1.Installations) != 1 || page1.Installations[0].ID != gateInst.ID ||
		page1.Installations[0].AppID != gate.ID || page1.Installations[0].AppSlug != gate.Slug {
		t.Errorf("page 1 = %+v, want total 3 with first installation %+v", page1, gateInst)
	}
	if page1.Installations[0].SuspendedAt != nil {
		t.Errorf("active installation suspended_at = %v", page1.Installations[0].SuspendedAt)
	}
	link := res.Header.Get("Link")
	if !strings.Contains(link, `rel="next"`) || !strings.Contains(link, "page=2") || !strings.Contains(link, "per_page=1") ||
		!strings.Contains(link, `rel="last"`) || !strings.Contains(link, "page=3") {
		t.Errorf("page 1 Link = %q, want next page=2 last page=3 per_page=1", link)
	}

	res = doAPI(t, env, "GET", "/orgs/acme/installations?per_page=1&page=2", orgRead, nil, nil)
	mustStatus(t, res, http.StatusOK)
	decodeJSON(t, res.Body, &page1)
	if page1.TotalCount != 3 || len(page1.Installations) != 1 || page1.Installations[0].ID != signInst.ID {
		t.Errorf("page 2 = %+v, want installation %d", page1, signInst.ID)
	}
	if link := res.Header.Get("Link"); !strings.Contains(link, `rel="prev"`) || !strings.Contains(link, `rel="first"`) {
		t.Errorf("page 2 Link = %q, want prev/first", link)
	}

	res = doAPI(t, env, "GET", "/orgs/acme/installations?per_page=1&page=3", orgRead, nil, nil)
	mustStatus(t, res, http.StatusOK)
	decodeJSON(t, res.Body, &page1)
	if page1.TotalCount != 3 || len(page1.Installations) != 1 || page1.Installations[0].ID != suspInst.ID || page1.Installations[0].SuspendedAt == nil {
		t.Errorf("page 3 = %+v, want suspended installation %d included", page1, suspInst.ID)
	}

	// The other org's installation never appears in acme's list.
	res = doAPI(t, env, "GET", "/orgs/acme/installations", env.Token(t, "alice"), nil, nil)
	mustStatus(t, res, http.StatusOK)
	var all struct {
		TotalCount    int `json:"total_count"`
		Installations []struct {
			ID int64 `json:"id"`
		} `json:"installations"`
	}
	decodeJSON(t, res.Body, &all)
	if all.TotalCount != 3 || len(all.Installations) != 3 {
		t.Fatalf("all acme installations = %+v, want 3", all)
	}
	for _, inst := range all.Installations {
		if inst.ID == otherInst.ID {
			t.Errorf("acme list included other org installation %d", inst.ID)
		}
	}

	// Tokens without organization_administration:read are refused with the
	// accepted-permissions hint; a token installed on another org cannot read
	// acme's list.
	noPerm := minter.token(map[string]string{"checks": "read"}, []string{"r1"})
	res = doAPI(t, env, "GET", "/orgs/acme/installations", noPerm, nil, nil)
	mustStatus(t, res, http.StatusForbidden)
	if got := res.Header.Get("X-Accepted-GitHub-Permissions"); got != "organization_administration=read" {
		t.Errorf("permission refusal header = %q, want organization_administration=read", got)
	}
	otherMin := newTokenMinter(t, env, otherApp, otherInst.ID)
	otherTok := otherMin.token(map[string]string{"organization_administration": "read"}, []string{"r2"})
	res = doAPI(t, env, "GET", "/orgs/acme/installations", otherTok, nil, nil)
	mustStatus(t, res, http.StatusNotFound)
	res = doAPI(t, env, "GET", "/orgs/other/installations", otherTok, nil, nil)
	mustStatus(t, res, http.StatusOK)
	decodeJSON(t, res.Body, &all)
	if all.TotalCount != 1 || len(all.Installations) != 1 || all.Installations[0].ID != otherInst.ID {
		t.Errorf("other org installations = %+v, want only %d", all, otherInst.ID)
	}

	// User tokens must belong to an org owner for this endpoint: plain members
	// and org admins are refused, while the owner's token above succeeded.
	for _, login := range []string{"bob", "admin"} {
		res = doAPI(t, env, "GET", "/orgs/acme/installations", env.Token(t, login), nil, nil)
		mustStatus(t, res, http.StatusForbidden)
		if got := res.Header.Get("X-Accepted-GitHub-Permissions"); got != "organization_administration=read" {
			t.Errorf("%s mistaken org role refusal header = %q, want organization_administration=read", login, got)
		}
	}
	// Non-members get 404; App JWTs are refused as on other installation routes.
	res = doAPI(t, env, "GET", "/orgs/acme/installations", env.Token(t, "outsider"), nil, nil)
	mustStatus(t, res, http.StatusNotFound)
	res = doAPI(t, env, "GET", "/orgs/acme/installations", ghfaketest.AppJWT(gate, time.Now()), nil, nil)
	if res.Status != http.StatusForbidden {
		t.Errorf("App JWT on org installations status = %d, want 403; body=%s", res.Status, res.Body)
	}
}
