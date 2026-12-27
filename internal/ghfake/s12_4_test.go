package ghfake_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

func allPermissions() map[string]string {
	return map[string]string{
		"checks":                      "write",
		"pull_requests":               "write",
		"contents":                    "write",
		"members":                     "write",
		"administration":              "write",
		"organization_administration": "write",
		"organization_rulesets":       "write",
		"repository_hooks":            "write",
		"organization_hooks":          "write",
		"merge_queues":                "write",
	}
}

type tokenMinter struct {
	t      *testing.T
	env    *ghfaketest.Env
	app    *ghfaketest.App
	instID int64
	jwt    string
	cache  map[string]string
}

func newTokenMinter(t *testing.T, env *ghfaketest.Env, app *ghfaketest.App, instID int64) *tokenMinter {
	return &tokenMinter{t: t, env: env, app: app, instID: instID, jwt: ghfaketest.AppJWT(app, time.Now()), cache: map[string]string{}}
}

func (m *tokenMinter) token(perms map[string]string, repos []string) string {
	m.t.Helper()
	keyParts := []string{}
	for k := range perms {
		keyParts = append(keyParts, k+"="+perms[k])
	}
	sort.Strings(keyParts)
	key := strings.Join(keyParts, ",") + "|" + strings.Join(repos, ",")
	if tok, ok := m.cache[key]; ok {
		return tok
	}
	body := map[string]any{}
	if len(perms) > 0 {
		body["permissions"] = perms
	}
	if len(repos) > 0 {
		body["repositories"] = repos
	}
	res := doAPI(m.t, m.env, "POST", fmt.Sprintf("/app/installations/%d/access_tokens", m.instID), m.jwt, nil, body)
	if res.Status != http.StatusCreated {
		m.t.Fatalf("mint token perms=%v repos=%v: status %d body %s", perms, repos, res.Status, res.Body)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(res.Body, &out); err != nil || out.Token == "" {
		m.t.Fatalf("mint token response: %v %s", err, res.Body)
	}
	m.cache[key] = out.Token
	return out.Token
}

func fillRoute(pattern, repo string, instID, checkRunID int64) string {
	ref := "main"
	if strings.Contains(pattern, "/git/ref/") {
		ref = "heads/main"
	} else if strings.Contains(pattern, "/git/refs/") {
		ref = "heads/created"
	}
	repl := map[string]string{
		"{owner}":           "acme",
		"{repo}":            repo,
		"{org}":             "acme",
		"{branch}":          "main",
		"{ref}":             ref,
		"{basehead}":        "main...main",
		"{path}":            "README.md",
		"{pull_number}":     "1",
		"{check_run_id}":    strconv.FormatInt(checkRunID, 10),
		"{installation_id}": strconv.FormatInt(instID, 10),
		"{username}":        "alice",
		"{hook_id}":         "1",
		"{ruleset_id}":      "1",
		"{review_id}":       "1",
		"{check_suite_id}":  "1",
		"{delivery_id}":     "1",
		"{team_slug}":       "team",
		"{client_id}":       "client",
	}
	if strings.Contains(pattern, "/orgs/") {
		repl["{ruleset_id}"] = "2"
	}
	out := pattern
	for k, v := range repl {
		out = strings.ReplaceAll(out, k, v)
	}
	return out
}

func fixtureRoutePath(t *testing.T, env *ghfaketest.Env, pattern, repo string, instID, checkRunID int64) string {
	t.Helper()
	path := fillRoute(pattern, repo, instID, checkRunID)
	path = strings.ReplaceAll(path, "{tree_sha}", "main")
	if strings.Contains(path, "{file_sha}") {
		dir := filepath.Join(env.Dir, "repos", "acme", strings.ToLower(repo)+".git")
		sha := strings.Repeat("0", 40)
		if out, err := exec.Command("git", "-C", dir, "rev-parse", "main:README.md").Output(); err == nil {
			sha = strings.TrimSpace(string(out))
		}
		path = strings.ReplaceAll(path, "{file_sha}", sha)
	}
	return path
}

func routeRequest(t *testing.T, env *ghfaketest.Env, route ghfake.RouteInfoForTest, repo, token string, instID, checkRunID int64) httpResult {
	t.Helper()
	path := fixtureRoutePath(t, env, route.Pattern, repo, instID, checkRunID)
	var body any
	if route.Method == "POST" || route.Method == "PATCH" || route.Method == "PUT" {
		body = []byte("{}")
	}
	return doAPI(t, env, route.Method, path, token, nil, body)
}

func refused(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

func pastAuth(status int) bool {
	return status != http.StatusUnauthorized &&
		status != http.StatusForbidden &&
		status != http.StatusNotFound &&
		status != http.StatusNotImplemented
}

func TestS_12_4_EveryRouteEnforcesAuth(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.User(t, "bob")
	env.SetOrgRole(t, "bob", "acme", "read")
	env.CreateRepo(t, "acme", "r1", true)
	env.CreateRepo(t, "acme", "r2", true)
	mainSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"README.md": "feature\n"}, "feature")
	aliceClient := env.Client(t, env.Token(t, "alice"))
	if _, _, err := aliceClient.PullRequests.Create(context.Background(), "acme", "r1", github.CreatePullRequest{
		Title: github.String("Feature"), Head: "feature", Base: "main",
	}); err != nil {
		t.Fatalf("create PR: %v", err)
	}
	app := env.NewApp(t, allPermissions())
	inst := env.InstallApp(t, app, "acme", nil, nil)
	minter := newTokenMinter(t, env, app, inst.ID)
	jwt := minter.jwt
	aliceToken := env.Token(t, "alice")
	bobToken := env.Token(t, "bob")
	mustPass := minter.token(map[string]string{"metadata": "read", "checks": "write"}, []string{"r1"})
	checkRun, _, err := env.Client(t, minter.token(map[string]string{"checks": "write"}, []string{"r1"})).Checks.CreateCheckRun(context.Background(), "acme", "r1", github.CreateCheckRunOptions{
		Name: "merge-checkers", HeadSHA: mainSHA, Status: github.String("completed"), Conclusion: github.String("success"),
	})
	if err != nil {
		t.Fatalf("create check run fixture: %v", err)
	}
	checkRunID := checkRun.GetID()
	// Seed resources for routes that look up an existing ruleset or hook.
	seedRuleset := map[string]any{
		"name": "seed", "target": "branch", "enforcement": "active",
		"conditions": map[string]any{"ref_name": map[string]any{"include": []string{"~DEFAULT_BRANCH"}}},
		"rules":      []any{map[string]any{"type": "deletion"}},
	}
	if res := doAPI(t, env, "POST", "/repos/acme/r1/rulesets", aliceToken, nil, seedRuleset); res.Status != http.StatusCreated {
		t.Fatalf("seed ruleset: %d %s", res.Status, res.Body)
	}
	seedOrgRuleset := map[string]any{
		"name": "seed-org", "target": "branch", "enforcement": "active",
		"conditions": map[string]any{
			"ref_name":        map[string]any{"include": []string{"~DEFAULT_BRANCH"}},
			"repository_name": map[string]any{"include": []string{"~ALL"}},
		},
		"rules": []any{map[string]any{"type": "deletion"}},
	}
	if res := doAPI(t, env, "POST", "/orgs/acme/rulesets", aliceToken, nil, seedOrgRuleset); res.Status != http.StatusCreated {
		t.Fatalf("seed org ruleset: %d %s", res.Status, res.Body)
	}
	trueVal := true
	if err := env.Fake.SetBranchProtection("acme", "r1", "main", ghfake.BranchProtection{
		RequiredStatusChecks: []ghfake.RequiredStatusCheck{{Context: "merge-checkers"}},
		EnforceAdmins:        &trueVal,
	}); err != nil {
		t.Fatalf("seed branch protection: %v", err)
	}
	seedHook := map[string]any{
		"config": map[string]any{"url": "http://127.0.0.1:1/hook", "content_type": "json"},
		"events": []string{"push"}, "active": true,
	}
	if res := doAPI(t, env, "POST", "/repos/acme/r1/hooks", aliceToken, nil, seedHook); res.Status != http.StatusCreated {
		t.Fatalf("seed hook: %d %s", res.Status, res.Body)
	}

	for _, route := range ghfake.RoutesForTest() {
		name := route.Method + " " + route.Pattern
		t.Run(name, func(t *testing.T) {
			// The manifest conversion route is explicitly unauthenticated; an
			// unknown code is a 404 without any credentials.
			if route.Auth == "none" {
				res := routeRequest(t, env, route, "r1", "", inst.ID, checkRunID)
				if res.Status != http.StatusNotFound {
					t.Fatalf("unauthenticated manifest route with unknown code status = %d, want 404; body=%s", res.Status, res.Body)
				}
				return
			}
			// No auth -> 401 on every route except Basic-client routes, which
			// answer 404 like GitHub does to unauthenticated callers.
			res := routeRequest(t, env, route, "r1", "", inst.ID, checkRunID)
			wantNoAuth := http.StatusUnauthorized
			if route.Auth == "app_basic" {
				wantNoAuth = http.StatusNotFound
			}
			if res.Status != wantNoAuth {
				t.Fatalf("no auth status = %d, want %d; body=%s", res.Status, wantNoAuth, res.Body)
			}

			// Wrong token kind is refused.
			switch route.Auth {
			case "app_jwt":
				res := routeRequest(t, env, route, "r1", mustPass, inst.ID, checkRunID)
				if !refused(res.Status) {
					t.Fatalf("installation token on app route status = %d, want 401/403; body=%s", res.Status, res.Body)
				}
			case "installation":
				for _, wrong := range []struct {
					name  string
					token string
				}{{"jwt", jwt}, {"user", aliceToken}} {
					res := routeRequest(t, env, route, "r1", wrong.token, inst.ID, checkRunID)
					if !refused(res.Status) {
						t.Fatalf("%s token on installation route status = %d, want refusal; body=%s", wrong.name, res.Status, res.Body)
					}
				}
			case "user":
				for _, wrong := range []struct {
					name  string
					token string
				}{{"jwt", jwt}, {"installation", mustPass}} {
					res := routeRequest(t, env, route, "r1", wrong.token, inst.ID, checkRunID)
					if !refused(res.Status) {
						t.Fatalf("%s token on user route status = %d, want refusal; body=%s", wrong.name, res.Status, res.Body)
					}
				}
			case "installation|user":
				res := routeRequest(t, env, route, "r1", jwt, inst.ID, checkRunID)
				if !refused(res.Status) {
					t.Fatalf("jwt on installation|user route status = %d, want refusal; body=%s", res.Status, res.Body)
				}
			case "app_basic":
				res := routeRequest(t, env, route, "r1", mustPass, inst.ID, checkRunID)
				if res.Status != http.StatusNotFound {
					t.Fatalf("bearer token on app_basic route status = %d, want 404; body=%s", res.Status, res.Body)
				}
			default:
				t.Fatalf("unknown auth spec %q", route.Auth)
			}

			// Installation-token scoping and permissions.
			if strings.Contains(route.Auth, "installation") && !strings.HasPrefix(route.Auth, "app_jwt") {
				if route.Permission == "" || route.Level == "admin" {
					return
				}
				exactPerms := map[string]string{route.Permission: route.Level}
				if route.OperationID == "pulls/merge" {
					exactPerms["contents"] = "write"
				}
				exact := minter.token(exactPerms, []string{"r1"})
				resPass := routeRequest(t, env, route, "r1", exact, inst.ID, checkRunID)
				if route.Stub {
					if resPass.Status != http.StatusNotImplemented {
						t.Fatalf("stub with sufficient permission status = %d, want 501; body=%s", resPass.Status, resPass.Body)
					}
				} else if !pastAuth(resPass.Status) {
					t.Fatalf("token with exact %s:%s status = %d, want past auth; body=%s", route.Permission, route.Level, resPass.Status, resPass.Body)
				}
				if route.RepoScoped {
					resOther := routeRequest(t, env, route, "r2", exact, inst.ID, checkRunID)
					if resOther.Status != http.StatusNotFound {
						t.Fatalf("token scoped to r1 on r2 status = %d, want 404; body=%s", resOther.Status, resOther.Body)
					}
				}
				// Missing permission gets 403, except implied metadata:read.
				if route.Permission != "metadata" {
					otherPerm := map[string]string{"checks": "read"}
					if route.Permission == "checks" {
						otherPerm = map[string]string{"contents": "read"}
					}
					missing := minter.token(otherPerm, []string{"r1"})
					resMissing := routeRequest(t, env, route, "r1", missing, inst.ID, checkRunID)
					if resMissing.Status != http.StatusForbidden {
						t.Fatalf("token without %s status = %d, want 403; body=%s", route.Permission, resMissing.Status, resMissing.Body)
					}
				}
				if route.Level == "write" && route.Permission != "metadata" {
					lower := minter.token(map[string]string{route.Permission: "read"}, []string{"r1"})
					resLower := routeRequest(t, env, route, "r1", lower, inst.ID, checkRunID)
					if resLower.Status != http.StatusForbidden {
						t.Fatalf("token with %s:read on write route status = %d, want 403; body=%s", route.Permission, resLower.Status, resLower.Body)
					}
				}
			}

			// User tokens follow org/repo roles on installation|user and user routes.
			if route.Auth == "user" || route.Auth == "installation|user" {
				if route.Auth == "user" {
					res := routeRequest(t, env, route, "r1", aliceToken, inst.ID, checkRunID)
					if res.Status == http.StatusUnauthorized || res.Status == http.StatusForbidden || res.Status == http.StatusNotFound {
						t.Fatalf("owner user token status = %d, want past auth; body=%s", res.Status, res.Body)
					}
				} else if route.OperationID == "orgs/list-app-installations" {
					// GitHub requires an org owner for this route, so the
					// read-role token is refused and the owner token passes.
					res := routeRequest(t, env, route, "r1", bobToken, inst.ID, checkRunID)
					if res.Status != http.StatusForbidden {
						t.Fatalf("read-role user token on owner-only route status = %d, want 403; body=%s", res.Status, res.Body)
					}
					res = routeRequest(t, env, route, "r1", aliceToken, inst.ID, checkRunID)
					if res.Status == http.StatusUnauthorized || res.Status == http.StatusForbidden || res.Status == http.StatusNotFound {
						t.Fatalf("owner user token on owner-only route status = %d, want past auth; body=%s", res.Status, res.Body)
					}
				} else if route.Permission != "" {
					res := routeRequest(t, env, route, "r1", bobToken, inst.ID, checkRunID)
					if route.Level == "read" {
						if res.Status == http.StatusUnauthorized || res.Status == http.StatusForbidden || res.Status == http.StatusNotFound {
							t.Fatalf("read-role user token status = %d, want past auth; body=%s", res.Status, res.Body)
						}
					} else if res.Status != http.StatusForbidden {
						t.Fatalf("read-role user token on %s route status = %d, want 403; body=%s", route.Level, res.Status, res.Body)
					}
				}
			}
		})
	}
}

func TestS_12_4_GitSmartHTTPEnforcesAuth(t *testing.T) {
	env := startEnv(t)
	setupRepoWithMainCommit(t, env, "acme", "r1", "alice")
	env.User(t, "bob")
	env.SetOrgRole(t, "bob", "acme", "read")
	aliceToken := env.Token(t, "alice")
	bobToken := env.Token(t, "bob")
	app := env.NewApp(t, allPermissions())
	inst := env.InstallApp(t, app, "acme", nil, nil)
	minter := newTokenMinter(t, env, app, inst.ID)
	readTok := minter.token(map[string]string{"contents": "read"}, []string{"r1"})
	writeTok := minter.token(map[string]string{"contents": "write"}, []string{"r1"})
	basic := func(token string) map[string]string {
		return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))}
	}
	info := func(service string) string {
		return env.GitURL + "acme/r1.git/info/refs?service=" + service
	}
	res := doHTTP(t, "GET", info("git-upload-pack"), nil, nil)
	if res.Status != http.StatusUnauthorized || !strings.Contains(res.Header.Get("WWW-Authenticate"), "Basic") {
		t.Errorf("no-auth info/refs status=%d www-auth=%q, want 401 Basic", res.Status, res.Header.Get("WWW-Authenticate"))
	}
	if got := doHTTP(t, "GET", info("git-upload-pack"), basic(bobToken), nil).Status; got != http.StatusOK {
		t.Errorf("read user upload-pack info/refs status = %d, want 200", got)
	}
	if got := doHTTP(t, "GET", info("git-upload-pack"), basic(readTok), nil).Status; got != http.StatusOK {
		t.Errorf("contents:read installation upload-pack info/refs status = %d, want 200", got)
	}
	if got := doHTTP(t, "GET", info("git-receive-pack"), basic(bobToken), nil).Status; got != http.StatusForbidden {
		t.Errorf("read user receive-pack info/refs status = %d, want 403", got)
	}
	if got := doHTTP(t, "GET", info("git-receive-pack"), basic(readTok), nil).Status; got != http.StatusForbidden {
		t.Errorf("contents:read installation receive-pack info/refs status = %d, want 403", got)
	}
	if got := doHTTP(t, "GET", info("git-receive-pack"), basic(writeTok), nil).Status; got != http.StatusOK {
		t.Errorf("contents:write installation receive-pack info/refs status = %d, want 200", got)
	}
	// A refusal at the push choke point comes back in receive-pack report-status format.
	line := "0000000000000000000000000000000000000000 0000000000000000000000000000000000000000 refs/heads/bad..ref\x00report-status\n"
	body := []byte(fmt.Sprintf("%04x%s0000", len(line)+4, line))
	headers := basic(aliceToken)
	headers["Content-Type"] = "application/x-git-receive-pack-request"
	res = doHTTP(t, "POST", env.GitURL+"acme/r1.git/git-receive-pack", headers, body)
	if res.Status != http.StatusOK || !strings.Contains(res.Header.Get("Content-Type"), "x-git-receive-pack-result") {
		t.Fatalf("authorizePush refusal status=%d content-type=%q body=%s", res.Status, res.Header.Get("Content-Type"), res.Body)
	}
	if !strings.Contains(string(res.Body), "ng refs/heads/bad..ref invalid ref") {
		t.Errorf("authorizePush refusal body = %q, want ng refs/heads/bad..ref invalid ref", res.Body)
	}
	// Push refused before git for a read-only installation token.
	headers = basic(readTok)
	headers["Content-Type"] = "application/x-git-receive-pack-request"
	if got := doHTTP(t, "POST", env.GitURL+"acme/r1.git/git-receive-pack", headers, body).Status; got != http.StatusForbidden {
		t.Errorf("contents:read installation receive-pack POST status = %d, want 403", got)
	}
}

func TestS_12_4_RouteTableComplete(t *testing.T) {
	routes := ghfake.RoutesForTest()
	if len(routes) == 0 {
		t.Fatal("empty route table")
	}
	seen := map[string]bool{}
	validAuth := map[string]bool{"app_jwt": true, "app_basic": true, "installation": true, "user": true, "installation|user": true, "none": true}
	validMethods := map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}
	for _, r := range routes {
		if !validMethods[r.Method] {
			t.Errorf("route %s %s has invalid method", r.Method, r.Pattern)
		}
		if !strings.HasPrefix(r.Pattern, "/") || strings.Contains(r.Pattern, "//") {
			t.Errorf("route %s %s has malformed pattern", r.Method, r.Pattern)
		}
		if r.OperationID == "" {
			t.Errorf("route %s %s lacks operationId", r.Method, r.Pattern)
		}
		if !validAuth[r.Auth] {
			t.Errorf("route %s %s has invalid auth %q", r.Method, r.Pattern, r.Auth)
		}
		if r.Permission != "" && r.Level == "" {
			t.Errorf("route %s %s declares permission %q without level", r.Method, r.Pattern, r.Permission)
		}
		if r.Level != "" && r.Permission == "" {
			t.Errorf("route %s %s declares level %q without permission", r.Method, r.Pattern, r.Level)
		}
		if r.Auth != "user" && r.Auth != "app_basic" && r.Auth != "none" && r.Permission == "" {
			t.Errorf("route %s %s lacks permission metadata", r.Method, r.Pattern)
		}
		if r.Auth == "user" && r.OperationID != "users/get-authenticated" && r.Permission == "" {
			t.Errorf("user route %s %s lacks permission metadata", r.Method, r.Pattern)
		}
		key := r.Method + " " + r.Pattern
		if seen[key] {
			t.Errorf("duplicate route %s", key)
		}
		seen[key] = true
	}
}
