package ghfake

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed testdata/github-openapi/slice.json
var specSliceJSON []byte

type authSpec string

const (
	authSpecAppJWT   authSpec = "app_jwt"
	authSpecAppBasic authSpec = "app_basic"
	authSpecInstall  authSpec = "installation"
	authSpecUser     authSpec = "user"
	authSpecInstUser authSpec = "installation|user"
	authSpecNone     authSpec = "none"
)

type reqCtx struct {
	f      *Fake
	w      http.ResponseWriter
	r      *http.Request
	route  *Route
	params map[string]string
	auth   *authInfo
	media  mediaKind
	base   string // http(s)://host
}

func (rc *reqCtx) apiURL(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return rc.base + "/api/v3" + path
}

func (rc *reqCtx) htmlURL(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return rc.base + path
}

func (rc *reqCtx) gitURL(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return rc.base + path
}

type Route struct {
	Method        string
	Pattern       string
	OperationID   string
	Auth          authSpec
	RepoScoped    bool
	OrgScoped     bool
	Permission    string
	Level         string
	AltPermission string
	AltLevel      string
	Stub          bool
	Media         []mediaKind
	Handler       func(*reqCtx) *apiError

	re         *regexp.Regexp
	paramNames []string
	score      int
}

var (
	routeOnce sync.Once
	allRoutes []*Route
)

func routeTable() []*Route {
	routeOnce.Do(func() {
		routes := []*Route{
			// Apps and installations.
			{Method: "GET", Pattern: "/app", OperationID: "apps/get-authenticated", Auth: authSpecAppJWT, Permission: "metadata", Level: "read"},
			{Method: "GET", Pattern: "/app/installations", OperationID: "apps/list-installations", Auth: authSpecAppJWT, Permission: "metadata", Level: "read"},
			{Method: "GET", Pattern: "/app/installations/{installation_id}", OperationID: "apps/get-installation", Auth: authSpecAppJWT, Permission: "metadata", Level: "read"},
			{Method: "GET", Pattern: "/app/hook/config", OperationID: "apps/get-webhook-config-for-app", Auth: authSpecAppJWT, Permission: "metadata", Level: "read"},
			{Method: "PATCH", Pattern: "/app/hook/config", OperationID: "apps/update-webhook-config-for-app", Auth: authSpecAppJWT, Permission: "metadata", Level: "read"},
			{Method: "POST", Pattern: "/app/installations/{installation_id}/access_tokens", OperationID: "apps/create-installation-access-token", Auth: authSpecAppJWT, Permission: "metadata", Level: "read"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/installation", OperationID: "apps/get-repo-installation", Auth: authSpecAppJWT, RepoScoped: true, Permission: "metadata", Level: "read"},
			{Method: "GET", Pattern: "/orgs/{org}/installation", OperationID: "apps/get-org-installation", Auth: authSpecAppJWT, OrgScoped: true, Permission: "metadata", Level: "read"},
			{Method: "GET", Pattern: "/installation/repositories", OperationID: "apps/list-repos-accessible-to-installation", Auth: authSpecInstall, Permission: "metadata", Level: "read"},
			{Method: "DELETE", Pattern: "/applications/{client_id}/token", OperationID: "apps/delete-token", Auth: authSpecAppBasic},
			{Method: "POST", Pattern: "/app-manifests/{code}/conversions", OperationID: "apps/create-from-manifest", Auth: authSpecNone},

			// Orgs, users and repos.
			{Method: "GET", Pattern: "/orgs/{org}", OperationID: "orgs/get", Auth: authSpecInstUser, OrgScoped: true, Permission: "members", Level: "read"},
			{Method: "GET", Pattern: "/orgs/{org}/installations", OperationID: "orgs/list-app-installations", Auth: authSpecInstUser, OrgScoped: true, Permission: "organization_administration", Level: "read"},
			{Method: "GET", Pattern: "/orgs/{org}/repos", OperationID: "repos/list-for-org", Auth: authSpecInstUser, OrgScoped: true, Permission: "metadata", Level: "read"},
			{Method: "POST", Pattern: "/orgs/{org}/repos", OperationID: "repos/create-in-org", Auth: authSpecUser, OrgScoped: true, Permission: "administration", Level: "admin"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}", OperationID: "repos/get", Auth: authSpecInstUser, RepoScoped: true, Permission: "metadata", Level: "read"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/activity", OperationID: "repos/list-activities", Auth: authSpecInstUser, RepoScoped: true, Permission: "contents", Level: "read"},
			{Method: "GET", Pattern: "/user", OperationID: "users/get-authenticated", Auth: authSpecUser},

			// Git data.
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/branches/{branch}", OperationID: "repos/get-branch", Auth: authSpecInstUser, RepoScoped: true, Permission: "contents", Level: "read"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/git/ref/{ref}", OperationID: "git/get-ref", Auth: authSpecInstUser, RepoScoped: true, Permission: "contents", Level: "read"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/git/trees/{tree_sha}", OperationID: "git/get-tree", Auth: authSpecInstUser, RepoScoped: true, Permission: "contents", Level: "read"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/git/blobs/{file_sha}", OperationID: "git/get-blob", Auth: authSpecInstUser, RepoScoped: true, Permission: "contents", Level: "read"},
			{Method: "POST", Pattern: "/repos/{owner}/{repo}/git/refs", OperationID: "git/create-ref", Auth: authSpecInstUser, RepoScoped: true, Permission: "contents", Level: "write"},
			{Method: "PATCH", Pattern: "/repos/{owner}/{repo}/git/refs/{ref}", OperationID: "git/update-ref", Auth: authSpecInstUser, RepoScoped: true, Permission: "contents", Level: "write"},
			{Method: "DELETE", Pattern: "/repos/{owner}/{repo}/git/refs/{ref}", OperationID: "git/delete-ref", Auth: authSpecInstUser, RepoScoped: true, Permission: "contents", Level: "write"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/commits/{ref}", OperationID: "repos/get-commit", Auth: authSpecInstUser, RepoScoped: true, Permission: "contents", Level: "read"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/contents/{path}", OperationID: "repos/get-content", Auth: authSpecInstUser, RepoScoped: true, Permission: "contents", Level: "read", Media: []mediaKind{mediaJSON, mediaRaw}},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/compare/{basehead}", OperationID: "repos/compare-commits", Auth: authSpecInstUser, RepoScoped: true, Permission: "contents", Level: "read", Media: []mediaKind{mediaJSON, mediaDiff, mediaPatch}},

			// Pull requests.
			{Method: "POST", Pattern: "/repos/{owner}/{repo}/pulls", OperationID: "pulls/create", Auth: authSpecInstUser, RepoScoped: true, Permission: "pull_requests", Level: "write"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/pulls", OperationID: "pulls/list", Auth: authSpecInstUser, RepoScoped: true, Permission: "pull_requests", Level: "read"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/pulls/{pull_number}", OperationID: "pulls/get", Auth: authSpecInstUser, RepoScoped: true, Permission: "pull_requests", Level: "read", Media: []mediaKind{mediaJSON, mediaDiff, mediaPatch}},
			{Method: "PATCH", Pattern: "/repos/{owner}/{repo}/pulls/{pull_number}", OperationID: "pulls/update", Auth: authSpecInstUser, RepoScoped: true, Permission: "pull_requests", Level: "write"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/pulls/{pull_number}/files", OperationID: "pulls/list-files", Auth: authSpecInstUser, RepoScoped: true, Permission: "pull_requests", Level: "read"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/pulls/{pull_number}/commits", OperationID: "pulls/list-commits", Auth: authSpecInstUser, RepoScoped: true, Permission: "pull_requests", Level: "read"},

			// Check runs.
			{Method: "POST", Pattern: "/repos/{owner}/{repo}/check-runs", OperationID: "checks/create", Auth: authSpecInstall, RepoScoped: true, Permission: "checks", Level: "write"},
			{Method: "PATCH", Pattern: "/repos/{owner}/{repo}/check-runs/{check_run_id}", OperationID: "checks/update", Auth: authSpecInstall, RepoScoped: true, Permission: "checks", Level: "write"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/check-runs/{check_run_id}", OperationID: "checks/get", Auth: authSpecInstall, RepoScoped: true, Permission: "checks", Level: "read"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/commits/{ref}/check-runs", OperationID: "checks/list-for-ref", Auth: authSpecInstall, RepoScoped: true, Permission: "checks", Level: "read"},

			// Registered 501 stubs for #13 and later.
			{Method: "PUT", Pattern: "/repos/{owner}/{repo}/pulls/{pull_number}/merge", OperationID: "pulls/merge", Auth: authSpecInstUser, RepoScoped: true, Permission: "pull_requests", Level: "write"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/pulls/{pull_number}/reviews", OperationID: "pulls/list-reviews", Auth: authSpecInstUser, RepoScoped: true, Permission: "pull_requests", Level: "read"},
			{Method: "POST", Pattern: "/repos/{owner}/{repo}/pulls/{pull_number}/reviews", OperationID: "pulls/create-review", Auth: authSpecInstUser, RepoScoped: true, Permission: "pull_requests", Level: "write"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/pulls/{pull_number}/reviews/{review_id}", OperationID: "pulls/get-review", Auth: authSpecInstUser, RepoScoped: true, Permission: "pull_requests", Level: "read", Stub: true},
			{Method: "PUT", Pattern: "/repos/{owner}/{repo}/pulls/{pull_number}/reviews/{review_id}", OperationID: "pulls/update-review", Auth: authSpecInstUser, RepoScoped: true, Permission: "pull_requests", Level: "write", Stub: true},
			{Method: "POST", Pattern: "/repos/{owner}/{repo}/pulls/{pull_number}/reviews/{review_id}/events", OperationID: "pulls/submit-review", Auth: authSpecInstUser, RepoScoped: true, Permission: "pull_requests", Level: "write", Stub: true},

			{Method: "GET", Pattern: "/repos/{owner}/{repo}/rulesets", OperationID: "repos/get-repo-rulesets", Auth: authSpecInstUser, RepoScoped: true, Permission: "administration", Level: "read"},
			{Method: "POST", Pattern: "/repos/{owner}/{repo}/rulesets", OperationID: "repos/create-repo-ruleset", Auth: authSpecInstUser, RepoScoped: true, Permission: "administration", Level: "write"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/rulesets/{ruleset_id}", OperationID: "repos/get-repo-ruleset", Auth: authSpecInstUser, RepoScoped: true, Permission: "administration", Level: "read"},
			{Method: "PUT", Pattern: "/repos/{owner}/{repo}/rulesets/{ruleset_id}", OperationID: "repos/update-repo-ruleset", Auth: authSpecInstUser, RepoScoped: true, Permission: "administration", Level: "write"},
			{Method: "DELETE", Pattern: "/repos/{owner}/{repo}/rulesets/{ruleset_id}", OperationID: "repos/delete-repo-ruleset", Auth: authSpecInstUser, RepoScoped: true, Permission: "administration", Level: "write"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/rules/branches/{branch}", OperationID: "repos/get-branch-rules", Auth: authSpecInstUser, RepoScoped: true, Permission: "administration", Level: "read"},
			{Method: "GET", Pattern: "/orgs/{org}/rulesets", OperationID: "repos/get-org-rulesets", Auth: authSpecInstUser, OrgScoped: true, Permission: "organization_rulesets", Level: "read", AltPermission: "organization_administration", AltLevel: "write"},
			{Method: "POST", Pattern: "/orgs/{org}/rulesets", OperationID: "repos/create-org-ruleset", Auth: authSpecInstUser, OrgScoped: true, Permission: "organization_administration", Level: "write"},
			{Method: "GET", Pattern: "/orgs/{org}/rulesets/{ruleset_id}", OperationID: "repos/get-org-ruleset", Auth: authSpecInstUser, OrgScoped: true, Permission: "organization_rulesets", Level: "read", AltPermission: "organization_administration", AltLevel: "write"},
			{Method: "PUT", Pattern: "/orgs/{org}/rulesets/{ruleset_id}", OperationID: "repos/update-org-ruleset", Auth: authSpecInstUser, OrgScoped: true, Permission: "organization_administration", Level: "write"},
			{Method: "DELETE", Pattern: "/orgs/{org}/rulesets/{ruleset_id}", OperationID: "repos/delete-org-ruleset", Auth: authSpecInstUser, OrgScoped: true, Permission: "organization_administration", Level: "write"},

			{Method: "GET", Pattern: "/repos/{owner}/{repo}/branches/{branch}/protection", OperationID: "repos/get-branch-protection", Auth: authSpecInstUser, RepoScoped: true, Permission: "administration", Level: "read"},
			{Method: "PUT", Pattern: "/repos/{owner}/{repo}/branches/{branch}/protection", OperationID: "repos/update-branch-protection", Auth: authSpecInstUser, RepoScoped: true, Permission: "administration", Level: "write", Stub: true},
			{Method: "DELETE", Pattern: "/repos/{owner}/{repo}/branches/{branch}/protection", OperationID: "repos/delete-branch-protection", Auth: authSpecInstUser, RepoScoped: true, Permission: "administration", Level: "write", Stub: true},

			{Method: "GET", Pattern: "/repos/{owner}/{repo}/hooks", OperationID: "repos/list-webhooks", Auth: authSpecInstUser, RepoScoped: true, Permission: "repository_hooks", Level: "read"},
			{Method: "POST", Pattern: "/repos/{owner}/{repo}/hooks", OperationID: "repos/create-webhook", Auth: authSpecInstUser, RepoScoped: true, Permission: "repository_hooks", Level: "write"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/hooks/{hook_id}", OperationID: "repos/get-webhook", Auth: authSpecInstUser, RepoScoped: true, Permission: "repository_hooks", Level: "read"},
			{Method: "PATCH", Pattern: "/repos/{owner}/{repo}/hooks/{hook_id}", OperationID: "repos/update-webhook", Auth: authSpecInstUser, RepoScoped: true, Permission: "repository_hooks", Level: "write"},
			{Method: "DELETE", Pattern: "/repos/{owner}/{repo}/hooks/{hook_id}", OperationID: "repos/delete-webhook", Auth: authSpecInstUser, RepoScoped: true, Permission: "repository_hooks", Level: "write"},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/hooks/{hook_id}/deliveries", OperationID: "repos/list-webhook-deliveries", Auth: authSpecInstUser, RepoScoped: true, Permission: "repository_hooks", Level: "read", Stub: true},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/hooks/{hook_id}/deliveries/{delivery_id}", OperationID: "repos/get-webhook-delivery", Auth: authSpecInstUser, RepoScoped: true, Permission: "repository_hooks", Level: "read", Stub: true},
			{Method: "POST", Pattern: "/repos/{owner}/{repo}/hooks/{hook_id}/deliveries/{delivery_id}/attempts", OperationID: "repos/redeliver-webhook-delivery", Auth: authSpecInstUser, RepoScoped: true, Permission: "repository_hooks", Level: "write", Stub: true},
			{Method: "GET", Pattern: "/orgs/{org}/hooks", OperationID: "orgs/list-webhooks", Auth: authSpecInstUser, OrgScoped: true, Permission: "organization_hooks", Level: "read", Stub: true},
			{Method: "POST", Pattern: "/orgs/{org}/hooks", OperationID: "orgs/create-webhook", Auth: authSpecInstUser, OrgScoped: true, Permission: "organization_hooks", Level: "write", Stub: true},
			{Method: "GET", Pattern: "/orgs/{org}/hooks/{hook_id}", OperationID: "orgs/get-webhook", Auth: authSpecInstUser, OrgScoped: true, Permission: "organization_hooks", Level: "read", Stub: true},
			{Method: "PATCH", Pattern: "/orgs/{org}/hooks/{hook_id}", OperationID: "orgs/update-webhook", Auth: authSpecInstUser, OrgScoped: true, Permission: "organization_hooks", Level: "write", Stub: true},
			{Method: "DELETE", Pattern: "/orgs/{org}/hooks/{hook_id}", OperationID: "orgs/delete-webhook", Auth: authSpecInstUser, OrgScoped: true, Permission: "organization_hooks", Level: "write", Stub: true},

			{Method: "GET", Pattern: "/repos/{owner}/{repo}/commits/{ref}/check-suites", OperationID: "checks/list-suites-for-ref", Auth: authSpecInstall, RepoScoped: true, Permission: "checks", Level: "read", Stub: true},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/check-suites/{check_suite_id}", OperationID: "checks/get-suite", Auth: authSpecInstall, RepoScoped: true, Permission: "checks", Level: "read", Stub: true},
			{Method: "POST", Pattern: "/repos/{owner}/{repo}/check-suites", OperationID: "checks/create-suite", Auth: authSpecInstall, RepoScoped: true, Permission: "checks", Level: "write", Stub: true},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/check-suites/{check_suite_id}/check-runs", OperationID: "checks/list-for-suite", Auth: authSpecInstall, RepoScoped: true, Permission: "checks", Level: "read", Stub: true},
			{Method: "POST", Pattern: "/repos/{owner}/{repo}/check-suites/{check_suite_id}/rerequest", OperationID: "checks/rerequest-suite", Auth: authSpecInstall, RepoScoped: true, Permission: "checks", Level: "write", Stub: true},

			{Method: "GET", Pattern: "/orgs/{org}/members", OperationID: "orgs/list-members", Auth: authSpecInstUser, OrgScoped: true, Permission: "members", Level: "read", Stub: true},
			{Method: "GET", Pattern: "/orgs/{org}/members/{username}", OperationID: "orgs/check-membership-for-user", Auth: authSpecInstUser, OrgScoped: true, Permission: "members", Level: "read", Stub: true},
			{Method: "GET", Pattern: "/orgs/{org}/teams", OperationID: "teams/list", Auth: authSpecInstUser, OrgScoped: true, Permission: "members", Level: "read", Stub: true},
			{Method: "GET", Pattern: "/orgs/{org}/teams/{team_slug}", OperationID: "teams/get-by-name", Auth: authSpecInstUser, OrgScoped: true, Permission: "members", Level: "read", Stub: true},
			{Method: "GET", Pattern: "/orgs/{org}/teams/{team_slug}/members", OperationID: "teams/list-members-in-org", Auth: authSpecInstUser, OrgScoped: true, Permission: "members", Level: "read", Stub: true},

			{Method: "GET", Pattern: "/orgs/{org}/actions/permissions", OperationID: "actions/get-github-actions-permissions-organization", Auth: authSpecInstUser, OrgScoped: true, Permission: "organization_administration", Level: "read", Stub: true},
			{Method: "PUT", Pattern: "/orgs/{org}/actions/permissions", OperationID: "actions/set-github-actions-permissions-organization", Auth: authSpecInstUser, OrgScoped: true, Permission: "organization_administration", Level: "write", Stub: true},
			{Method: "GET", Pattern: "/repos/{owner}/{repo}/actions/permissions", OperationID: "actions/get-github-actions-permissions-repository", Auth: authSpecInstUser, RepoScoped: true, Permission: "administration", Level: "read", Stub: true},
			{Method: "PUT", Pattern: "/repos/{owner}/{repo}/actions/permissions", OperationID: "actions/set-github-actions-permissions-repository", Auth: authSpecInstUser, RepoScoped: true, Permission: "administration", Level: "write", Stub: true},

			{Method: "PUT", Pattern: "/repos/{owner}/{repo}/contents/{path}", OperationID: "repos/create-or-update-file-contents", Auth: authSpecInstUser, RepoScoped: true, Permission: "contents", Level: "write", Stub: true},
		}
		// Attach handlers to implemented routes.
		for _, r := range routes {
			if r.Stub {
				r.Handler = func(rc *reqCtx) *apiError {
					return notImplemented(rc.route.Method, rc.route.Pattern)
				}
			} else {
				r.Handler = handlerFor(r.OperationID)
			}
			r.compile()
		}
		allRoutes = routes
	})
	return allRoutes
}

func handlerFor(op string) func(*reqCtx) *apiError {
	return func(rc *reqCtx) *apiError {
		switch op {
		case "apps/get-authenticated":
			return rc.f.handleGetApp(rc)
		case "apps/list-installations":
			return rc.f.handleListInstallations(rc)
		case "apps/get-installation":
			return rc.f.handleGetInstallation(rc)
		case "apps/create-installation-access-token":
			return rc.f.handleCreateInstallationToken(rc)
		case "apps/get-webhook-config-for-app":
			return rc.f.handleGetAppHookConfig(rc)
		case "apps/update-webhook-config-for-app":
			return rc.f.handleUpdateAppHookConfig(rc)
		case "apps/get-repo-installation":
			return rc.f.handleGetRepoInstallation(rc)
		case "apps/get-org-installation":
			return rc.f.handleGetOrgInstallation(rc)
		case "apps/list-repos-accessible-to-installation":
			return rc.f.handleListInstallationRepos(rc)
		case "apps/delete-token":
			return rc.f.handleDeleteAppToken(rc)
		case "apps/create-from-manifest":
			return rc.f.handleCreateFromManifest(rc)
		case "orgs/get":
			return rc.f.handleGetOrg(rc)
		case "orgs/list-app-installations":
			return rc.f.handleListOrgInstallations(rc)
		case "repos/list-for-org":
			return rc.f.handleListOrgRepos(rc)
		case "repos/create-in-org":
			return rc.f.handleCreateRepo(rc)
		case "repos/get":
			return rc.f.handleGetRepo(rc)
		case "repos/list-activities":
			return rc.f.handleListActivities(rc)
		case "users/get-authenticated":
			return rc.f.handleGetUser(rc)
		case "repos/get-branch":
			return rc.f.handleGetBranch(rc)
		case "git/get-ref":
			return rc.f.handleGetRef(rc)
		case "git/create-ref":
			return rc.f.handleCreateRef(rc)
		case "git/update-ref":
			return rc.f.handleUpdateRef(rc)
		case "git/delete-ref":
			return rc.f.handleDeleteRef(rc)
		case "repos/get-commit":
			return rc.f.handleGetCommit(rc)
		case "repos/get-content":
			return rc.f.handleGetContents(rc)
		case "repos/compare-commits":
			return rc.f.handleCompare(rc)
		case "git/get-tree":
			return rc.f.handleGetTree(rc)
		case "git/get-blob":
			return rc.f.handleGetBlob(rc)
		case "pulls/create":
			return rc.f.handleCreatePull(rc)
		case "pulls/list":
			return rc.f.handleListPulls(rc)
		case "pulls/get":
			return rc.f.handleGetPull(rc)
		case "pulls/update":
			return rc.f.handleUpdatePull(rc)
		case "pulls/list-files":
			return rc.f.handleListPullFiles(rc)
		case "pulls/list-commits":
			return rc.f.handleListPullCommits(rc)
		case "pulls/list-reviews":
			return rc.f.handleListPullReviews(rc)
		case "pulls/create-review":
			return rc.f.handleCreatePullReview(rc)
		case "pulls/merge":
			return rc.f.handleMergePull(rc)
		case "checks/create":
			return rc.f.handleCreateCheckRun(rc)
		case "checks/update":
			return rc.f.handleUpdateCheckRun(rc)
		case "checks/get":
			return rc.f.handleGetCheckRun(rc)
		case "checks/list-for-ref":
			return rc.f.handleListCheckRuns(rc)
		case "repos/get-repo-rulesets":
			return rc.f.handleListRepoRulesets(rc)
		case "repos/create-repo-ruleset":
			return rc.f.handleCreateRepoRuleset(rc)
		case "repos/get-repo-ruleset":
			return rc.f.handleGetRepoRuleset(rc)
		case "repos/update-repo-ruleset":
			return rc.f.handleUpdateRepoRuleset(rc)
		case "repos/delete-repo-ruleset":
			return rc.f.handleDeleteRepoRuleset(rc)
		case "repos/get-branch-rules":
			return rc.f.handleGetBranchRules(rc)
		case "repos/get-org-rulesets":
			return rc.f.handleListOrgRulesets(rc)
		case "repos/create-org-ruleset":
			return rc.f.handleCreateOrgRuleset(rc)
		case "repos/get-org-ruleset":
			return rc.f.handleGetOrgRuleset(rc)
		case "repos/update-org-ruleset":
			return rc.f.handleUpdateOrgRuleset(rc)
		case "repos/delete-org-ruleset":
			return rc.f.handleDeleteOrgRuleset(rc)
		case "repos/get-branch-protection":
			return rc.f.handleGetBranchProtection(rc)
		case "repos/list-webhooks":
			return rc.f.handleListWebhooks(rc)
		case "repos/create-webhook":
			return rc.f.handleCreateWebhook(rc)
		case "repos/get-webhook":
			return rc.f.handleGetWebhook(rc)
		case "repos/update-webhook":
			return rc.f.handleUpdateWebhook(rc)
		case "repos/delete-webhook":
			return rc.f.handleDeleteWebhook(rc)
		}
		return notImplemented(rc.route.Method, rc.route.Pattern)
	}
}

func (r *Route) compile() {
	segments := strings.Split(strings.Trim(r.Pattern, "/"), "/")
	var b strings.Builder
	b.WriteString("^")
	score := 0
	paramRe := regexp.MustCompile(`^\{([a-zA-Z0-9_]+)\}$`)
	wildcard := map[string]bool{"path": true, "ref": true, "basehead": true, "branch": true}
	names := []string{}
	for i, seg := range segments {
		b.WriteString("/")
		if m := paramRe.FindStringSubmatch(seg); m != nil {
			name := m[1]
			names = append(names, name)
			if wildcard[name] {
				b.WriteString("(.+)")
			} else {
				b.WriteString("([^/]+)")
			}
			score += 1
		} else {
			b.WriteString(regexp.QuoteMeta(seg))
			score += 100 + len(seg)
		}
		_ = i
	}
	b.WriteString("$")
	r.re = regexp.MustCompile(b.String())
	r.paramNames = names
	r.score = score
}

func matchRoute(method, path string) (*Route, map[string]string) {
	var best *Route
	var bestParams map[string]string
	for _, r := range routeTable() {
		if r.Method != method {
			continue
		}
		m := r.re.FindStringSubmatch(path)
		if m == nil {
			continue
		}
		params := map[string]string{}
		for i, name := range r.paramNames {
			params[name] = m[i+1]
		}
		if best == nil || r.score > best.score {
			best = r
			bestParams = params
		}
	}
	return best, bestParams
}

type bufferedWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newBufferedWriter() *bufferedWriter {
	return &bufferedWriter{header: make(http.Header)}
}

func (b *bufferedWriter) Header() http.Header { return b.header }
func (b *bufferedWriter) WriteHeader(status int) {
	if b.status == 0 {
		b.status = status
	}
}
func (b *bufferedWriter) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}

func (f *Fake) serveHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := requestID()
	w.Header().Set("X-GitHub-Request-Id", reqID)
	path := r.URL.Path
	switch {
	case strings.HasPrefix(path, "/_ghfake/v1/") || path == "/_ghfake/v1":
		f.handleControlHTTP(w, r)
	case path == "/api/v3" || strings.HasPrefix(path, "/api/v3/"):
		apiPath := strings.TrimPrefix(path, "/api/v3")
		if apiPath == "" {
			apiPath = "/"
		}
		f.handleAPIPath(w, r, apiPath)
	case path == "/login/oauth/authorize":
		f.handleOAuthAuthorize(w, r)
	case path == "/login/oauth/access_token":
		f.handleOAuthAccessToken(w, r)
	case path == "/login/device/code":
		f.handleOAuthDeviceCode(w, r)
	case isManifestNewPath(path):
		f.handleManifestNew(w, r)
	case isAppInstallNewPath(path):
		f.handleAppInstallNew(w, r)
	case isInstallationPagePath(path):
		f.handleInstallationPage(w, r)
	default:
		if f.isSmartHTTPPath(path) {
			f.handleSmartHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		writeAPIError(w, notFound())
	}
}

func (f *Fake) handleAPIPath(w http.ResponseWriter, r *http.Request, apiPath string) {
	route, params := matchRoute(r.Method, apiPath)
	if route == nil {
		writeAPIError(w, notFound())
		return
	}
	if v := r.Header.Get("X-GitHub-Api-Version"); v != "" && v != "2022-11-28" {
		writeAPIError(w, refusalBadAPIVersion())
		return
	}
	auth, apiErr := f.authenticateRequest(r, route)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	rc := &reqCtx{
		f:      f,
		r:      r,
		route:  route,
		params: params,
		auth:   auth,
		base:   "http://" + r.Host,
	}
	if r.TLS != nil {
		rc.base = "https://" + r.Host
	}
	buf := newBufferedWriter()
	buf.header.Set("X-GitHub-Request-Id", w.Header().Get("X-GitHub-Request-Id"))
	rc.w = buf

	var limit, remaining int
	var reset time.Time
	limited := false
	if auth.RateKey != "" {
		limit, remaining, reset, limited = f.peekRate(auth.RateKey)
	}
	if err := f.authorize(rc); err != nil {
		writeAPIError(buf, err)
	} else if kind, err := negotiateMedia(r, route.Media); err != nil {
		writeAPIError(buf, err)
	} else if limited {
		writeAPIError(buf, newAPIError(http.StatusForbidden, "API rate limit exceeded"))
	} else {
		rc.media = kind
		if err := route.Handler(rc); err != nil {
			buf.header = make(http.Header)
			buf.body.Reset()
			buf.status = 0
			buf.header.Set("X-GitHub-Request-Id", w.Header().Get("X-GitHub-Request-Id"))
			writeAPIError(buf, err)
		}
	}
	if buf.status == 0 {
		buf.status = http.StatusOK
	}
	// ETag and conditional GET for successful GET responses.
	if r.Method == http.MethodGet && buf.status >= 200 && buf.status < 300 {
		etag := etagFor(buf.body.Bytes())
		buf.header.Set("ETag", etag)
		if etagMatches(r.Header.Get("If-None-Match"), etag) {
			buf.status = http.StatusNotModified
			buf.body.Reset()
		}
	}
	// Rate limit headers and accounting. A 304 does not consume a request.
	if auth.RateKey != "" {
		if !limited {
			limit, remaining, reset = f.consumeRate(auth.RateKey, buf.status == http.StatusNotModified)
		}
		buf.header.Set("X-RateLimit-Limit", fmt.Sprintf("%d", limit))
		buf.header.Set("X-RateLimit-Remaining", fmt.Sprintf("%d", remaining))
		buf.header.Set("X-RateLimit-Reset", fmt.Sprintf("%d", reset.Unix()))
	}
	for k, vals := range buf.header {
		for _, v := range vals {
			w.Header().Set(k, v)
		}
	}
	w.WriteHeader(buf.status)
	if buf.status != http.StatusNotModified {
		_, _ = w.Write(buf.body.Bytes())
	}
}

func (f *Fake) rateBucketLocked(key string, now time.Time) *RateLimit {
	rl := f.store.state.RateLimits[key]
	if rl == nil {
		rl = &RateLimit{Limit: defaultRateLimit, Remaining: defaultRateLimit, Reset: now.Add(rateLimitWindow)}
		f.store.state.RateLimits[key] = rl
	}
	if !now.Before(rl.Reset) {
		rl.Remaining = rl.Limit
		rl.Reset = now.Add(rateLimitWindow)
	}
	return rl
}

func (f *Fake) peekRate(key string) (int, int, time.Time, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.nowFunc()
	rl := f.rateBucketLocked(key, now)
	_ = f.persistLocked()
	return rl.Limit, rl.Remaining, rl.Reset, rl.Remaining <= 0
}

// SetRateLimit stages a primary rate-limit bucket in-process for tests. The
// key may be a token string (hashed to its rate key) or a raw rate key.
func (f *Fake) SetRateLimit(key string, limit, remaining int, reset time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rk := key
	if rec := f.store.state.Tokens[hashToken(key)]; rec != nil && rec.RateKey != "" {
		rk = rec.RateKey
	}
	if limit <= 0 {
		limit = defaultRateLimit
	}
	f.store.state.RateLimits[rk] = &RateLimit{Limit: limit, Remaining: remaining, Reset: reset}
	_ = f.persistLocked()
}

func (f *Fake) consumeRate(key string, skip bool) (int, int, time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.nowFunc()
	rl := f.rateBucketLocked(key, now)
	if !skip {
		if rl.Remaining > 0 {
			rl.Remaining--
		}
	}
	_ = f.persistLocked()
	return rl.Limit, rl.Remaining, rl.Reset
}

func routePermissionAllowed(perms map[string]string, r *Route) bool {
	if permissionAtLeast(perms, r.Permission, r.Level) {
		return true
	}
	return r.AltPermission != "" && permissionAtLeast(perms, r.AltPermission, r.AltLevel)
}

func refusalRoutePermission(r *Route) *apiError {
	e := newAPIError(http.StatusForbidden, "Resource not accessible by integration")
	header := fmt.Sprintf("%s=%s", r.Permission, r.Level)
	if r.AltPermission != "" {
		header = fmt.Sprintf("%s=%s; %s", r.AltPermission, r.AltLevel, header)
	}
	e.Headers = map[string]string{"X-Accepted-GitHub-Permissions": header}
	return e
}

func (f *Fake) authorize(rc *reqCtx) *apiError {
	r := rc.route
	a := rc.auth
	// App user-to-server tokens work on GET /user and on check-run routes under
	// GitHub's rule: the App's permission, the person's own repo access and an
	// active installation covering the repo must all allow it. Every other route
	// stays refused; the fake is stricter than GitHub there (#238).
	userCheckRoute := a.Kind == authUser && a.UserOAuth && r.Auth == authSpecInstall && strings.HasPrefix(r.OperationID, "checks/")
	if a.Kind == authUser && a.UserOAuth && r.OperationID != "users/get-authenticated" && !userCheckRoute {
		return refusalNotAccessible
	}
	if r.Auth == authSpecAppBasic {
		if a.Kind != authAppBasic || a.ClientID != rc.params["client_id"] {
			return refusalNotFound
		}
		return nil
	}
	if r.Auth == authSpecNone {
		if a.Kind != authNone {
			return refusalNotAccessible
		}
		return nil
	}
	// Token kind checks.
	switch r.Auth {
	case authSpecAppJWT:
		if a.Kind != authAppJWT {
			return refusalBadJWT
		}
	case authSpecInstall:
		if a.Kind == authAppJWT {
			return refusalJWTOntInstalled
		}
		if a.Kind == authUser {
			if strings.HasPrefix(r.OperationID, "checks/") {
				if !userCheckRoute {
					return refusalUserCheckRun
				}
			} else {
				return refusalNotAccessible
			}
		}
	case authSpecUser:
		if a.Kind != authUser {
			if a.Kind == authAppJWT {
				return refusalJWTOntInstalled
			}
			return refusalNotAccessible
		}
	case authSpecInstUser:
		if a.Kind == authAppJWT {
			return refusalJWTOntInstalled
		}
	}

	// App user-to-server check-run routes also need the App's own permission.
	if userCheckRoute && !routePermissionAllowed(a.AppPermissions, r) {
		return refusalRoutePermission(r)
	}

	// Permission check for App JWT routes against the App's own grants.
	if a.Kind == authAppJWT {
		if !routePermissionAllowed(a.AppPermissions, r) {
			return refusalRoutePermission(r)
		}
		if r.Permission != "" && r.Level == "admin" {
			return refusalRoutePermission(r)
		}
	}

	if r.RepoScoped {
		owner, repoName := rc.params["owner"], rc.params["repo"]
		f.mu.Lock()
		repo := f.repoByOwnerNameLocked(owner, repoName)
		var repoCopy *Repo
		if repo != nil {
			c := *repo
			repoCopy = &c
		}
		var instCopy *Installation
		if a.Kind == authInstallation {
			if inst := f.store.state.Installations[a.InstallationID]; inst != nil {
				c := *inst
				c.Permissions = copyPermissions(inst.Permissions)
				instCopy = &c
			}
		}
		var tokenCopy TokenRecord
		if a.Kind == authInstallation {
			tokenCopy = TokenRecord{
				Kind:           "installation",
				InstallationID: a.InstallationID,
				AppID:          a.AppID,
				Permissions:    a.Permissions,
				AllRepos:       a.AllRepos,
				RepoIDs:        make([]int64, 0, len(a.RepoIDs)),
			}
			for id := range a.RepoIDs {
				tokenCopy.RepoIDs = append(tokenCopy.RepoIDs, id)
			}
		}
		var role string
		if a.Kind == authUser && repoCopy != nil {
			role = effectiveRepoRoleLocked(f.store.state, repoCopy, a.UserLogin)
		}
		scopeOK := true
		if a.Kind == authInstallation {
			scopeOK = repoCopy != nil && instCopy != nil &&
				installationCoversRepoLocked(instCopy, repoCopy) &&
				tokenCoversRepoLocked(f.store.state, &tokenCopy, repoCopy)
		}
		var (
			userInstFound     bool
			userInstSuspended bool
			userInstPerms     map[string]string
		)
		if userCheckRoute && repoCopy != nil {
			for _, inst := range f.store.state.Installations {
				if inst.AppID != a.AppID || lower(inst.Account) != lower(repoCopy.Owner) ||
					!installationCoversRepoLocked(inst, repoCopy) {
					continue
				}
				if inst.Suspended {
					userInstSuspended = true
					continue
				}
				userInstFound = true
				userInstPerms = copyPermissions(inst.Permissions)
				break
			}
		}
		f.mu.Unlock()

		if repoCopy == nil {
			return refusalNotFound
		}
		switch a.Kind {
		case authInstallation:
			if !scopeOK {
				return refusalNotFound
			}
			if !routePermissionAllowed(a.Permissions, r) {
				return refusalRoutePermission(r)
			}
		case authUser:
			if role == "" {
				return refusalNotFound
			}
			if !roleAtLeast(role, r.Level) {
				return refusalRoutePermission(r)
			}
			if userCheckRoute {
				if !userInstFound {
					if userInstSuspended {
						return refusalInstallSuspended
					}
					return refusalNotFound
				}
				if !routePermissionAllowed(userInstPerms, r) {
					return refusalRoutePermission(r)
				}
			}
		case authAppJWT:
			// Repo existence and App permission already checked.
		}
	}

	if r.OrgScoped {
		org := rc.params["org"]
		f.mu.Lock()
		orgObj := f.orgLocked(org)
		var instCopy *Installation
		var orgRole string
		if a.Kind == authInstallation {
			if inst := f.store.state.Installations[a.InstallationID]; inst != nil {
				c := *inst
				c.Permissions = copyPermissions(inst.Permissions)
				instCopy = &c
			}
			if !routePermissionAllowed(a.Permissions, r) && a.Kind == authInstallation {
				// Defer the permission refusal until after existence checks.
			}
		}
		if a.Kind == authUser {
			orgRole = orgRoleLocked(f.store.state, org, a.UserLogin)
		}
		f.mu.Unlock()
		if orgObj == nil {
			return refusalNotFound
		}
		switch a.Kind {
		case authInstallation:
			if instCopy == nil || lower(instCopy.Account) != lower(org) {
				return refusalNotFound
			}
			if !routePermissionAllowed(a.Permissions, r) {
				return refusalRoutePermission(r)
			}
		case authUser:
			if orgRole == "" {
				return refusalNotFound
			}
			if !roleAtLeast(orgRole, r.Level) {
				return refusalRoutePermission(r)
			}
			// GitHub requires an organization owner for the org App
			// installation list; lower org roles (including admin) are refused.
			if r.OperationID == "orgs/list-app-installations" && orgRole != "owner" {
				return refusalRoutePermission(r)
			}
		case authAppJWT:
			// org exists; App permission checked above.
		}
	}

	// Non-repo, non-org installation routes still need permission checks.
	if a.Kind == authInstallation && !r.RepoScoped && !r.OrgScoped {
		if !routePermissionAllowed(a.Permissions, r) {
			return refusalRoutePermission(r)
		}
	}
	return nil
}

// ---- Request body strict validation against the slice ----

type operationBodySpec struct {
	props map[string]any
}

var (
	specOnce     sync.Once
	specOps      map[string]*operationBodySpec
	specDoc      map[string]any
	specParseErr error
)

func loadSpec() {
	specOnce.Do(func() {
		var doc map[string]any
		if err := json.Unmarshal(specSliceJSON, &doc); err != nil {
			specParseErr = err
			return
		}
		specDoc = doc
		specOps = map[string]*operationBodySpec{}
		paths, _ := doc["paths"].(map[string]any)
		for _, rawItem := range paths {
			item, _ := rawItem.(map[string]any)
			for _, rawOp := range item {
				op, ok := rawOp.(map[string]any)
				if !ok {
					continue
				}
				id, _ := op["operationId"].(string)
				if id == "" {
					continue
				}
				spec := &operationBodySpec{}
				if rb, ok := op["requestBody"]; ok {
					rb = resolveSpecRef(doc, rb)
					if rbMap, ok := rb.(map[string]any); ok {
						if content, ok := rbMap["content"].(map[string]any); ok {
							if mt, ok := content["application/json"].(map[string]any); ok {
								sch := resolveSpecRef(doc, mt["schema"])
								if schMap, ok := sch.(map[string]any); ok {
									if props, ok := schMap["properties"].(map[string]any); ok {
										spec.props = props
									}
								}
							}
						}
					}
				}
				specOps[id] = spec
			}
		}
	})
}

func resolveSpecRef(doc map[string]any, v any) any {
	for depth := 0; depth < 20; depth++ {
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}
		ref, _ := m["$ref"].(string)
		if ref == "" || !strings.HasPrefix(ref, "#/") {
			return v
		}
		var cur any = doc
		for _, part := range strings.Split(ref[2:], "/") {
			part = strings.ReplaceAll(part, "~1", "/")
			part = strings.ReplaceAll(part, "~0", "~")
			curMap, ok := cur.(map[string]any)
			if !ok {
				return v
			}
			cur = curMap[part]
		}
		v = cur
	}
	return v
}

func readBodyRaw(r *http.Request) (map[string]json.RawMessage, *apiError) {
	data, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		return nil, newAPIError(http.StatusBadRequest, "Problems parsing JSON")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]json.RawMessage{}, nil
	}
	var obj map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, newAPIError(http.StatusBadRequest, "Problems parsing JSON")
	}
	if dec.More() {
		return nil, newAPIError(http.StatusBadRequest, "Problems parsing JSON")
	}
	return obj, nil
}

func decodeStrictBody(rc *reqCtx, implemented map[string]bool) (map[string]json.RawMessage, *apiError) {
	raw, err := readBodyRaw(rc.r)
	if err != nil {
		return nil, err
	}
	if routeHasRequestBody(rc.route.OperationID) {
		if e := validateBodyKeys(rc.route.OperationID, raw, implemented, ""); e != nil {
			return nil, e
		}
	}
	return raw, nil
}

func routeHasRequestBody(op string) bool {
	loadSpec()
	sp := specOps[op]
	return sp != nil && sp.props != nil
}

func validateBodyKeys(op string, raw map[string]json.RawMessage, implemented map[string]bool, prefix string) *apiError {
	loadSpec()
	if specParseErr != nil {
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	sp := specOps[op]
	if sp == nil || sp.props == nil {
		if len(raw) > 0 {
			for k := range raw {
				return validationError(fmt.Sprintf("%q is not a permitted key", k))
			}
		}
		return nil
	}
	for key := range raw {
		if _, ok := sp.props[key]; !ok {
			return validationError(fmt.Sprintf("%q is not a permitted key", key),
				apiErrorItem{Resource: "Field", Field: key, Code: "invalid"})
		}
		if !implemented[key] {
			name := key
			if prefix != "" {
				name = prefix + "." + key
			}
			return notImplementedField(op, name)
		}
	}
	return nil
}

func decodeStrictNested(op string, parent string, raw json.RawMessage, implemented map[string]bool) (map[string]json.RawMessage, *apiError) {
	loadSpec()
	sp := specOps[op]
	if sp == nil || sp.props == nil {
		return nil, nil
	}
	parentSchema, ok := sp.props[parent]
	if !ok {
		return nil, validationError(fmt.Sprintf("%q is not a permitted key", parent))
	}
	sch := resolveSpecRef(specDoc, parentSchema)
	schMap, _ := sch.(map[string]any)
	props, _ := schMap["properties"].(map[string]any)
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, newAPIError(http.StatusBadRequest, "Problems parsing JSON")
	}
	for key := range obj {
		if props == nil {
			return nil, validationError(fmt.Sprintf("%q is not a permitted key", key))
		}
		if _, ok := props[key]; !ok {
			return nil, validationError(fmt.Sprintf("%q is not a permitted key", key),
				apiErrorItem{Resource: "Field", Field: prefixField(parent, key), Code: "invalid"})
		}
		if !implemented[key] {
			return nil, notImplementedField(op, prefixField(parent, key))
		}
	}
	return obj, nil
}

func prefixField(parent, key string) string {
	if parent == "" {
		return key
	}
	return parent + "." + key
}
