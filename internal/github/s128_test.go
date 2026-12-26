package github_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

func TestS_128_ReadLayerParsesAndCaps(t *testing.T) {
	ctx := context.Background()
	var lastAuth string
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/acme/app", func(w http.ResponseWriter, r *http.Request) {
		lastAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":7,"name":"app","full_name":"acme/app","private":true,"default_branch":"main","owner":{"login":"acme"}}`))
	})
	mux.HandleFunc("/orgs/acme", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":3,"login":"acme","plan":{"name":"team","space":1,"private_repos":10}}`))
	})
	mux.HandleFunc("/repos/acme/app/rulesets", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("includes_parents") != "true" {
			t.Errorf("includes_parents = %q, want true", r.URL.Query().Get("includes_parents"))
		}
		w.Header().Set("Content-Type", "application/json")
		// Real GitHub list summaries omit conditions, rules and bypass_actors.
		_, _ = w.Write([]byte(`[
			{"id":1,"name":"repo","target":"branch","source_type":"Repository","source":"acme/app","enforcement":"active"},
			{"id":2,"name":"org","target":"branch","source_type":"Organization","source":"acme","enforcement":"active"}
		]`))
	})
	mux.HandleFunc("/repos/acme/app/rulesets/1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":1,"name":"repo","target":"branch","source_type":"Repository","source":"acme/app","enforcement":"active",
			 "bypass_actors":[],
			 "conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"]}},
			 "rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"merge-checkers","integration_id":42}],"strict_required_status_checks_policy":false}}]}`))
	})
	mux.HandleFunc("/orgs/acme/rulesets/2", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":2,"name":"org","target":"branch","source_type":"Organization","source":"acme","enforcement":"active",
			 "conditions":{"ref_name":{"include":["~ALL"]},"repository_name":{"include":["~ALL"]}},
			 "rules":[{"type":"deletion"}]}`))
	})
	mux.HandleFunc("/repos/acme/app/rules/branches/main", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"merge-checkers","integration_id":42}],"strict_required_status_checks_policy":false},"ruleset_source_type":"Repository","ruleset_source":"acme/app","ruleset_id":1}]`))
	})
	mux.HandleFunc("/repos/acme/app/branches/main/protection", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"main","required_status_checks":{"strict":true,"contexts":["legacy"],"checks":[{"context":"merge-checkers","app_id":42}]},"enforce_admins":{"enabled":true},"required_pull_request_reviews":{"bypass_pull_request_allowances":{"users":[],"teams":[],"apps":[]}},"allow_force_pushes":{"enabled":false},"allow_deletions":{"enabled":false}}`))
	})
	mux.HandleFunc("/repos/acme/app/branches/dev/protection", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"Branch not protected"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client, err := gh.New(srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	ic, err := client.InstallationClient("ghs_secret_token_value")
	if err != nil {
		t.Fatal(err)
	}
	repo, err := ic.GetRepo(ctx, "acme", "app")
	if err != nil || !repo.Private || repo.DefaultBranch != "main" || repo.Owner != "acme" {
		t.Fatalf("GetRepo = %+v err=%v", repo, err)
	}
	if lastAuth != "Bearer ghs_secret_token_value" {
		t.Errorf("Authorization = %q", lastAuth)
	}
	org, err := ic.GetOrg(ctx, "acme")
	if err != nil || org.Login != "acme" || org.Plan == nil || org.Plan.Name != "team" {
		t.Fatalf("GetOrg = %+v err=%v", org, err)
	}
	rulesets, _, err := ic.ListRepoRulesets(ctx, "acme", "app", true)
	if err != nil || len(rulesets) != 2 {
		t.Fatalf("ListRepoRulesets = %+v err=%v", rulesets, err)
	}
	for i, rs := range rulesets {
		if !rs.ConditionsAbsent || !rs.RulesAbsent || rs.FullyRead() {
			t.Errorf("list summary[%d] = %+v, want conditions/rules marked absent", i, rs)
		}
		if rs.BypassActors != nil {
			t.Errorf("list summary[%d] bypass actors = %v, want nil (omitted)", i, rs.BypassActors)
		}
	}
	repoRS, _, err := ic.GetRepoRuleset(ctx, "acme", "app", 1, false)
	if err != nil || !repoRS.FullyRead() {
		t.Fatalf("GetRepoRuleset = %+v err=%v", repoRS, err)
	}
	if repoRS.BypassActors == nil || len(*repoRS.BypassActors) != 0 {
		t.Errorf("repo bypass actors = %v, want present empty", repoRS.BypassActors)
	}
	if len(repoRS.Rules) != 3 || repoRS.Rules[2].RequiredChecks == nil || len(repoRS.Rules[2].RequiredChecks.Checks) != 1 {
		t.Fatalf("rules decoded = %+v", repoRS.Rules)
	}
	check := repoRS.Rules[2].RequiredChecks.Checks[0]
	if check.Context != "merge-checkers" || check.IntegrationID == nil || *check.IntegrationID != 42 {
		t.Errorf("required check = %+v", check)
	}
	orgRS, _, err := ic.GetOrgRuleset(ctx, "acme", 2)
	if err != nil || !orgRS.FullyRead() {
		t.Fatalf("GetOrgRuleset = %+v err=%v", orgRS, err)
	}
	if orgRS.BypassActors != nil {
		t.Errorf("org bypass actors = %v, want nil (omitted)", orgRS.BypassActors)
	}
	if orgRS.Conditions.RefName == nil || len(orgRS.Conditions.RefName.Include) != 1 || orgRS.Conditions.RefName.Include[0] != "~ALL" {
		t.Errorf("org conditions = %+v", orgRS.Conditions)
	}
	if orgRS.Conditions.RepositoryName == nil || len(orgRS.Conditions.RepositoryName.Include) != 1 || orgRS.Conditions.RepositoryName.Include[0] != "~ALL" {
		t.Errorf("org repository conditions = %+v", orgRS.Conditions.RepositoryName)
	}
	rules, _, err := ic.GetBranchRules(ctx, "acme", "app", "main")
	if err != nil || len(rules) != 1 || rules[0].RequiredChecks == nil {
		t.Fatalf("GetBranchRules = %+v err=%v", rules, err)
	}
	bp, _, err := ic.GetBranchProtection(ctx, "acme", "app", "main")
	if err != nil || bp.RequiredStatusChecks == nil || len(bp.RequiredStatusChecks.Checks) != 2 {
		t.Fatalf("GetBranchProtection = %+v err=%v", bp, err)
	}
	if bp.EnforceAdmins == nil || !*bp.EnforceAdmins || bp.AllowForcePushes == nil || *bp.AllowForcePushes || bp.AllowDeletions == nil || *bp.AllowDeletions {
		t.Errorf("branch protection flags = %+v", bp)
	}
	if _, _, err := ic.GetBranchProtection(ctx, "acme", "app", "dev"); !gh.IsNotFound(err) {
		t.Errorf("dev protection err = %v, want 404", err)
	}
	// Clear removes the token and refuses further calls.
	ic.Clear()
	before := lastAuth
	if _, err := ic.GetRepo(ctx, "acme", "app"); err == nil {
		t.Error("GetRepo after Clear succeeded")
	}
	if lastAuth != before {
		t.Error("cleared client made a request")
	}
	// Admin-token plan read is separate from installation read.
	admin, err := client.AdminClient([]byte("admin_secret_value"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := admin.GetOrgPlan(ctx, "acme")
	if err != nil || plan.Name != "team" {
		t.Fatalf("GetOrgPlan = %+v err=%v", plan, err)
	}
	seenAuth := ""
	mux.HandleFunc("/orgs/noplan", func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"id":1,"login":"noplan"}`))
	})
	if _, err := admin.GetOrgPlan(ctx, "noplan"); err == nil {
		t.Error("GetOrgPlan without plan succeeded")
	}
	if seenAuth != "Bearer admin_secret_value" {
		t.Errorf("admin auth = %q", seenAuth)
	}
	admin.Clear()
	if _, err := admin.GetOrgPlan(ctx, "acme"); err == nil {
		t.Error("GetOrgPlan after Clear succeeded")
	}
}

func TestS_128_ReadLayerErrorsAndPaginationGuards(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		status int
		check  func(error) bool
	}{
		{"401", 401, gh.IsUnauthorized},
		{"403", 403, gh.IsForbidden},
		{"404", 404, gh.IsNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"message":"refused"}`))
			}))
			defer srv.Close()
			c, _ := gh.New(srv.URL+"/", nil)
			ic, _ := c.InstallationClient("tok")
			_, err := ic.GetRepo(ctx, "acme", "app")
			if err == nil || !tc.check(err) || gh.StatusOf(err) != tc.status {
				t.Errorf("err = %v status=%d", err, gh.StatusOf(err))
			}
		})
	}

	t.Run("malformed json", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"broken":`))
		}))
		defer srv.Close()
		c, _ := gh.New(srv.URL+"/", nil)
		ic, _ := c.InstallationClient("tok")
		if _, err := ic.GetRepo(ctx, "acme", "app"); err == nil {
			t.Error("malformed repo JSON succeeded")
		}
		if _, _, err := ic.GetBranchRules(ctx, "acme", "app", "main"); err == nil {
			t.Error("malformed branch rules JSON succeeded")
		}
	})

	t.Run("body cap", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"login":"` + strings.Repeat("a", int(gh.MaxResponseBytes)+10) + `"}`))
		}))
		defer srv.Close()
		c, _ := gh.New(srv.URL+"/", nil)
		ic, _ := c.InstallationClient("tok")
		if _, err := ic.GetOrg(ctx, "acme"); !errors.Is(err, gh.ErrResponseTooLarge) {
			t.Errorf("oversized org err = %v, want ErrResponseTooLarge", err)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		defer func() { close(release); srv.Close() }()
		c, _ := gh.New(srv.URL+"/", &http.Client{Timeout: 50 * time.Millisecond})
		ic, _ := c.InstallationClient("tok")
		if _, err := ic.GetRepo(ctx, "acme", "app"); err == nil {
			t.Error("timed-out read succeeded")
		}
	})

	t.Run("redirect refused", func(t *testing.T) {
		var hits atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
		defer target.Close()
		src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/x", http.StatusFound)
		}))
		defer src.Close()
		c, _ := gh.New(src.URL+"/", nil)
		ic, _ := c.InstallationClient("tok")
		if _, err := ic.GetRepo(ctx, "acme", "app"); err == nil {
			t.Error("redirected read succeeded")
		}
		if hits.Load() != 0 {
			t.Errorf("redirect target hit %d times", hits.Load())
		}
	})

	t.Run("pagination loop guard", func(t *testing.T) {
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.Header().Set("Link", `<`+r.URL.String()+`>; rel="next"`)
			_, _ = w.Write([]byte(`[{"id":1,"name":"r","enforcement":"active"}]`))
		}))
		defer srv.Close()
		c, _ := gh.New(srv.URL+"/", nil)
		ic, _ := c.InstallationClient("tok")
		_, _, err := ic.ListRepoRulesets(ctx, "acme", "app", false)
		if err == nil || !strings.Contains(err.Error(), "pagination loop") {
			t.Errorf("pagination loop err = %v", err)
		}
		if requests.Load() > 2 {
			t.Errorf("pagination loop made %d requests", requests.Load())
		}
	})

	t.Run("pagination page bound", func(t *testing.T) {
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := requests.Add(1)
			w.Header().Set("Link", `<`+nextPageURL(r, int(n)+1)+`>; rel="next"`)
			_, _ = w.Write([]byte(`[{"id":1,"name":"r","enforcement":"active"}]`))
		}))
		defer srv.Close()
		c, _ := gh.New(srv.URL+"/", nil)
		ic, _ := c.InstallationClient("tok")
		_, _, err := ic.ListRepoRulesets(ctx, "acme", "app", false)
		if err == nil || !strings.Contains(err.Error(), "exceeded") {
			t.Errorf("pagination bound err = %v", err)
		}
		if got := requests.Load(); got != 100 {
			t.Errorf("pagination bound requests = %d, want 100", got)
		}
	})

	t.Run("pagination foreign link refused", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Link", `<https://evil.example/steal>; rel="next"`)
			_, _ = w.Write([]byte(`[{"id":1,"name":"r","enforcement":"active"}]`))
		}))
		defer srv.Close()
		c, _ := gh.New(srv.URL+"/", nil)
		ic, _ := c.InstallationClient("tok")
		_, _, err := ic.ListRepoRulesets(ctx, "acme", "app", false)
		if err == nil || !strings.Contains(err.Error(), "leaves the configured API base") {
			t.Errorf("foreign link err = %v", err)
		}
	})

	t.Run("pagination follows next page", func(t *testing.T) {
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := requests.Add(1)
			if n == 1 {
				w.Header().Set("Link", `<`+"/repos/acme/app/rulesets?page=2&per_page=100"+`>; rel="next"`)
				_, _ = w.Write([]byte(`[{"id":1,"name":"one","enforcement":"active"}]`))
				return
			}
			_, _ = w.Write([]byte(`[{"id":2,"name":"two","enforcement":"active"}]`))
		}))
		defer srv.Close()
		c, _ := gh.New(srv.URL+"/", nil)
		ic, _ := c.InstallationClient("tok")
		list, _, err := ic.ListRepoRulesets(ctx, "acme", "app", false)
		if err != nil || len(list) != 2 || list[1].ID != 2 {
			t.Fatalf("paginated = %+v err=%v", list, err)
		}
	})
}

func TestS_128_RulesetUnmodelledConditionsAndDetailErrors(t *testing.T) {
	ctx := context.Background()
	mux := http.NewServeMux()
	mux.HandleFunc("/orgs/acme/rulesets/5", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":5,"name":"by-id","target":"branch","source_type":"Organization","source":"acme","enforcement":"active",
			"conditions":{"ref_name":{"include":["~ALL"]},"repository_id":{"repository_ids":[7,8]}},
			"rules":[{"type":"deletion"}]}`))
	})
	mux.HandleFunc("/repos/acme/app/rulesets/6", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"Not Found"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client, err := gh.New(srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	ic, err := client.InstallationClient("tok")
	if err != nil {
		t.Fatal(err)
	}
	rs, _, err := ic.GetOrgRuleset(ctx, "acme", 5)
	if err != nil {
		t.Fatal(err)
	}
	if rs.ConditionsAbsent || rs.RulesAbsent {
		t.Errorf("detail flagged absent: %+v", rs)
	}
	if rs.FullyRead() {
		t.Errorf("repository_id condition treated as fully modelled: %+v", rs)
	}
	if len(rs.UnmodelledConditions) != 1 || rs.UnmodelledConditions[0] != "repository_id" {
		t.Errorf("unmodelled conditions = %v, want [repository_id]", rs.UnmodelledConditions)
	}
	if _, _, err := ic.GetRepoRuleset(ctx, "acme", "app", 6, false); !gh.IsNotFound(err) {
		t.Errorf("detail 404 err = %v, want not found", err)
	}
	if _, _, err := ic.GetOrgRuleset(ctx, "acme", 0); err == nil {
		t.Error("GetOrgRuleset accepted id 0")
	}
}

func nextPageURL(r *http.Request, page int) string {
	return "http://" + r.Host + r.URL.Path + "?page=" + strconv.Itoa(page)
}

func TestS_128_AppOrgAndInstallationReads(t *testing.T) {
	env := ghfaketest.Start(t)
	env.CreateOrg(t, "acme")
	env.CreateRepo(t, "acme", "app", true)
	fakeApp := env.NewApp(t, ghfaketest.DesignPermissions())
	inst := env.InstallApp(t, fakeApp, "acme", nil, nil)
	client, err := gh.New(env.APIURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	appClient, err := client.NewAppClient(appSignerFrom(t, fakeApp), strconv.FormatInt(fakeApp.ID, 10))
	if err != nil {
		t.Fatal(err)
	}
	orgInst, err := appClient.OrgInstallation(context.Background(), "acme")
	if err != nil || orgInst.GetID() != inst.ID {
		t.Fatalf("OrgInstallation = %+v err=%v", orgInst, err)
	}
	got, err := appClient.GetInstallation(context.Background(), inst.ID)
	if err != nil || got.GetID() != inst.ID || got.GetAccount().GetLogin() != "acme" || got.GetSuspendedAt().IsZero() == false {
		t.Fatalf("GetInstallation = %+v err=%v", got, err)
	}
	if _, err := appClient.OrgInstallation(context.Background(), "missing"); !gh.IsNotFound(err) {
		t.Errorf("OrgInstallation missing err = %v, want 404", err)
	}
	if _, err := appClient.GetInstallation(context.Background(), 999999); !gh.IsNotFound(err) {
		t.Errorf("GetInstallation missing err = %v, want 404", err)
	}
}
