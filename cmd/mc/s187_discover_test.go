package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

func TestS18712_InitBranchDiscoveryUsesRepoRouteAndSurfacesReadGaps(t *testing.T) {
	env := ghfaketest.Start(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "app", true)
	env.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	inst := env.InstallApp(t, app, "acme", nil, nil)
	userToken := env.Token(t, "alice")
	orgBody := map[string]any{
		"name": "release-org", "target": "branch", "enforcement": "active",
		"bypass_actors": []any{},
		"conditions": map[string]any{
			"ref_name":        map[string]any{"include": []string{"refs/heads/release"}, "exclude": []string{}},
			"repository_name": map[string]any{"include": []string{"app"}, "exclude": []string{}},
		},
		"rules": []any{map[string]any{"type": "deletion"}},
	}
	data, _ := json.Marshal(orgBody)
	status, resp := s129HTTP(t, env, "POST", "/orgs/acme/rulesets", userToken, data)
	if status != http.StatusCreated {
		t.Fatalf("seed org release ruleset = %d %s", status, resp)
	}

	client, err := gh.New(env.APIURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	appClient, err := client.NewAppClient(s127AppSigner(t, app), strconv.FormatInt(app.ID, 10))
	if err != nil {
		t.Fatal(err)
	}

	inner := env.Fake.Handler()
	orgRouteHits := 0
	wrapped := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v3/orgs/acme/rulesets") {
			orgRouteHits++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
			return
		}
		inner.ServeHTTP(w, r)
	}))
	defer wrapped.Close()
	wrappedAPI, err := gh.New(wrapped.URL+"/api/v3/", nil)
	if err != nil {
		t.Fatal(err)
	}
	branches, err := discoverInitBranches(context.Background(),
		initDoctorTokens{api: wrappedAPI, appClient: appClient}, inst.ID, "acme", "app", nil)
	if err != nil {
		t.Fatalf("discover via repo route: %v", err)
	}
	if orgRouteHits != 0 {
		t.Errorf("discoverInitBranches called org ruleset route %d times, want 0", orgRouteHits)
	}
	if strings.Join(branches, ",") != "main,release" {
		t.Errorf("discovered branches = %v, want main,release from repo-route org ruleset detail", branches)
	}

	// A detail read failure is surfaced (not silently skipped) and keeps the
	// partial branch list so the caller can still run the advisory report.
	failDetail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v3/repos/acme/app/rulesets/") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
			return
		}
		inner.ServeHTTP(w, r)
	}))
	defer failDetail.Close()
	failAPI, err := gh.New(failDetail.URL+"/api/v3/", nil)
	if err != nil {
		t.Fatal(err)
	}
	branches, err = discoverInitBranches(context.Background(),
		initDoctorTokens{api: failAPI, appClient: appClient}, inst.ID, "acme", "app", nil)
	if err == nil || !strings.Contains(err.Error(), "could not read a ruleset detail") {
		t.Errorf("failed detail discovery err = %v, want surfaced ruleset detail read error", err)
	}
	if strings.Join(branches, ",") != "main" {
		t.Errorf("partial discovered branches = %v, want main preserved before the failed detail", branches)
	}
}
