//go:build e2e

package stack

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/policystore"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

type s235Install struct {
	name         string
	org          string
	st           *devstacktest.Stack
	baseURL      string
	appPool      *pgxpool.Pool
	readToken    string
	proposeToken string
	policyHash   string
	proposalID   string
}

func s235StartInstall(t *testing.T, org string) *s235Install {
	t.Helper()
	st := devstacktest.StartStack(t, devstacktest.Options{
		Bin:   mcBin,
		Root:  repoRootDir,
		Roles: []string{"serve"},
	})
	sf := st.File()
	if sf.App == nil || sf.App.URL == "" {
		t.Fatalf("install %s has no app URL", org)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	appDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatalf("app DSN: %v", err)
	}
	pool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatalf("open app pool: %v", err)
	}
	t.Cleanup(pool.Close)
	personID, err := keys.NewPersonID()
	if err != nil {
		t.Fatalf("NewPersonID: %v", err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin person seed: %v", err)
	}
	if _, err := keys.NewWriter(nil).AddPerson(ctx, tx, org, "init", personID, []string{facts.RoleAdmin}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("AddPerson %s: %v", org, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit person seed: %v", err)
	}
	quorum := 1
	policy := checks.M1Policy([]string{personID}, []string{org + "/app"})
	policy.Governance = &engine.Governance{Admins: []string{personID}, AdminQuorum: &quorum}
	policyHash, err := policystore.SeedFirst(ctx, pool, events.NewLog(flow.Projectors()...), policystore.Seed{
		Org: org, Actor: "init", Policy: policy,
	})
	if err != nil {
		t.Fatalf("SeedFirst %s: %v", org, err)
	}
	readToken, err := apitest.IssueToken(ctx, pool, org, api.ScopeRead, "e2e-separation", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken read %s: %v", org, err)
	}
	proposeToken, err := apitest.IssueToken(ctx, pool, org, api.ScopePropose, "e2e-separation", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken propose %s: %v", org, err)
	}
	st.AddRedactSecret(readToken)
	st.AddRedactSecret(proposeToken)
	inst := &s235Install{
		name: sf.Name, org: org, st: st, baseURL: strings.TrimRight(sf.App.URL, "/"),
		appPool: pool, readToken: readToken, proposeToken: proposeToken, policyHash: policyHash,
	}
	if resp, data := inst.request(t, http.MethodGet, "/v1/policy", inst.readToken, nil, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("%s seeded policy status=%d body=%s", org, resp.StatusCode, data)
	}
	body, _ := json.Marshal(map[string]any{"action": map[string]any{
		"type": "person.add", "github_login": "new-" + org, "roles": []string{"member"},
	}})
	resp, data := inst.request(t, http.MethodPost, "/v1/proposals", inst.proposeToken, body, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("%s create proposal status=%d body=%s", org, resp.StatusCode, data)
	}
	var prop apigen.Proposal
	if err := json.Unmarshal(data, &prop); err != nil {
		t.Fatalf("decode proposal: %v", err)
	}
	inst.proposalID = prop.ProposalId
	return inst
}

func (i *s235Install) request(t *testing.T, method, path, token string, body []byte, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, i.baseURL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s %s: %v", i.org, method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, data
}

func s235Count(t *testing.T, pool *pgxpool.Pool, query string, args ...any) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var n int
	if err := pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return n
}

func TestS_235_7_SeparateStacksCannotReachEachOther(t *testing.T) {
	a := s235StartInstall(t, "acme")
	b := s235StartInstall(t, "beta")
	if a.name == b.name || a.baseURL == b.baseURL {
		t.Fatalf("separate installs share identity/url: %q %q / %q %q", a.name, b.name, a.baseURL, b.baseURL)
	}

	// Each install serves only its own policy under its own token.
	for _, inst := range []*s235Install{a, b} {
		resp, data := inst.request(t, http.MethodGet, "/v1/policy", inst.readToken, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s policy status=%d body=%s", inst.org, resp.StatusCode, data)
		}
		var view apigen.PolicyView
		if err := json.Unmarshal(data, &view); err != nil {
			t.Fatal(err)
		}
		if view.PolicyHash != inst.policyHash {
			t.Errorf("%s policy hash = %q, want %q", inst.org, view.PolicyHash, inst.policyHash)
		}
		if !strings.Contains(string(data), inst.org+"/app") {
			t.Errorf("%s policy missing own repo: %s", inst.org, data)
		}
		// The stack's bootstrap "local" org data is not visible to this org.
		if strings.Contains(string(data), `"local"`) {
			t.Errorf("%s policy leaked local org data: %s", inst.org, data)
		}

		// Event page contains only this org's events, not local/bootstrap or
		// any other org.
		resp, data = inst.request(t, http.MethodGet, "/v1/events?after=0&limit=500", inst.readToken, nil, map[string]string{"Accept": "application/json"})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s events status=%d body=%s", inst.org, resp.StatusCode, data)
		}
		var page apigen.EventsPage
		if err := json.Unmarshal(data, &page); err != nil {
			t.Fatal(err)
		}
		if len(page.Events) == 0 || page.Head != int64(len(page.Events)) {
			t.Errorf("%s events page head=%d len=%d", inst.org, page.Head, len(page.Events))
		}
		for _, ev := range page.Events {
			if ev.Org != inst.org {
				t.Errorf("%s events page saw org %q", inst.org, ev.Org)
			}
		}
		otherOrg := "beta"
		if inst.org == "beta" {
			otherOrg = "acme"
		}
		if strings.Contains(string(data), `"org":"`+otherOrg+`"`) || strings.Contains(string(data), otherOrg+"/app") {
			t.Errorf("%s events page leaked %s: %s", inst.org, otherOrg, data)
		}

		// Own proposal is readable.
		resp, data = inst.request(t, http.MethodGet, "/v1/proposals/"+inst.proposalID, inst.readToken, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s own proposal status=%d body=%s", inst.org, resp.StatusCode, data)
		}
	}

	// Tokens from one install never authenticate on the other install.
	for _, tc := range []struct {
		name, from, to string
	}{
		{"acme token on beta", a.readToken, b.baseURL},
		{"acme propose on beta", a.proposeToken, b.baseURL},
		{"beta token on acme", b.readToken, a.baseURL},
		{"beta propose on acme", b.proposeToken, a.baseURL},
	} {
		req, err := http.NewRequest(http.MethodGet, tc.to+"/v1/policy", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tc.from)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s status=%d body=%s, want 401", tc.name, resp.StatusCode, data)
		}
		if strings.Contains(string(data), a.policyHash) || strings.Contains(string(data), b.policyHash) {
			t.Errorf("%s leaked policy hash: %s", tc.name, data)
		}
	}

	// Guessed ids from the other install are 404 on this install.
	resp, data := a.request(t, http.MethodGet, "/v1/proposals/"+b.proposalID, a.readToken, nil, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("acme install read beta proposal id status=%d body=%s, want 404", resp.StatusCode, data)
	}
	resp, data = b.request(t, http.MethodGet, "/v1/proposals/"+a.proposalID, b.readToken, nil, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("beta install read acme proposal id status=%d body=%s, want 404", resp.StatusCode, data)
	}

	// Databases are separate: each install's API/event/proposal rows contain
	// only its own org (plus its own bootstrap local org), never the other.
	for _, tc := range []struct {
		inst  *s235Install
		other string
	}{{a, "beta"}, {b, "acme"}} {
		if n := s235Count(t, tc.inst.appPool, `SELECT count(*) FROM public.api_tokens WHERE org_id=$1`, tc.other); n != 0 {
			t.Errorf("%s database has %d %s token rows", tc.inst.org, n, tc.other)
		}
		if n := s235Count(t, tc.inst.appPool, `SELECT count(*) FROM public.events WHERE org_id=$1`, tc.other); n != 0 {
			t.Errorf("%s database has %d %s events", tc.inst.org, n, tc.other)
		}
		if n := s235Count(t, tc.inst.appPool, `SELECT count(*) FROM public.proposals WHERE org_id=$1`, tc.other); n != 0 {
			t.Errorf("%s database has %d %s proposals", tc.inst.org, n, tc.other)
		}
		if n := s235Count(t, tc.inst.appPool, `SELECT count(*) FROM public.policy_versions WHERE org_id=$1`, tc.other); n != 0 {
			t.Errorf("%s database has %d %s policy versions", tc.inst.org, n, tc.other)
		}
	}

	// Revoking acme's token on acme does not affect beta's token or install.
	if err := apitest.RevokeToken(context.Background(), a.appPool, "acme", a.readToken); err != nil {
		t.Fatalf("revoke acme token: %v", err)
	}
	resp, _ = a.request(t, http.MethodGet, "/v1/policy", a.readToken, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("revoked acme token status=%d, want 401", resp.StatusCode)
	}
	resp, data = b.request(t, http.MethodGet, "/v1/policy", b.readToken, nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), b.policyHash) {
		t.Errorf("beta token after acme revoke status=%d body=%s", resp.StatusCode, data)
	}
}
