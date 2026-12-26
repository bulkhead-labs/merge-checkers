package doctor_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

type s235DoctorTokens struct {
	base  doctor.TokenSource
	mu    sync.Mutex
	repos []string
}

func (c *s235DoctorTokens) MintDoctorToken(ctx context.Context, repo string) (doctor.Token, error) {
	c.mu.Lock()
	c.repos = append(c.repos, repo)
	c.mu.Unlock()
	return c.base.MintDoctorToken(ctx, repo)
}

func (c *s235DoctorTokens) requested() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.repos...)
}

func TestS_235_6_DOCTORReportsAreOrgScoped(t *testing.T) {
	env := ghfaketest.Start(t)
	env.CreateOrg(t, "acme")
	env.CreateOrg(t, "beta")
	env.User(t, "alice")
	env.User(t, "bob")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.SetOrgRole(t, "bob", "beta", "owner")
	env.CreateRepo(t, "acme", "app", true)
	env.CreateRepo(t, "beta", "app", true)
	env.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "acme\n"}, "acme base")
	env.Push(t, "bob", "beta", "app", "main", map[string]any{"README.md": "beta\n"}, "beta base")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	env.InstallApp(t, app, "acme", []string{"acme/app"}, nil)
	env.InstallApp(t, app, "beta", []string{"beta/app"}, nil)
	client, err := gh.New(env.APIURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	baseTokens := &ghfakeDoctorTokens{
		t: t, env: env, app: app,
	}
	counted := &s235DoctorTokens{base: baseTokens}

	runFor := func(org, repo string) doctor.Report {
		t.Helper()
		rep, err := doctor.Run(context.Background(), doctor.Request{
			Org: org, Repo: repo, Branches: []string{"main"},
			Client: client, Tokens: counted,
		})
		if err != nil {
			t.Fatalf("doctor.Run %s/%s: %v", org, repo, err)
		}
		return rep
	}

	acme := runFor("acme", "acme/app")
	rawAcme, err := json.Marshal(acme)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawAcme), "beta") {
		t.Errorf("acme doctor report contains beta data: %s", rawAcme)
	}
	for _, f := range acme.Findings {
		if !strings.Contains(f.Target, "acme") {
			t.Errorf("acme doctor finding target = %q, want acme scope", f.Target)
		}
	}
	if got := counted.requested(); len(got) != 1 || got[0] != "acme/app" {
		t.Errorf("acme doctor requested repos = %v, want [acme/app]", got)
	}

	beta := runFor("beta", "beta/app")
	rawBeta, err := json.Marshal(beta)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawBeta), "acme") {
		t.Errorf("beta doctor report contains acme data: %s", rawBeta)
	}
	for _, f := range beta.Findings {
		if !strings.Contains(f.Target, "beta") {
			t.Errorf("beta doctor finding target = %q, want beta scope", f.Target)
		}
	}
	if got := counted.requested(); len(got) != 2 || got[1] != "beta/app" {
		t.Errorf("doctor requested repos after beta = %v, want second beta/app", got)
	}

	// A cross-org repository is refused before any token is minted or GitHub
	// call is made, with an error that does not name the other org's data.
	before := len(counted.requested())
	if _, err := doctor.Run(context.Background(), doctor.Request{
		Org: "acme", Repo: "beta/app", Branches: []string{"main"},
		Client: client, Tokens: counted,
	}); err == nil {
		t.Fatal("cross-org doctor request succeeded, want error")
	} else if strings.Contains(err.Error(), "beta") {
		t.Errorf("cross-org doctor error echoed other org: %v", err)
	}
	if after := len(counted.requested()); after != before {
		t.Errorf("cross-org doctor request minted %d token(s)", after-before)
	}

	// Org-level doctor for acme only reports acme and mints no repo token.
	orgOnly, err := doctor.Run(context.Background(), doctor.Request{
		Org: "acme", Client: client, Tokens: counted,
	})
	if err != nil {
		t.Fatalf("org-level doctor: %v", err)
	}
	rawOrg, _ := json.Marshal(orgOnly)
	if strings.Contains(string(rawOrg), "beta") {
		t.Errorf("org-level acme doctor report contains beta data: %s", rawOrg)
	}
	for _, f := range orgOnly.Findings {
		if f.Target != "acme" {
			t.Errorf("org-level acme doctor finding target = %q, want acme", f.Target)
		}
	}
	if got := len(counted.requested()); got != before {
		t.Errorf("org-level doctor minted %d token(s)", got-before)
	}
	// No minted token was ever placed in the report.
	for _, tok := range baseTokens.tokens {
		if strings.Contains(string(rawAcme), tok) || strings.Contains(string(rawBeta), tok) || strings.Contains(string(rawOrg), tok) {
			t.Error("doctor report leaked a minted token")
		}
	}
}
