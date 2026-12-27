package github_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
)

func appSignerFrom(t *testing.T, app *ghfaketest.App) appkey.JWTSigner {
	t.Helper()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(app.PrivateKey)})
	defer clear(pemBytes)
	s, err := appkey.FromPEM(pemBytes)
	if err != nil {
		t.Fatalf("appkey.FromPEM: %v", err)
	}
	return s
}

func TestS_14_6_AppAndInstallationAgainstGhfake(t *testing.T) {
	var tokenCalls atomic.Int32
	env := ghfaketest.StartWithHandler(t, ghfake.Config{}, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/access_tokens") {
				tokenCalls.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	env.CreateOrg(t, "acme")
	env.CreateRepo(t, "acme", "app", true)
	_, _ = env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	head := env.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "hi\n"}, "initial")

	fakeApp := env.NewApp(t, ghfaketest.DesignPermissions())
	inst := env.InstallApp(t, fakeApp, "acme", []string{"acme/app"}, nil)

	client, err := gh.New(env.APIURL, nil)
	if err != nil {
		t.Fatalf("github.New: %v", err)
	}
	appClient, err := client.NewAppClient(appSignerFrom(t, fakeApp), strconv.FormatInt(fakeApp.ID, 10))
	if err != nil {
		t.Fatalf("NewAppClient: %v", err)
	}
	gotInst, err := appClient.RepoInstallation(ctx, "acme", "app")
	if err != nil {
		t.Fatalf("RepoInstallation: %v", err)
	}
	if gotInst.GetID() != inst.ID || gotInst.GetAppID() != fakeApp.ID {
		t.Errorf("installation = id %d app %d, want id %d app %d", gotInst.GetID(), gotInst.GetAppID(), inst.ID, fakeApp.ID)
	}

	// Empty and nil permission maps are refused before any GitHub call.
	before := tokenCalls.Load()
	if _, err := appClient.CreateInstallationToken(ctx, inst.ID, nil, []string{"app"}); err == nil {
		t.Error("nil permission map minted a token")
	}
	if _, err := appClient.CreateInstallationToken(ctx, inst.ID, map[string]string{}, []string{"app"}); err == nil {
		t.Error("empty permission map minted a token")
	}
	if tokenCalls.Load() != before {
		t.Errorf("empty permission map reached GitHub (%d calls)", tokenCalls.Load()-before)
	}

	tok, err := appClient.CreateInstallationToken(ctx, inst.ID, map[string]string{"contents": "read"}, []string{"app"})
	if err != nil {
		t.Fatalf("CreateInstallationToken: %v", err)
	}
	if tok.GetToken() == "" {
		t.Fatal("installation token empty")
	}
	perms := tok.GetPermissions()
	if perms["contents"] != "read" || len(tok.GetRepositories()) != 1 || tok.GetRepositories()[0].GetName() != "app" {
		t.Errorf("token perms=%v repos=%v", perms, tok.GetRepositories())
	}
	// Permissions go-github's typed struct does not model (organization_rulesets)
	// survive raw encoding and decoding, as do /app and installation permission reads.
	orgRulesetsTok, err := appClient.CreateInstallationToken(ctx, inst.ID, map[string]string{"organization_rulesets": "read"}, []string{"app"})
	if err != nil {
		t.Fatalf("org rulesets token: %v", err)
	}
	if got := orgRulesetsTok.GetPermissions()["organization_rulesets"]; got != "read" {
		t.Errorf("org_rulesets token permission = %q, want read; perms=%v", got, orgRulesetsTok.GetPermissions())
	}
	appInfo, err := appClient.GetAuthenticatedApp(ctx)
	if err != nil {
		t.Fatalf("GetAuthenticatedApp: %v", err)
	}
	if got := appInfo.Permissions["organization_rulesets"]; got != "read" {
		t.Errorf("authenticated app organization_rulesets = %q, want read; perms=%v", got, appInfo.Permissions)
	}
	instPerms, err := appClient.InstallationPermissions(ctx, inst.ID)
	if err != nil {
		t.Fatalf("InstallationPermissions: %v", err)
	}
	if got := instPerms["organization_rulesets"]; got != "read" {
		t.Errorf("installation organization_rulesets = %q, want read; perms=%v", got, instPerms)
	}

	ic, err := client.InstallationClient(tok.GetToken())
	if err != nil {
		t.Fatalf("InstallationClient: %v", err)
	}
	// contents:read cannot create check runs; mint a checks:write token.
	status := "completed"
	conclusion := "success"
	_, err = ic.CreateCheckRun(ctx, "acme", "app", gogithub.CreateCheckRunOptions{
		Name: "merge-checkers", HeadSHA: head, Status: &status, Conclusion: &conclusion,
		Output: &gogithub.CheckRunOutput{Title: gogithub.String("x"), Summary: gogithub.String("x")},
	})
	if err == nil {
		t.Error("contents:read token created a check run")
	}
	checksTok, err := appClient.CreateInstallationToken(ctx, inst.ID, map[string]string{"checks": "write"}, []string{"app"})
	if err != nil {
		t.Fatalf("checks token: %v", err)
	}
	ic, err = client.InstallationClient(checksTok.GetToken())
	if err != nil {
		t.Fatalf("InstallationClient: %v", err)
	}
	run, err := ic.CreateCheckRun(ctx, "acme", "app", gogithub.CreateCheckRunOptions{
		Name: "merge-checkers", HeadSHA: head, Status: &status, Conclusion: &conclusion,
		ExternalID: gogithub.String("decision-id"),
		Output:     &gogithub.CheckRunOutput{Title: gogithub.String("Approved"), Summary: gogithub.String("ok")},
	})
	if err != nil {
		t.Fatalf("CreateCheckRun: %v", err)
	}
	if run.GetID() <= 0 || run.GetConclusion() != "success" || run.GetExternalID() != "decision-id" {
		t.Errorf("check run = %+v", run)
	}
}

func TestS_14_6_ResponseCapAndRedirectRefusal(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"token":"` + strings.Repeat("a", int(gh.MaxResponseBytes)+100) + `"}`))
	}))
	defer big.Close()
	client, err := gh.New(big.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	ic, err := client.InstallationClient("tok")
	if err != nil {
		t.Fatal(err)
	}
	status := "completed"
	conclusion := "success"
	_, err = ic.CreateCheckRun(context.Background(), "acme", "app", gogithub.CreateCheckRunOptions{
		Name: "merge-checkers", HeadSHA: strings.Repeat("a", 40), Status: &status, Conclusion: &conclusion,
		Output: &gogithub.CheckRunOutput{Title: gogithub.String("x"), Summary: gogithub.String("x")},
	})
	if err == nil {
		t.Fatal("oversized response succeeded")
	}

	var hit atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit.Add(1)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/", http.StatusFound)
	}))
	defer source.Close()
	redirectClient, err := gh.New(source.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	ric, err := redirectClient.InstallationClient("tok")
	if err != nil {
		t.Fatal(err)
	}
	_, err = ric.CreateCheckRun(context.Background(), "acme", "app", gogithub.CreateCheckRunOptions{
		Name: "merge-checkers", HeadSHA: strings.Repeat("a", 40), Status: &status, Conclusion: &conclusion,
		Output: &gogithub.CheckRunOutput{Title: gogithub.String("x"), Summary: gogithub.String("x")},
	})
	if err == nil {
		t.Fatal("redirect succeeded")
	}
	if hit.Load() != 0 {
		t.Errorf("redirect target hit %d times", hit.Load())
	}
}

func TestS_14_6_NewNormalizesAndRejectsBadURLs(t *testing.T) {
	c, err := gh.New("https://ghe.example.com/api/v3", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.BaseURL() != "https://ghe.example.com/api/v3/" {
		t.Errorf("BaseURL = %q, want trailing slash", c.BaseURL())
	}
	for _, bad := range []string{"", " ", "not a url", "file:///etc/passwd", "https://u:p@x/", "https://x/?q=1", "https://x/#f"} {
		if _, err := gh.New(bad, nil); err == nil {
			t.Errorf("New(%q) succeeded", bad)
		}
	}
}
