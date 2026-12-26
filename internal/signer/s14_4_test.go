package signer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

func TestS_14_4_ExplicitEndpointRequiredAndNoRedirects(t *testing.T) {
	if _, err := gh.New("", nil); err == nil {
		t.Fatal("github.New(\"\") succeeded")
	}
	for _, bad := range []string{
		"api.github.com",
		"ftp://example.com/",
		"https://user:pass@example.com/",
		"https://example.com/?x=1",
		"https://example.com/#frag",
	} {
		if _, err := gh.New(bad, nil); err == nil {
			t.Errorf("github.New(%q) succeeded, want error", bad)
		}
	}
	// A role without MC_GITHUB_API_URL fails before listening.
	if err := Run(context.Background(), RoleConfig{
		DatabaseURL: "host=/tmp/x user=mc_signer dbname=mc",
		ListenAddr:  "127.0.0.1:0",
		AppID:       "1",
	}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "MC_GITHUB_API_URL") {
		t.Errorf("signer.Run without GitHub URL error = %v, want MC_GITHUB_API_URL", err)
	}

	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer target.Close()
	var sourceHits atomic.Int32
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sourceHits.Add(1)
		http.Redirect(w, r, target.URL+"/repos/acme/app/check-runs", http.StatusFound)
	}))
	defer source.Close()
	client, err := gh.New(source.URL+"/", nil)
	if err != nil {
		t.Fatalf("github.New: %v", err)
	}
	ic, err := client.InstallationClient("test-token")
	if err != nil {
		t.Fatalf("InstallationClient: %v", err)
	}
	status := "completed"
	conclusion := "success"
	_, err = ic.CreateCheckRun(context.Background(), "acme", "app", gogithub.CreateCheckRunOptions{
		Name: "merge-checkers", HeadSHA: strings.Repeat("a", 40), Status: &status, Conclusion: &conclusion,
		Output: &gogithub.CheckRunOutput{Title: gogithub.String("x"), Summary: gogithub.String("x")},
	})
	if err == nil {
		t.Fatal("redirected request succeeded, want refusal")
	}
	if sourceHits.Load() == 0 {
		t.Error("source server was not called")
	}
	if redirected.Load() != 0 {
		t.Errorf("redirect target was called %d times; redirects must not be followed", redirected.Load())
	}
}

func TestS_14_4_ImportGraph(t *testing.T) {
	const module = "github.com/bulkhead-labs/merge-checkers/"
	allowed := map[string]bool{
		module + "internal/signer":          true,
		module + "internal/checkname":       true,
		module + "internal/engine":          true,
		module + "internal/jcs":             true,
		module + "internal/events":          true,
		module + "internal/store/queries":   true,
		module + "internal/facts":           true,
		module + "internal/release":         true,
		module + "internal/changeclass":     true,
		module + "internal/checks/pathrule": true,
		module + "internal/webauthn":        true,
		module + "internal/github":          true,
		module + "internal/secrets/appkey":  true,
		module + "internal/settings":        true,
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "list", "-deps", module+"internal/signer")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps: %v\n%s", err, out)
	}
	found := map[string]bool{}
	for _, dep := range strings.Fields(string(out)) {
		if !strings.HasPrefix(dep, module) {
			continue
		}
		found[dep] = true
		if !allowed[dep] {
			t.Errorf("internal/signer depends on %s, which is not allowed", dep)
		}
		for _, forbidden := range []string{"ghfake", "sopsage", "devstack", "cmd/mc", "internal/secrets\""} {
			if strings.Contains(dep, forbidden) {
				t.Errorf("internal/signer depends on forbidden package %s", dep)
			}
		}
	}
	for _, want := range []string{module + "internal/engine", module + "internal/events", module + "internal/facts", module + "internal/github"} {
		if !found[want] {
			t.Errorf("internal/signer does not depend on %s", want)
		}
	}
}

func TestS_14_4_AppCannotTalkSignerIntoPass(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictDeny, 100))
	base := settleReq(k, id, 1)

	otherHex40 := strings.Repeat("b", 40)
	otherHex64 := strings.Repeat("c", 64)
	keyWith := func(k engine.Key) string { return engine.DecisionID(k) }
	mutations := []struct {
		name string
		req  SettleRequest
	}{
		{"empty org", func() SettleRequest { r := base; r.Org = ""; return r }()},
		{"other org", func() SettleRequest {
			r := base
			r.Org = "other"
			kk := k
			kk.Org = "other"
			r.DecisionID = keyWith(kk)
			return r
		}()},
		{"empty repo", func() SettleRequest { r := base; r.Repo = ""; return r }()},
		{"other repo", func() SettleRequest {
			r := base
			r.Repo = "other"
			kk := k
			kk.Repo = "other"
			r.DecisionID = keyWith(kk)
			return r
		}()},
		{"negative pr", func() SettleRequest { r := base; r.PR = -1; return r }()},
		{"other pr", func() SettleRequest { r := base; r.PR = 2; return r }()},
		{"out of range pr", func() SettleRequest { r := base; r.PR = (1 << 53) + 1; return r }()},
		{"empty head", func() SettleRequest { r := base; r.Head = ""; return r }()},
		{"other head", func() SettleRequest {
			r := base
			r.Head = otherHex40
			kk := k
			kk.Head = otherHex40
			r.DecisionID = keyWith(kk)
			return r
		}()},
		{"uppercase head", func() SettleRequest { r := base; r.Head = strings.ToUpper(env.head); return r }()},
		{"empty base", func() SettleRequest { r := base; r.Base = ""; return r }()},
		{"other base", func() SettleRequest {
			r := base
			r.Base = otherHex40
			kk := k
			kk.Base = otherHex40
			r.DecisionID = keyWith(kk)
			return r
		}()},
		{"empty policy hash", func() SettleRequest { r := base; r.PolicyHash = ""; return r }()},
		{"other policy hash", func() SettleRequest {
			r := base
			r.PolicyHash = otherHex64
			kk := k
			kk.PolicyHash = otherHex64
			r.DecisionID = keyWith(kk)
			return r
		}()},
		{"empty decision id", func() SettleRequest { r := base; r.DecisionID = ""; return r }()},
		{"other decision id", func() SettleRequest { r := base; r.DecisionID = otherHex64; return r }()},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			resp, apiErr := env.service.Settle(context.Background(), m.req)
			if apiErr == nil && resp.Conclusion == "success" {
				t.Fatalf("mutated settle succeeded: %+v", resp)
			}
			env.assertNoSuccessEver(env.head)
		})
	}

	// Unknown JSON fields are refused at the HTTP boundary.
	body, _ := json.Marshal(base)
	withUnknown := []byte(strings.TrimSuffix(string(body), "}") + `,"conclusion":"success"}`)
	resp, data := env.postRaw("/internal/v1/settle", "application/json", withUnknown)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown-field status = %d body %s", resp.StatusCode, data)
	}
	env.assertNoSuccessEver(env.head)

	// The same fixture on an approved decision does post success, so the
	// property test above can fail.
	approved := newTestEnv(t, nil)
	pa := basePolicy()
	approved.seedPolicy(pa)
	ka, ida := decisionFor(pa, "app", 1, approved.head, approved.base)
	approved.seedSnapshot(defaultSnapshot("app", 1, approved.head, approved.base))
	approved.seedVerdicts(ida, makeVerdict(ida, "review", engine.VerdictPass, 100))
	done, err := approved.httpClient.Settle(context.Background(), settleReq(ka, ida, 1))
	if err != nil {
		t.Fatalf("approved settle: %v", err)
	}
	if done.Conclusion != "success" || approved.latestRun(approved.head).GetConclusion() != "success" {
		t.Fatalf("approved fixture did not post success: %+v", done)
	}
}

func TestS_14_4_SignerClientRedirectsRefused(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/internal/v1/settle", http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	client, err := NewClient(source.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = client.Settle(ctx, SettleRequest{})
	if err == nil {
		t.Fatal("redirected signer client call succeeded")
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		t.Fatalf("redirect returned APIError %v; want transport error", apiErr)
	}
	if targetHits.Load() != 0 {
		t.Errorf("redirect target hit %d times", targetHits.Load())
	}
}
