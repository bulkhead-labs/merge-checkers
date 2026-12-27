package signer

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v93/github"
)

func TestS_14_1_MintReadTokenScopes(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	userClient := env.fake.Client(t, env.userToken)
	pr, _, err := userClient.PullRequests.Create(ctx, "acme", "app", gogithub.CreatePullRequest{
		Title: gogithub.String("change"),
		Head:  "feature",
		Base:  "main",
	})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}

	ingest, err := env.httpClient.MintReadToken(ctx, MintRequest{Repo: "acme/app", Purpose: "ingest"})
	if err != nil {
		t.Fatalf("mint ingest: %v", err)
	}
	wantIngest := map[string]string{
		"contents":      "read",
		"pull_requests": "read",
		"members":       "read",
		"metadata":      "read",
	}
	if !mapsEqual(ingest.Permissions, wantIngest) {
		t.Errorf("ingest permissions = %v, want %v", ingest.Permissions, wantIngest)
	}
	if ingest.Repository != "acme/app" {
		t.Errorf("ingest repository = %q", ingest.Repository)
	}
	if !strings.HasPrefix(ingest.Token, "ghs_") || ingest.Token == "" {
		t.Errorf("ingest token has unexpected shape")
	}
	exp, err := time.Parse(time.RFC3339, ingest.ExpiresAt)
	if err != nil || exp.IsZero() {
		t.Errorf("ingest expires_at = %q (%v)", ingest.ExpiresAt, err)
	}
	if _, ok := ingest.Permissions["checks"]; ok {
		t.Error("ingest token has checks permission")
	}
	for k, v := range ingest.Permissions {
		if strings.Contains(v, "write") || strings.Contains(v, "admin") {
			t.Errorf("ingest token permission %s=%s is a write", k, v)
		}
	}

	doctor, err := env.httpClient.MintReadToken(ctx, MintRequest{Repo: "acme/app", Purpose: "doctor"})
	if err != nil {
		t.Fatalf("mint doctor: %v", err)
	}
	wantDoctor := map[string]string{
		"contents":                    "read",
		"pull_requests":               "read",
		"members":                     "read",
		"administration":              "read",
		"organization_administration": "read",
		"organization_rulesets":       "read",
		"metadata":                    "read",
	}
	if !mapsEqual(doctor.Permissions, wantDoctor) {
		t.Errorf("doctor permissions = %v, want %v", doctor.Permissions, wantDoctor)
	}
	for k, v := range doctor.Permissions {
		if strings.Contains(v, "write") || strings.Contains(v, "admin") {
			t.Errorf("doctor token permission %s=%s is a write", k, v)
		}
	}

	// No purpose in the fixed table asks for a write or checks permission.
	for purpose, perms := range mintReadTable {
		for k, v := range perms {
			if v != "read" {
				t.Errorf("purpose %s permission %s=%s is not read", purpose, k, v)
			}
			if k == "checks" {
				t.Errorf("purpose %s asks for checks permission", purpose)
			}
		}
	}

	// The ingest token can read the PR but cannot create check runs.
	ingestClient := env.fake.Client(t, ingest.Token)
	gotPR, _, err := ingestClient.PullRequests.Get(ctx, "acme", "app", pr.GetNumber())
	if err != nil || gotPR.GetNumber() != pr.GetNumber() {
		t.Fatalf("ingest token PR read: %v", err)
	}
	status := "completed"
	conclusion := "success"
	_, resp, err := ingestClient.Checks.CreateCheckRun(ctx, "acme", "app", gogithub.CreateCheckRunOptions{
		Name:       "ingest-probe",
		HeadSHA:    env.head,
		Status:     &status,
		Conclusion: &conclusion,
		Output:     &gogithub.CheckRunOutput{Title: gogithub.String("probe"), Summary: gogithub.String("probe")},
	})
	if err == nil {
		t.Fatal("ingest token created a check run, want 403")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("ingest check-run status = %v, want 403 (err=%v)", resp, err)
	}
}

func TestS_14_1_MintRefusesBadInputAndUninstalledRepo(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	check := func(req MintRequest, wantStatus int, wantCode string) {
		t.Helper()
		resp, apiErr := env.service.MintReadToken(ctx, req)
		if apiErr == nil {
			t.Fatalf("MintReadToken(%+v) succeeded", req)
		}
		if apiErr.Status != wantStatus || apiErr.Code != wantCode {
			t.Errorf("MintReadToken(%+v) = %d %s (%s), want %d %s", req, apiErr.Status, apiErr.Code, apiErr.Detail, wantStatus, wantCode)
		}
		if resp.Token != "" {
			t.Error("refused mint returned a token")
		}
	}
	check(MintRequest{Repo: "acme/app", Purpose: "everything"}, 400, "invalid_request")
	for _, bad := range []string{"", "app", "acme/", "/app", "acme/app/extra", "acme/../app", "ac me/app", "acme/app x"} {
		check(MintRequest{Repo: bad, Purpose: "ingest"}, 400, "invalid_request")
	}
	env.fake.CreateRepo(t, "acme", "uninstalled", true)
	check(MintRequest{Repo: "acme/uninstalled", Purpose: "ingest"}, 404, "not_found")
}

func TestS_14_1_OverbroadTokenResponseRefused(t *testing.T) {
	cases := map[string]map[string]string{
		"adds_checks_write":  {"checks": "write"},
		"broader_contents":   {"contents": "write"},
		"extra_issues":       {"issues": "read"},
		"unknown_permission": {"super_secret_permission": "read"},
	}
	for name, add := range cases {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/access_tokens") {
						rec := httptest.NewRecorder()
						next.ServeHTTP(rec, r)
						data := rec.Body.Bytes()
						var obj map[string]any
						if err := json.Unmarshal(data, &obj); err == nil {
							if perms, ok := obj["permissions"].(map[string]any); ok {
								for k, v := range add {
									perms[k] = v
								}
								nd, _ := json.Marshal(obj)
								for k, vals := range rec.Header() {
									for _, v := range vals {
										w.Header().Add(k, v)
									}
								}
								w.WriteHeader(rec.Code)
								_, _ = w.Write(nd)
								return
							}
						}
					}
					next.ServeHTTP(w, r)
				})
			})
			body, _ := json.Marshal(MintRequest{Repo: "acme/app", Purpose: "ingest"})
			resp, data := env.postRaw("/internal/v1/mint-read-token", "application/json", body)
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("overbroad response status = %d body %s, want 502", resp.StatusCode, data)
			}
			if !strings.Contains(resp.Header.Get("Content-Type"), "application/problem+json") {
				t.Errorf("content type = %q, want problem+json", resp.Header.Get("Content-Type"))
			}
			if strings.Contains(string(data), "ghs_") || strings.Contains(string(data), `"token"`) {
				t.Errorf("overbroad refusal leaked a token in response: %s", data)
			}
			var pb struct {
				Code string `json:"code"`
			}
			if err := json.Unmarshal(data, &pb); err != nil || pb.Code != "github_error" {
				t.Errorf("problem body = %s (err %v), want code github_error", data, err)
			}
		})
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
