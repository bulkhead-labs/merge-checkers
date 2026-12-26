package ghfake_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

func TestS_12_1_TokenReducedToRequestedPermissions(t *testing.T) {
	env := startEnv(t)
	mainSHA := setupRepoWithMainCommit(t, env, "acme", "r1", "alice")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	inst := env.InstallApp(t, app, "acme", nil, nil)
	jwtClient := env.Client(t, ghfaketest.AppJWT(app, time.Now()))
	ctx := context.Background()

	tokResp, _, err := jwtClient.Apps.CreateInstallationToken(ctx, inst.ID, &github.InstallationTokenOptions{
		Permissions: &github.InstallationPermissions{
			Checks:   github.String("write"),
			Contents: github.String("read"),
		},
	})
	if err != nil {
		t.Fatalf("CreateInstallationToken: %v", err)
	}
	if tok := tokResp.GetToken(); !strings.HasPrefix(tok, "ghs_") {
		t.Errorf("token = %q, want ghs_ prefix", tok)
	}
	perms := tokResp.GetPermissions()
	if perms.GetChecks() != "write" {
		t.Errorf("checks permission = %q, want write", perms.GetChecks())
	}
	if perms.GetContents() != "read" {
		t.Errorf("contents permission = %q, want read", perms.GetContents())
	}
	if perms.GetPullRequests() != "" {
		t.Errorf("pull_requests permission = %q, want absent", perms.GetPullRequests())
	}
	if perms.GetMetadata() != "read" {
		t.Errorf("metadata permission = %q, want read (implied)", perms.GetMetadata())
	}
	if exp := tokResp.GetExpiresAt(); exp.IsZero() || exp.Time.Before(time.Now().Add(30*time.Minute)) {
		t.Errorf("expires_at = %v, want about 1h from now", exp)
	}

	client := env.Client(t, tokResp.GetToken())
	if _, _, err := client.Repositories.Get(ctx, "acme", "r1"); err != nil {
		t.Fatalf("contents token should read repo metadata: %v", err)
	}
	content, _, _, err := client.Repositories.GetContents(ctx, "acme", "r1", "README.md", nil)
	if err != nil {
		t.Fatalf("contents read should work: %v", err)
	}
	contentText, err := content.GetContent()
	if err != nil {
		t.Fatalf("decode content: %v", err)
	}
	if content.GetType() != "file" || contentText != "hello\nworld\n" {
		t.Errorf("content = %q type=%q, want README contents", contentText, content.GetType())
	}
	_, resp, err := client.PullRequests.List(ctx, "acme", "r1", nil)
	if err == nil {
		t.Fatal("List pulls with checks-write+contents-read token succeeded, want 403")
	}
	var errResp *github.ErrorResponse
	if !errors.As(err, &errResp) || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("List pulls error = %v (resp=%v), want 403 ErrorResponse", err, resp)
	}
	if got := resp.Header.Get("X-Accepted-GitHub-Permissions"); !strings.Contains(got, "pull_requests") {
		t.Errorf("X-Accepted-GitHub-Permissions = %q, want pull_requests", got)
	}
	// Checks write is present and allowed to post a check run.
	run, _, err := client.Checks.CreateCheckRun(ctx, "acme", "r1", github.CreateCheckRunOptions{
		Name:    "merge-checkers",
		HeadSHA: mainSHA,
		Status:  github.String("queued"),
	})
	if err != nil {
		t.Fatalf("CreateCheckRun with checks:write: %v", err)
	}
	if run.GetStatus() != "queued" {
		t.Errorf("check run status = %q, want queued", run.GetStatus())
	}
}

func TestS_12_1_PermissionAppLacksIsRefused(t *testing.T) {
	env := startEnv(t)
	setupRepoWithMainCommit(t, env, "acme", "r1", "alice")
	repo2 := env.CreateRepo(t, "acme", "r2", true)
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	inst := env.InstallApp(t, app, "acme", []string{"acme/r1"}, nil)
	jwtClient := env.Client(t, ghfaketest.AppJWT(app, time.Now()))
	ctx := context.Background()

	cases := []struct {
		name string
		opts *github.InstallationTokenOptions
	}{
		{"contents_write_when_app_read", &github.InstallationTokenOptions{Permissions: &github.InstallationPermissions{Contents: github.String("write")}}},
		{"issues_read_app_lacks", &github.InstallationTokenOptions{Permissions: &github.InstallationPermissions{Issues: github.String("read")}}},
		{"repo_name_outside_installation", &github.InstallationTokenOptions{Repositories: []string{"r2"}}},
		{"repo_id_outside_installation", &github.InstallationTokenOptions{RepositoryIDs: []int64{repo2.ID}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, resp, err := jwtClient.Apps.CreateInstallationToken(ctx, inst.ID, tc.opts)
			if err == nil {
				t.Fatal("CreateInstallationToken succeeded, want 422")
			}
			var errResp *github.ErrorResponse
			if !errors.As(err, &errResp) {
				t.Fatalf("error = %v, want *github.ErrorResponse", err)
			}
			if resp.StatusCode != http.StatusUnprocessableEntity {
				t.Errorf("status = %d, want 422", resp.StatusCode)
			}
			if errResp.Message != "The permissions requested are not granted to this installation." {
				t.Errorf("message = %q", errResp.Message)
			}
		})
	}
}

func TestS_12_1_BadCredentialsAre401(t *testing.T) {
	clock := newTestClock(testNow)
	env := startEnvAt(t, clock)
	env.CreateOrg(t, "acme")
	env.CreateRepo(t, "acme", "r1", true)
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	inst := env.InstallApp(t, app, "acme", nil, nil)

	// Mint a valid token at the fixed clock.
	res := doAPI(t, env, "POST", "/app/installations/"+itoa(inst.ID)+"/access_tokens", ghfaketest.AppJWT(app, clock.Now()), nil, nil)
	mustStatus(t, res, http.StatusCreated)
	var tokBody struct {
		Token string `json:"token"`
	}
	decodeJSON(t, res.Body, &tokBody)
	validToken := tokBody.Token
	if validToken == "" {
		t.Fatal("empty installation token")
	}

	// A valid JWT and token work first.
	mustStatus(t, doAPI(t, env, "GET", "/app", ghfaketest.AppJWT(app, clock.Now()), nil, nil), http.StatusOK)
	mustStatus(t, doAPI(t, env, "GET", "/repos/acme/r1", validToken, nil, nil), http.StatusOK)

	otherApp := env.NewApp(t, ghfaketest.DesignPermissions())

	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	nonePayload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + itoa(app.ID) + `","iat":` + itoa(clock.Now().Unix()-30) + `,"exp":` + itoa(clock.Now().Unix()+540) + `}`))
	noneJWT := noneHeader + "." + nonePayload + "."

	cases := []struct {
		name   string
		header string
	}{
		{"no_header", ""},
		{"garbage", "Bearer garbage"},
		{"malformed_jwt", "Bearer not.a.jwt"},
		{"alg_none", "Bearer " + noneJWT},
		{"alg_hs256", "Bearer " + ghfaketest.SignJWT(app, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{
			"iss": itoa(app.ID), "iat": clock.Now().Unix() - 30, "exp": clock.Now().Unix() + 300,
		})},
		{"bad_signature", "Bearer " + ghfaketest.SignJWT(otherApp, map[string]any{"alg": "RS256", "typ": "JWT"}, map[string]any{
			"iss": itoa(app.ID), "iat": clock.Now().Unix() - 30, "exp": clock.Now().Unix() + 300,
		})},
		{"unknown_iss", "Bearer " + ghfaketest.SignJWT(app, map[string]any{"alg": "RS256", "typ": "JWT"}, map[string]any{
			"iss": "999999999", "iat": clock.Now().Unix() - 30, "exp": clock.Now().Unix() + 300,
		})},
		{"exp_over_10_min", "Bearer " + ghfaketest.SignJWT(app, map[string]any{"alg": "RS256", "typ": "JWT"}, map[string]any{
			"iss": itoa(app.ID), "iat": clock.Now().Unix() - 30, "exp": clock.Now().Unix() + 601,
		})},
		{"iat_in_future", "Bearer " + ghfaketest.SignJWT(app, map[string]any{"alg": "RS256", "typ": "JWT"}, map[string]any{
			"iss": itoa(app.ID), "iat": clock.Now().Unix() + 61, "exp": clock.Now().Unix() + 300,
		})},
		{"expired", "Bearer " + ghfaketest.SignJWT(app, map[string]any{"alg": "RS256", "typ": "JWT"}, map[string]any{
			"iss": itoa(app.ID), "iat": clock.Now().Unix() - 30, "exp": clock.Now().Unix() - 5,
		})},
		{"unknown_installation_token", "Bearer ghs_doesnotexistdoesnotexistdoesnotexist"},
		{"unknown_user_token", "Bearer ghp_doesnotexistdoesnotexistdoesnotexist"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string]string{}
			if tc.header != "" {
				headers["Authorization"] = tc.header
			}
			res := doHTTP(t, "GET", env.APIURL+"app", headers, nil)
			if res.Status != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401; body: %s", res.Status, res.Body)
			}
			var body map[string]any
			decodeJSON(t, res.Body, &body)
			if body["message"] == "" || body["message"] == nil {
				t.Errorf("missing message in %s", res.Body)
			}
		})
	}

	// Installation token past expiry (injected clock).
	clock.Advance(61 * time.Minute)
	res = doAPI(t, env, "GET", "/repos/acme/r1", validToken, nil, nil)
	if res.Status != http.StatusUnauthorized {
		t.Fatalf("expired installation token status = %d, want 401; body: %s", res.Status, res.Body)
	}

	// Suspended installation is 403 for both its token and new token requests.
	t.Run("suspended_installation", func(t *testing.T) {
		clock2 := newTestClock(testNow)
		env2 := startEnvAt(t, clock2)
		env2.CreateOrg(t, "acme")
		env2.CreateRepo(t, "acme", "r1", true)
		app2 := env2.NewApp(t, ghfaketest.DesignPermissions())
		inst2 := env2.InstallApp(t, app2, "acme", nil, nil)
		res := doAPI(t, env2, "POST", "/app/installations/"+itoa(inst2.ID)+"/access_tokens", ghfaketest.AppJWT(app2, clock2.Now()), nil, nil)
		mustStatus(t, res, http.StatusCreated)
		var body struct {
			Token string `json:"token"`
		}
		decodeJSON(t, res.Body, &body)
		if err := env2.Fake.SuspendInstallation(inst2.ID); err != nil {
			t.Fatalf("SuspendInstallation: %v", err)
		}
		if got := doAPI(t, env2, "GET", "/repos/acme/r1", body.Token, nil, nil).Status; got != http.StatusForbidden {
			t.Errorf("suspended token request status = %d, want 403", got)
		}
		if got := doAPI(t, env2, "POST", "/app/installations/"+itoa(inst2.ID)+"/access_tokens", ghfaketest.AppJWT(app2, clock2.Now()), nil, nil).Status; got != http.StatusForbidden {
			t.Errorf("suspended access_tokens status = %d, want 403", got)
		}
	})
}

func itoa(v int64) string {
	return json.Number(strings.TrimSpace(string(mustJSON(v)))).String()
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
