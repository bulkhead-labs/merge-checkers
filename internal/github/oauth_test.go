package github_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/bulkhead-labs/merge-checkers/internal/github"
)

func TestS_54_1_GitHubOAuthClientNoScopesPKCEAndTokenDiscard(t *testing.T) {
	env := ghfaketest.Start(t)
	alice, _ := env.User(t, "alice")
	env.User(t, "bob")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	const redirect = "https://gate.example.com/enroll/github/callback"
	clientID, secret := env.EnableOAuth(t, app, []string{redirect})
	oauth, err := github.NewOAuth(env.APIURL, env.URL, clientID, []byte(secret), nil)
	if err != nil {
		t.Fatalf("NewOAuth: %v", err)
	}
	verifier := strings.Repeat("a", 43)
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])
	authURL := oauth.AuthorizeURL(redirect, "state-1", challenge)
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Has("scope") {
		t.Errorf("authorize URL requests scopes: %q", authURL)
	}
	if q.Get("client_id") != clientID || q.Get("redirect_uri") != redirect ||
		q.Get("state") != "state-1" || q.Get("code_challenge") != challenge ||
		q.Get("code_challenge_method") != "S256" || q.Get("prompt") != "select_account" {
		t.Errorf("authorize query = %v", q)
	}
	callback := env.OAuthSignIn(t, authURL, "alice")
	code := callback.Query().Get("code")
	if code == "" || callback.Query().Get("state") != "state-1" {
		t.Fatalf("callback = %s", callback.String())
	}
	user, err := oauth.ExchangeUser(context.Background(), code, verifier, redirect)
	if err != nil {
		t.Fatalf("ExchangeUser: %v", err)
	}
	if user.ID != alice.ID || user.Login != "alice" {
		t.Errorf("user = %+v, want id=%d login=alice", user, alice.ID)
	}
	// The authorization code and token are single-use: a second exchange of
	// the same code fails (the token was discarded, never stored).
	if _, err := oauth.ExchangeUser(context.Background(), code, verifier, redirect); err == nil {
		t.Errorf("second ExchangeUser with consumed code succeeded")
	}

	// Wrong redirect URI, wrong verifier and bad code all fail without a
	// token being stored or returned.
	callback2 := env.OAuthSignIn(t, authURL, "alice")
	if _, err := oauth.ExchangeUser(context.Background(), callback2.Query().Get("code"), verifier, redirect+"/wrong"); err == nil {
		t.Errorf("ExchangeUser wrong redirect succeeded")
	}
	callback3 := env.OAuthSignIn(t, authURL, "alice")
	if _, err := oauth.ExchangeUser(context.Background(), callback3.Query().Get("code"), strings.Repeat("b", 43), redirect); err == nil {
		t.Errorf("ExchangeUser wrong verifier succeeded")
	}
	if _, err := oauth.ExchangeUser(context.Background(), "bad-code", verifier, redirect); err == nil {
		t.Errorf("ExchangeUser bad code succeeded")
	}
	// A mismatched approved login is not rejected by the OAuth client itself
	// (enrollment checks identity); identity matches the persona.
	callbackBob := env.OAuthSignIn(t, authURL, "bob")
	bobUser, err := oauth.ExchangeUser(context.Background(), callbackBob.Query().Get("code"), verifier, redirect)
	if err != nil {
		t.Fatalf("ExchangeUser bob: %v", err)
	}
	if bobUser.Login != "bob" || bobUser.ID == alice.ID {
		t.Errorf("bob user = %+v", bobUser)
	}

	// DeriveKey is deterministic per label and independent of the plaintext
	// secret name.
	k1 := oauth.DeriveKey("mc-enroll-oauth-cookie-v1")
	k2 := oauth.DeriveKey("mc-enroll-oauth-cookie-v1")
	k3 := oauth.DeriveKey("other")
	if len(k1) != 32 || string(k1) != string(k2) || string(k1) == string(k3) {
		t.Errorf("DeriveKey labels are not deterministic/separated")
	}
}

func TestS_54_1_GitHubOAuthClientValidation(t *testing.T) {
	for _, tc := range []struct {
		name, web string
		ok        bool
	}{
		{"https real", "https://github.com", true},
		{"http localhost", "http://localhost:1234", true},
		{"http loopback", "http://127.0.0.1:1234", true},
		{"http remote refused", "http://github.com", false},
		{"userinfo", "https://user:pass@github.com", false},
		{"query", "https://github.com?x=1", false},
		{"fragment", "https://github.com#x", false},
		{"non-root path", "https://github.com/api/v3", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := github.NewOAuth("https://api.github.com/", tc.web, "Iv1.test", []byte("secret"), nil)
			if tc.ok && err != nil {
				t.Errorf("NewOAuth(%q) = %v, want ok", tc.web, err)
			}
			if !tc.ok && err == nil {
				t.Errorf("NewOAuth(%q) succeeded, want error", tc.web)
			}
		})
	}
	if _, err := github.NewOAuth("https://api.github.com/", "https://github.com", "", []byte("secret"), nil); err == nil || !strings.Contains(err.Error(), "client id") {
		t.Errorf("empty client id error = %v", err)
	}
	if _, err := github.NewOAuth("https://api.github.com/", "https://github.com", "Iv1.test", nil, nil); err == nil || !strings.Contains(err.Error(), "secret") {
		t.Errorf("empty client secret error = %v", err)
	}
}
