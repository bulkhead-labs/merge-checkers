package ghfake_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
)

func TestS_50_2_OAuthControlRoute(t *testing.T) {
	env := ghfaketest.StartWithConfig(t, ghfake.Config{ControlToken: "ctl_secret"})
	env.CreateOrg(t, "acme")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	controlBase := env.URL + "/_ghfake/v1"
	oauthPath := controlBase + "/apps/" + strconv.FormatInt(app.ID, 10) + "/oauth"

	stateBytes := func() []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(env.Dir, "state.json"))
		if err != nil {
			t.Fatalf("read state.json: %v", err)
		}
		return data
	}
	oauthBody := func(callbacks []string) []byte {
		t.Helper()
		data, err := json.Marshal(map[string]any{"callback_urls": callbacks})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	putOAuth := func(path, token string, callbacks []string) httpResult {
		t.Helper()
		return doControl(t, http.MethodPut, path, token, oauthBody(callbacks))
	}
	decodeSecret := func(res httpResult) (string, string) {
		t.Helper()
		mustStatus(t, res, http.StatusOK)
		var body struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
		}
		if err := json.Unmarshal(res.Body, &body); err != nil {
			t.Fatalf("decode oauth control response: %v body=%s", err, res.Body)
		}
		if body.ClientID == "" || body.ClientSecret == "" {
			t.Fatalf("oauth control response missing credentials: %s", res.Body)
		}
		return body.ClientID, body.ClientSecret
	}

	// The control token is required.
	if got := putOAuth(oauthPath, "wrong", []string{"http://127.0.0.1:29999/cb"}); got.Status != http.StatusUnauthorized {
		t.Errorf("bad control token status = %d, want 401", got.Status)
	}
	if got := doHTTP(t, http.MethodPut, oauthPath, map[string]string{"Content-Type": "application/json"}, oauthBody([]string{"http://127.0.0.1:29999/cb"})); got.Status != http.StatusUnauthorized {
		t.Errorf("missing control token status = %d, want 401", got.Status)
	}
	if strings.Contains(string(stateBytes()), "http://127.0.0.1:29999/cb") {
		t.Errorf("unauthorized control PUT changed state.json")
	}

	// Valid HTTP wiring: response carries client_id and the secret once, and
	// state.json keeps only the secret's SHA-256 hash, not the secret itself.
	callbacks := []string{"http://127.0.0.1:29999/oauth/cb", "https://example.com/callback"}
	clientID, secret1 := decodeSecret(putOAuth(oauthPath, "ctl_secret", callbacks))
	if clientID != app.ClientID {
		t.Errorf("client_id = %q, want %q", clientID, app.ClientID)
	}
	hash1 := sha256Hex(secret1)
	state := string(stateBytes())
	if strings.Contains(state, secret1) {
		t.Errorf("state.json contains the plaintext OAuth client secret")
	}
	if !strings.Contains(state, hash1) {
		t.Errorf("state.json does not contain the client secret hash")
	}
	for _, cb := range callbacks {
		if !strings.Contains(state, cb) {
			t.Errorf("state.json missing callback URL %q", cb)
		}
	}

	// The configured client works at the authorize endpoint (wiring proof).
	if pendingID := newPendingID(t, env, clientID, callbacks[0], "state-control"); pendingID == "" {
		t.Errorf("configured client did not produce a pending OAuth request")
	}

	// Invalid callback URLs are refused with 422 and do not rotate the secret.
	invalidCallbacks := []struct {
		name string
		urls []string
	}{
		{"non-http scheme", []string{"ftp://example.com/cb"}},
		{"javascript scheme", []string{"javascript:alert(1)"}},
		{"fragment", []string{"https://example.com/cb#frag"}},
		{"carriage return", []string{"https://example.com/cb\r\nX: y"}},
		{"del control char", []string{"https://example.com/cb\x7f"}},
		{"nul control char", []string{"https://example.com/\x00cb"}},
		{"relative", []string{"/oauth/cb"}},
		{"empty", []string{""}},
		{"missing host", []string{"http:///cb"}},
		{"one bad among valid", []string{"http://127.0.0.1:29999/cb", "https://example.com/cb#frag"}},
	}
	for _, tc := range invalidCallbacks {
		got := putOAuth(oauthPath, "ctl_secret", tc.urls)
		if got.Status != http.StatusUnprocessableEntity {
			t.Errorf("%s: status = %d, want 422 body=%s", tc.name, got.Status, got.Body)
		}
		if strings.Contains(string(got.Body), "client_secret") {
			t.Errorf("%s: error response leaked a client secret: %s", tc.name, got.Body)
		}
		if state := string(stateBytes()); !strings.Contains(state, hash1) || strings.Contains(state, secret1) {
			t.Errorf("%s: state.json changed after rejected callback URL", tc.name)
		}
	}

	// More than 10 callback URLs is refused; 10 is accepted.
	tooMany := make([]string, 11)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("https://example.com/cb/%d", i)
	}
	if got := putOAuth(oauthPath, "ctl_secret", tooMany); got.Status != http.StatusUnprocessableEntity {
		t.Errorf("11 callbacks status = %d, want 422", got.Status)
	}
	ten := tooMany[:10]
	_, secret2 := decodeSecret(putOAuth(oauthPath, "ctl_secret", ten))
	if secret2 == secret1 {
		t.Errorf("second ConfigureOAuth did not rotate the client secret")
	}
	hash2 := sha256Hex(secret2)
	state = string(stateBytes())
	if strings.Contains(state, secret2) || strings.Contains(state, secret1) {
		t.Errorf("state.json contains a plaintext OAuth client secret after rotation")
	}
	if strings.Contains(state, hash1) || !strings.Contains(state, hash2) {
		t.Errorf("state.json did not replace the old client secret hash on rotation")
	}

	// Unknown app is 404; invalid app id is 400.
	if got := putOAuth(controlBase+"/apps/99999/oauth", "ctl_secret", callbacks); got.Status != http.StatusNotFound {
		t.Errorf("unknown app status = %d, want 404 body=%s", got.Status, got.Body)
	}
	if got := putOAuth(controlBase+"/apps/notanid/oauth", "ctl_secret", callbacks); got.Status != http.StatusBadRequest {
		t.Errorf("invalid app id status = %d, want 400 body=%s", got.Status, got.Body)
	}

	// Direct ConfigureOAuth error paths mirror the HTTP route and leave the
	// current secret in place.
	if _, _, err := env.Fake.ConfigureOAuth(app.ID, invalidCallbacks[0].urls); err == nil {
		t.Errorf("ConfigureOAuth accepted non-http callback URL")
	}
	if _, _, err := env.Fake.ConfigureOAuth(app.ID, invalidCallbacks[2].urls); err == nil {
		t.Errorf("ConfigureOAuth accepted callback URL with fragment")
	}
	if _, _, err := env.Fake.ConfigureOAuth(app.ID, invalidCallbacks[3].urls); err == nil {
		t.Errorf("ConfigureOAuth accepted callback URL with control characters")
	}
	if _, _, err := env.Fake.ConfigureOAuth(app.ID, tooMany); err == nil {
		t.Errorf("ConfigureOAuth accepted more than 10 callback URLs")
	}
	if _, _, err := env.Fake.ConfigureOAuth(99999, callbacks); err == nil {
		t.Errorf("ConfigureOAuth accepted unknown app")
	}
	state = string(stateBytes())
	if !strings.Contains(state, hash2) || strings.Contains(state, secret2) {
		t.Errorf("failed ConfigureOAuth call changed the persisted secret state")
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
