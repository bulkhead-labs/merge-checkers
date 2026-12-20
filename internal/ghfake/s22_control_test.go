package ghfake_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
)

func TestS_22_7_ControlAppHookConfigRoute(t *testing.T) {
	env := ghfaketest.StartWithConfig(t, ghfake.Config{ControlToken: "ctl_secret"})
	env.CreateOrg(t, "acme")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	controlBase := env.URL + "/_ghfake/v1"
	secret := "top-secret-webhook-value-0123456789"
	body, _ := json.Marshal(map[string]string{
		"url":    "http://127.0.0.1:29999/webhooks/github",
		"secret": secret,
	})
	status := doControl(t, http.MethodPatch, controlBase+"/apps/"+strconv.FormatInt(app.ID, 10)+"/hook-config", "ctl_secret", body)
	if status.Status != http.StatusOK {
		t.Fatalf("PATCH hook-config status = %d body=%s", status.Status, status.Body)
	}
	if bytes.Contains(status.Body, []byte(secret)) {
		t.Errorf("control response echoed the secret")
	}
	var resp map[string]any
	if err := json.Unmarshal(status.Body, &resp); err != nil {
		t.Fatal(err)
	}
	if resp["secret"] != "********" {
		t.Errorf("response secret = %v, want masked", resp["secret"])
	}
	// The secret is only in memory; state.json does not contain it.
	state, err := os.ReadFile(filepath.Join(env.Dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(state, []byte(secret)) {
		t.Errorf("state.json contains the hook secret")
	}
	// Unknown app is 404, non-loopback URL is refused.
	if got := doControl(t, http.MethodPatch, controlBase+"/apps/99999/hook-config", "ctl_secret", body); got.Status != http.StatusNotFound {
		t.Errorf("unknown app status = %d, want 404", got.Status)
	}
	badBody, _ := json.Marshal(map[string]string{
		"url":    "http://example.com/webhooks/github",
		"secret": secret,
	})
	if got := doControl(t, http.MethodPatch, controlBase+"/apps/"+strconv.FormatInt(app.ID, 10)+"/hook-config", "ctl_secret", badBody); got.Status != http.StatusUnprocessableEntity {
		t.Errorf("non-loopback status = %d, want 422", got.Status)
	}
	// Missing control token is refused.
	if got := doControl(t, http.MethodPatch, controlBase+"/apps/"+strconv.FormatInt(app.ID, 10)+"/hook-config", "wrong", body); got.Status != http.StatusUnauthorized {
		t.Errorf("bad token status = %d, want 401", got.Status)
	}
}

func doControl(t *testing.T, method, url, token string, body []byte) httpResult {
	t.Helper()
	return doHTTP(t, method, url, map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/json",
	}, body)
}
