package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
)

// provisionDevAppSecret creates a fresh age identity (keys/app.agekey, 0600)
// and fresh app secrets sealed into secrets/app.sops.yaml on every stack
// start: the webhook secret plus the App's OAuth client id/secret. When the
// signer role created the dev App, it configures ghfake OAuth with the
// localhost callback for the pre-allocated app port first. Serve gets these
// paths, never the signer's.
func provisionDevAppSecret(ctx context.Context, req devstack.ProvisionRequest) error {
	if req.StackDir == "" {
		return errors.New("devstack provision request missing stack dir")
	}
	secretsDir := filepath.Join(req.StackDir, "secrets")
	keyPath := filepath.Join(req.StackDir, "keys", "app.agekey")
	sopsPath := filepath.Join(secretsDir, secrets.App.FileName())
	if err := os.Remove(keyPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove old app age key: %w", err)
	}
	if err := os.Remove(sopsPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove old app secrets: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(keyPath)
			_ = os.Remove(sopsPath)
		}
	}()
	recipient, err := secrets.GenerateIdentityFile(keyPath)
	if err != nil {
		return err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Errorf("generate webhook secret: %w", err)
	}
	webhookSecret := []byte(hex.EncodeToString(raw))
	clear(raw)
	defer clear(webhookSecret)

	clientID := ""
	var clientSecret []byte
	if req.AppID != "" && req.AppPort > 0 && req.GhfakeAPIURL != "" && req.ControlToken != "" {
		clientID, clientSecret, err = configureDevGhfakeOAuth(ctx, req)
		if err != nil {
			return err
		}
	} else {
		idRaw := make([]byte, 16)
		if _, err := rand.Read(idRaw); err != nil {
			return fmt.Errorf("generate dev OAuth client id: %w", err)
		}
		clientID = "Iv1." + hex.EncodeToString(idRaw)
		secRaw := make([]byte, 40)
		if _, err := rand.Read(secRaw); err != nil {
			return fmt.Errorf("generate dev OAuth client secret: %w", err)
		}
		clientSecret = []byte(hex.EncodeToString(secRaw))
		clear(secRaw)
	}
	defer clear(clientSecret)
	sealer := sopsage.Sealer{Dir: secretsDir, Recipients: []string{recipient}}
	if err := sealer.Replace(secrets.App, map[string][]byte{
		secrets.GitHubWebhookSecret:     webhookSecret,
		secrets.GitHubOAuthClientID:     []byte(clientID),
		secrets.GitHubOAuthClientSecret: clientSecret,
	}); err != nil {
		return fmt.Errorf("seal app secrets: %w", err)
	}
	ok = true
	return nil
}

func configureDevGhfakeOAuth(ctx context.Context, req devstack.ProvisionRequest) (string, []byte, error) {
	const suffix = "/api/v3/"
	if !strings.HasSuffix(req.GhfakeAPIURL, suffix) {
		return "", nil, fmt.Errorf("unexpected ghfake API URL %q", req.GhfakeAPIURL)
	}
	origin := "http://localhost:" + strconv.Itoa(req.AppPort)
	callback := origin + "/enroll/github/callback"
	body, err := json.Marshal(struct {
		CallbackURLs []string `json:"callback_urls"`
	}{CallbackURLs: []string{callback}})
	if err != nil {
		return "", nil, err
	}
	controlURL := strings.TrimSuffix(req.GhfakeAPIURL, suffix) +
		"/_ghfake/v1/apps/" + req.AppID + "/oauth"
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPut, controlURL, bytes.NewReader(body))
	if err != nil {
		return "", nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+req.ControlToken)
	httpReq.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", nil, fmt.Errorf("configure dev OAuth with ghfake: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("configure dev OAuth with ghfake: status %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var out struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.ClientID == "" || out.ClientSecret == "" {
		clear(data)
		return "", nil, errors.New("configure dev OAuth with ghfake: invalid response")
	}
	clear(data)
	return out.ClientID, []byte(out.ClientSecret), nil
}

// afterServeReady points ghfake's App webhook at serve with the webhook
// secret sealed in app.sops.yaml. The secret is decrypted in memory only and
// never placed in env, argv, stack.json or logs.
func afterServeReady(ctx context.Context, req devstack.AfterServeRequest) error {
	if req.AppID == "" || req.AppURL == "" || req.GhfakeAPIURL == "" || req.ControlToken == "" {
		return nil
	}
	secretsDir := filepath.Join(req.StackDir, "secrets")
	keyPath := filepath.Join(req.StackDir, "keys", "app.agekey")
	ids, err := secrets.LoadIdentityFile(keyPath)
	if err != nil {
		return fmt.Errorf("load app age identity: %w", err)
	}
	bundle, err := sopsage.Load(secretsDir, secrets.App, ids)
	if err != nil {
		return fmt.Errorf("load app secrets: %w", err)
	}
	defer bundle.Destroy()
	secret, err := bundle.Bytes(secrets.GitHubWebhookSecret)
	if err != nil {
		return fmt.Errorf("read app webhook secret: %w", err)
	}
	defer clear(secret)
	if len(secret) == 0 {
		return errors.New("app webhook secret is empty")
	}
	body, err := json.Marshal(struct {
		URL    string `json:"url"`
		Secret string `json:"secret"`
	}{
		URL:    strings.TrimRight(req.AppURL, "/") + "/webhooks/github",
		Secret: string(secret),
	})
	if err != nil {
		return err
	}
	defer clear(body)
	const suffix = "/api/v3/"
	if !strings.HasSuffix(req.GhfakeAPIURL, suffix) {
		return fmt.Errorf("unexpected ghfake API URL %q", req.GhfakeAPIURL)
	}
	controlURL := strings.TrimSuffix(req.GhfakeAPIURL, suffix) +
		"/_ghfake/v1/apps/" + req.AppID + "/hook-config"
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPatch, controlURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Authorization", "Bearer "+req.ControlToken)
	httpReq.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("set ghfake App hook config: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("set ghfake App hook config: status %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	return nil
}
