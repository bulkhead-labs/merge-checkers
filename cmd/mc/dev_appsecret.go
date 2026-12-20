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
	"strings"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
)

// provisionDevAppSecret creates a fresh age identity (keys/app.agekey, 0600)
// and a fresh random github_webhook_secret sealed into secrets/app.sops.yaml
// on every stack start. Serve gets these paths, never the signer's.
func provisionDevAppSecret(_ context.Context, req devstack.ProvisionRequest) error {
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
	secret := hex.EncodeToString(raw)
	clear(raw)
	sealer := sopsage.Sealer{Dir: secretsDir, Recipients: []string{recipient}}
	if err := sealer.Replace(secrets.App, map[string][]byte{
		secrets.GitHubWebhookSecret: []byte(secret),
	}); err != nil {
		return fmt.Errorf("seal app webhook secret: %w", err)
	}
	ok = true
	return nil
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
