package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/models"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
)

// provisionDevWorkerSecret creates a fresh age identity (keys/worker.agekey,
// 0600) and seals a fresh random dev model_api_key plus its
// model_api_key_hosts loopback host:port binding into secrets/worker.sops.yaml
// on every stack start through the existing sopsage.Sealer age key-file path.
// The key is never printed, logged, put in env/argv or stack.json, and the
// worker receives only the two paths.
func provisionDevWorkerSecret(_ context.Context, req devstack.ProvisionRequest) error {
	if req.StackDir == "" {
		return errors.New("devstack provision request missing stack dir")
	}
	if req.ModelURL == "" {
		return errors.New("devstack provision request missing worker model URL")
	}
	hostEntry, err := models.HostEntryForURL(req.ModelURL)
	if err != nil {
		return fmt.Errorf("dev worker model URL is not a valid host binding target: %w", err)
	}
	hosts := []byte(hostEntry)
	defer clear(hosts)
	secretsDir := filepath.Join(req.StackDir, "secrets")
	keyPath := filepath.Join(req.StackDir, "keys", "worker.agekey")
	sopsPath := filepath.Join(secretsDir, secrets.Worker.FileName())
	if err := os.Remove(keyPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove old worker age key: %w", err)
	}
	if err := os.Remove(sopsPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove old worker secrets: %w", err)
	}
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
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
		return fmt.Errorf("generate dev model key: %w", err)
	}
	modelKey := []byte(hex.EncodeToString(raw))
	clear(raw)
	defer clear(modelKey)
	sealer := sopsage.Sealer{Dir: secretsDir, Recipients: []string{recipient}}
	if err := sealer.Replace(secrets.Worker, map[string][]byte{
		secrets.WorkerModelAPIKey:      modelKey,
		secrets.WorkerModelAPIKeyHosts: hosts,
	}); err != nil {
		return fmt.Errorf("seal worker secrets: %w", err)
	}
	ok = true
	return nil
}
