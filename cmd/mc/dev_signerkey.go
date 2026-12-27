package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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

const devAppIDFileName = "signer-app.json"

var devAppPermissions = map[string]string{
	"checks":                      "write",
	"pull_requests":               "write",
	"contents":                    "read",
	"members":                     "read",
	"administration":              "read",
	"organization_administration": "read",
	"organization_rulesets":       "read",
}

type devAppIDFile struct {
	AppID string `json:"app_id"`
}

// provisionDevSigner creates the dev signer key on first start: a fresh age
// identity in keys/signer.agekey (0600), the RSA App key encrypted into
// secrets/signer.sops.yaml through the SOPS age key-file path, and the App
// public key registered with ghfake using the in-memory control token. On a
// later start it reuses the existing key files and stored App id.
func provisionDevSigner(ctx context.Context, req devstack.ProvisionRequest) (string, error) {
	if req.StackDir == "" || req.GhfakeAPIURL == "" {
		return "", errors.New("devstack provision request is incomplete")
	}
	keyPath := filepath.Join(req.StackDir, "keys", "signer.agekey")
	secretsDir := filepath.Join(req.StackDir, "secrets")
	sopsPath := filepath.Join(secretsDir, secrets.Signer.FileName())
	appIDPath := filepath.Join(secretsDir, devAppIDFileName)

	keyOK, err := fileExists(keyPath)
	if err != nil {
		return "", err
	}
	sopsOK, err := fileExists(sopsPath)
	if err != nil {
		return "", err
	}
	appOK, err := fileExists(appIDPath)
	if err != nil {
		return "", err
	}
	if keyOK && sopsOK && appOK {
		data, err := os.ReadFile(appIDPath)
		if err != nil {
			return "", fmt.Errorf("read dev App id: %w", err)
		}
		var f devAppIDFile
		if err := json.Unmarshal(data, &f); err != nil {
			return "", fmt.Errorf("parse dev App id: %w", err)
		}
		if _, err := strconv.ParseInt(f.AppID, 10, 64); err != nil || f.AppID == "" {
			return "", errors.New("dev App id file is invalid")
		}
		return f.AppID, nil
	}
	if keyOK || sopsOK || appOK {
		return "", errors.New("incomplete dev signer key state; run `mc dev stop --remove` for this stack")
	}
	if req.ControlToken == "" {
		return "", errors.New("ghfake control token is required to register the dev App")
	}

	created := true
	defer func() {
		if created {
			_ = os.Remove(keyPath)
			_ = os.Remove(sopsPath)
			_ = os.Remove(appIDPath)
		}
	}()
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		return "", fmt.Errorf("create secrets directory: %w", err)
	}
	recipient, err := secrets.GenerateIdentityFile(keyPath)
	if err != nil {
		return "", err
	}
	ids, err := secrets.LoadIdentityFile(keyPath)
	if err != nil {
		return "", err
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", fmt.Errorf("generate dev App key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
	defer clear(pemBytes)
	sealer := sopsage.Sealer{
		Dir:        secretsDir,
		Recipients: []string{recipient},
		Identities: ids,
	}
	if err := sealer.Set(secrets.Signer, secrets.AppPrivateKey, pemBytes); err != nil {
		return "", fmt.Errorf("seal dev App key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		return "", fmt.Errorf("encode dev App public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	appID, err := registerDevApp(ctx, req.GhfakeAPIURL, req.ControlToken, pubPEM)
	if err != nil {
		return "", err
	}
	appData, err := json.Marshal(devAppIDFile{AppID: appID})
	if err != nil {
		return "", err
	}
	if err := writeDevFileAtomic(appIDPath, append(appData, '\n')); err != nil {
		return "", fmt.Errorf("write dev App id: %w", err)
	}
	created = false
	return appID, nil
}

func fileExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

func registerDevApp(ctx context.Context, ghfakeAPIURL, controlToken string, publicKeyPEM []byte) (string, error) {
	const suffix = "/api/v3/"
	if !strings.HasSuffix(ghfakeAPIURL, suffix) {
		return "", fmt.Errorf("unexpected ghfake API URL %q", ghfakeAPIURL)
	}
	controlURL := strings.TrimSuffix(ghfakeAPIURL, suffix) + "/_ghfake/v1/apps"
	body, err := json.Marshal(struct {
		PublicKey   string            `json:"public_key"`
		Permissions map[string]string `json:"permissions"`
	}{
		PublicKey:   string(publicKeyPEM),
		Permissions: devAppPermissions,
	})
	if err != nil {
		return "", err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, controlURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+controlToken)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("register dev App with ghfake: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("register dev App with ghfake: status %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.ID <= 0 {
		return "", errors.New("register dev App with ghfake: invalid response")
	}
	return strconv.FormatInt(out.ID, 10), nil
}

func writeDevFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	done = true
	return nil
}
