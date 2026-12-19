package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
)

func TestS_20_4_LoadAppSigner(t *testing.T) {
	secretsDir := filepath.Join(t.TempDir(), "secrets")
	id := sopsagetest.NewIdentity(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	sopsagetest.Seal(t, secretsDir, secrets.Signer, secrets.AppPrivateKey, pemBytes, id)

	signer, err := loadAppSigner(secretsDir, id.Path)
	if err != nil {
		t.Fatalf("loadAppSigner: %v", err)
	}
	if strings.Contains(signer.(interface{ String() string }).String(), string(pemBytes)) {
		t.Fatal("signer formatting leaked key bytes")
	}
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	token, err := signer.SignAppJWT(t.Context(), "777", now)
	if err != nil {
		t.Fatalf("SignAppJWT: %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT parts = %d, want 3", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("JWT signature does not verify: %v", err)
	}
}

func TestS_20_3_MissingAppKey(t *testing.T) {
	secretsDir := filepath.Join(t.TempDir(), "secrets")
	id := sopsagetest.NewIdentity(t)
	sopsagetest.Seal(t, secretsDir, secrets.Signer, "some_other_key", []byte("value"), id)
	signer, err := loadAppSigner(secretsDir, id.Path)
	if signer != nil || !errors.Is(err, secrets.ErrMissingKey) {
		t.Errorf("loadAppSigner without app key: signer=%v err=%v, want nil + ErrMissingKey", signer, err)
	}
	// A missing secrets file fails closed as ErrNotFound.
	other := sopsagetest.NewIdentity(t)
	signer, err = loadAppSigner(filepath.Join(t.TempDir(), "empty"), other.Path)
	if signer != nil || !errors.Is(err, secrets.ErrNotFound) {
		t.Errorf("loadAppSigner with missing file: signer=%v err=%v, want nil + ErrNotFound", signer, err)
	}
}
