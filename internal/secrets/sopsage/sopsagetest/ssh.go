package sopsagetest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
)

// SSHIdentity is one fresh SSH key-file keyslot for a test.
type SSHIdentity struct {
	Path       string
	Recipient  string
	Identities []age.Identity
}

func (SSHIdentity) String() string { return "sopsagetest.SSHIdentity(redacted)" }

// NewSSHIdentityFile generates a fresh unencrypted SSH ed25519 or RSA key file
// in t.TempDir() with mode 0600 and returns its path, recipient and identity.
func NewSSHIdentityFile(t testing.TB, keyType string) SSHIdentity {
	t.Helper()
	var block *pem.Block
	switch keyType {
	case "ed25519":
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate ed25519 key: %v", err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatalf("marshal ed25519 key: %v", err)
		}
		block = &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	case "rsa":
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate rsa key: %v", err)
		}
		block = &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}
	default:
		t.Fatalf("unknown SSH key type %q", keyType)
	}
	data := pem.EncodeToMemory(block)
	path := filepath.Join(t.TempDir(), "id_"+keyType)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write SSH key: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod SSH key: %v", err)
	}
	ids, recipient, err := sopsage.LoadSSHIdentityFile(path)
	if err != nil {
		t.Fatalf("LoadSSHIdentityFile: %v", err)
	}
	if recipient == "" || len(ids) == 0 {
		t.Fatal(errors.New("SSH identity helper returned no recipient"))
	}
	return SSHIdentity{Path: path, Recipient: recipient, Identities: ids}
}
