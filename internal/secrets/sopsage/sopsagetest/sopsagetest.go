// Package sopsagetest holds test helpers for sealing and loading SOPS files
// with a fresh age identity per test.
package sopsagetest

import (
	"path/filepath"
	"testing"

	"filippo.io/age"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
)

// Identity is one freshly generated age key-file keyslot for a test.
type Identity struct {
	Path       string
	Recipient  string
	Identities []age.Identity
}

func (Identity) String() string { return "sopsagetest.Identity(redacted)" }

// NewIdentity generates a fresh X25519 identity file in t.TempDir() with mode
// 0600 and returns its path, recipient and parsed identities.
func NewIdentity(t testing.TB) Identity {
	t.Helper()
	path := filepath.Join(t.TempDir(), "age.key")
	recipient, err := secrets.GenerateIdentityFile(path)
	if err != nil {
		t.Fatalf("GenerateIdentityFile: %v", err)
	}
	ids, err := secrets.LoadIdentityFile(path)
	if err != nil {
		t.Fatalf("LoadIdentityFile: %v", err)
	}
	return Identity{Path: path, Recipient: recipient, Identities: ids}
}

// Sealer returns a Sealer for dir using id's recipient and identities.
func Sealer(dir string, id Identity) sopsage.Sealer {
	return sopsage.Sealer{
		Dir:        dir,
		Recipients: []string{id.Recipient},
		Identities: id.Identities,
	}
}

// Seal creates or updates one value in dir for svc.
func Seal(t testing.TB, dir string, svc secrets.Service, name string, value []byte, id Identity) {
	t.Helper()
	if err := Sealer(dir, id).Set(svc, name, value); err != nil {
		t.Fatalf("seal %s/%s: %v", svc, name, err)
	}
}

// Load loads dir for svc with id and fails the test on error.
func Load(t testing.TB, dir string, svc secrets.Service, id Identity) *secrets.Bundle {
	t.Helper()
	bundle, err := sopsage.Load(dir, svc, id.Identities)
	if err != nil {
		t.Fatalf("load %s: %v", svc, err)
	}
	t.Cleanup(bundle.Destroy)
	return bundle
}
