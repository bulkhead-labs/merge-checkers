package sopsage

import (
	"errors"
	"testing"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/pgp"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
)

func TestValidateTreeNonAgeKeyGroupRefused(t *testing.T) {
	tree := &sops.Tree{
		Metadata: sops.Metadata{
			KeyGroups: []sops.KeyGroup{{&pgp.MasterKey{
				Fingerprint:  "0123456789ABCDEF0123456789ABCDEF01234567",
				EncryptedKey: "unused",
			}}},
			MessageAuthenticationCode: "mac",
		},
		Branches: sops.TreeBranches{{{Key: "github_app_private_key", Value: "ENC[AES256_GCM,data:AA==,iv:AA==,tag:AA==,type:str]"}}},
	}
	if err := validateTree(tree); !errors.Is(err, secrets.ErrFormat) {
		t.Errorf("validateTree non-age key group error = %v, want ErrFormat", err)
	}
}
