package sopsage

import (
	"context"
	"errors"
	"fmt"

	"filippo.io/age"
	soverage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/keyservice"
	"google.golang.org/grpc"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
)

var (
	errUnsupportedKey = errors.New("secrets: unsupported key type")
	errAgeEncrypt     = errors.New("secrets: age key encryption failed")
	errAgeDecrypt     = errors.New("secrets: age key decryption failed")
)

// ageKeyClient is an in-process keyservice client that handles age data keys
// only. Decryption uses the identities passed to the client and never calls
// SOPS's local key service or identity loading from the environment.
type ageKeyClient struct {
	identities []age.Identity
}

func newAgeKeyClient(ids []age.Identity) (*ageKeyClient, error) {
	out := make([]age.Identity, 0, len(ids))
	for _, id := range ids {
		if id == nil {
			return nil, fmt.Errorf("secrets: identity: %w", secrets.ErrIdentity)
		}
		if _, ok := id.(*age.X25519Identity); !ok {
			return nil, fmt.Errorf("secrets: identity type: %w", secrets.ErrIdentity)
		}
		out = append(out, id)
	}
	return &ageKeyClient{identities: out}, nil
}

func (c *ageKeyClient) Encrypt(ctx context.Context, req *keyservice.EncryptRequest, _ ...grpc.CallOption) (*keyservice.EncryptResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req == nil || req.Key == nil {
		return nil, errUnsupportedKey
	}
	k, ok := req.Key.KeyType.(*keyservice.Key_AgeKey)
	if !ok || k.AgeKey == nil {
		return nil, errUnsupportedKey
	}
	if _, err := age.ParseX25519Recipient(k.AgeKey.Recipient); err != nil {
		return nil, errUnsupportedKey
	}
	mk := &soverage.MasterKey{Recipient: k.AgeKey.Recipient}
	if err := mk.Encrypt(req.Plaintext); err != nil {
		return nil, errAgeEncrypt
	}
	return &keyservice.EncryptResponse{Ciphertext: []byte(mk.EncryptedKey)}, nil
}

func (c *ageKeyClient) Decrypt(ctx context.Context, req *keyservice.DecryptRequest, _ ...grpc.CallOption) (*keyservice.DecryptResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(c.identities) == 0 {
		return nil, fmt.Errorf("secrets: identity: %w", secrets.ErrIdentity)
	}
	if req == nil || req.Key == nil {
		return nil, errUnsupportedKey
	}
	k, ok := req.Key.KeyType.(*keyservice.Key_AgeKey)
	if !ok || k.AgeKey == nil {
		return nil, errUnsupportedKey
	}
	if _, err := age.ParseX25519Recipient(k.AgeKey.Recipient); err != nil {
		return nil, errUnsupportedKey
	}
	mk := &soverage.MasterKey{
		Recipient:    k.AgeKey.Recipient,
		EncryptedKey: string(req.Ciphertext),
	}
	soverage.ParsedIdentities(c.identities).ApplyToMasterKey(mk)
	out, err := mk.Decrypt()
	if err != nil {
		return nil, errAgeDecrypt
	}
	return &keyservice.DecryptResponse{Plaintext: out}, nil
}
