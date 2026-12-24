package sopsage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/armor"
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
	identities  []age.Identity
	pluginPaths map[string]string
	ui          *PluginUI
	ioTimeout   time.Duration
}

func newAgeKeyClient(ids []age.Identity, opts Options) (*ageKeyClient, error) {
	out := make([]age.Identity, 0, len(ids))
	for _, id := range ids {
		switch id.(type) {
		case nil:
			return nil, fmt.Errorf("secrets: identity: %w", secrets.ErrIdentity)
		case *age.X25519Identity, *agessh.Ed25519Identity, *agessh.RSAIdentity, *pluginIdentity:
			out = append(out, id)
		default:
			return nil, fmt.Errorf("secrets: identity type: %w", secrets.ErrIdentity)
		}
	}
	return &ageKeyClient{
		identities:  out,
		pluginPaths: clonePluginPaths(opts.PluginPaths),
		ui:          opts.UI,
		ioTimeout:   opts.PluginIOTimeout,
	}, nil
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
	parsed, err := parseKeyslotRecipient(k.AgeKey.Recipient)
	if err != nil {
		return nil, errUnsupportedKey
	}
	var rec age.Recipient
	switch parsed.kind {
	case recipientX25519:
		rec, err = age.ParseX25519Recipient(k.AgeKey.Recipient)
	case recipientSSH:
		rec, err = agessh.ParseRecipient(k.AgeKey.Recipient)
	case recipientPlugin:
		rec = &pluginRecipient{
			name:     parsed.plugin,
			encoding: k.AgeKey.Recipient,
			paths:    c.pluginPaths,
			ui:       c.ui,
			timeout:  c.ioTimeout,
		}
	default:
		err = errUnsupportedKey
	}
	if err != nil {
		return nil, errUnsupportedKey
	}
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, rec)
	if err != nil {
		return nil, errAgeEncrypt
	}
	if _, err := w.Write(req.Plaintext); err != nil {
		clear(buf.Bytes())
		return nil, errAgeEncrypt
	}
	if err := w.Close(); err != nil {
		clear(buf.Bytes())
		return nil, errAgeEncrypt
	}
	if err := aw.Close(); err != nil {
		clear(buf.Bytes())
		return nil, errAgeEncrypt
	}
	out := buf.Bytes()
	cp := append([]byte(nil), out...)
	clear(out)
	return &keyservice.EncryptResponse{Ciphertext: cp}, nil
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
	parsed, err := parseKeyslotRecipient(k.AgeKey.Recipient)
	if err != nil {
		return nil, errUnsupportedKey
	}
	candidates := make([]age.Identity, 0, len(c.identities))
	for _, id := range c.identities {
		switch v := id.(type) {
		case *age.X25519Identity:
			if parsed.kind == recipientX25519 {
				candidates = append(candidates, v)
			}
		case *agessh.Ed25519Identity, *agessh.RSAIdentity:
			if parsed.kind == recipientSSH {
				candidates = append(candidates, id)
			}
		case *pluginIdentity:
			if parsed.kind == recipientPlugin && v.name == parsed.plugin {
				candidates = append(candidates, &pluginIdentity{
					name:     v.name,
					encoding: v.encoding,
					paths:    clonePluginPaths(c.pluginPaths),
					ui:       c.ui,
					timeout:  c.ioTimeout,
				})
			}
		}
	}
	if len(candidates) == 0 {
		return nil, errAgeDecrypt
	}
	enc := []byte(req.Ciphertext)
	defer clear(enc)
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(enc)), candidates...)
	if err != nil {
		return nil, errAgeDecrypt
	}
	out, err := io.ReadAll(io.LimitReader(r, 1<<10))
	if err != nil || len(out) != 32 {
		clear(out)
		return nil, errAgeDecrypt
	}
	return &keyservice.DecryptResponse{Plaintext: out}, nil
}
