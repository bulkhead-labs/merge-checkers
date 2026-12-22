package main

import (
	"errors"
	"fmt"
	"sync"

	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

func loadAppSigner(secretsDir, identityFile string) (appkey.JWTSigner, error) {
	ids, err := secrets.LoadIdentityFile(identityFile)
	if err != nil {
		return nil, err
	}
	bundle, err := sopsage.Load(secretsDir, secrets.Signer, ids)
	if err != nil {
		return nil, err
	}
	defer bundle.Destroy()
	keyBytes, err := bundle.Bytes(secrets.AppPrivateKey)
	if err != nil {
		return nil, err
	}
	defer clear(keyBytes)
	return appkey.FromPEM(keyBytes)
}

// mirrorBundleSource supplies static S3 SigV4 credentials from the sealed
// mirror bundle loaded once by cmd/mc. Every call returns fresh redacted
// s3.Credentials and clears its own temporary byte copies; the client clears
// its copy on Close and the bundle is destroyed right after s3.New.
type mirrorBundleSource struct {
	mu     sync.Mutex
	bundle *secrets.Bundle
}

func (s *mirrorBundleSource) Credentials() (s3.Credentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bundle == nil {
		return s3.Credentials{}, errors.New("mirror credentials are unavailable")
	}
	accessKeyID, err := s.bundle.Bytes(secrets.MirrorS3AccessKeyID)
	if err != nil {
		return s3.Credentials{}, fmt.Errorf("mirror access key id is unavailable: %w", secrets.ErrMissingKey)
	}
	defer clear(accessKeyID)
	if len(accessKeyID) == 0 {
		return s3.Credentials{}, errors.New("mirror access key id is empty")
	}
	secretKey, err := s.bundle.Bytes(secrets.MirrorS3SecretAccessKey)
	if err != nil {
		return s3.Credentials{}, fmt.Errorf("mirror secret access key is unavailable: %w", secrets.ErrMissingKey)
	}
	defer clear(secretKey)
	if len(secretKey) == 0 {
		return s3.Credentials{}, errors.New("mirror secret access key is empty")
	}
	var sessionToken []byte
	if token, err := s.bundle.Bytes(secrets.MirrorS3SessionToken); err == nil {
		sessionToken = token
		defer clear(sessionToken)
	} else if !errors.Is(err, secrets.ErrMissingKey) {
		return s3.Credentials{}, fmt.Errorf("mirror session token is unavailable: %w", secrets.ErrMissingKey)
	}
	creds := s3.NewCredentials(string(accessKeyID), secretKey, sessionToken)
	return creds, nil
}

// loadMirrorS3Source loads the mirror role's age identity and sealed
// secrets/mirror.sops.yaml (never mirror-read.sops.yaml) and returns a
// credentials source plus a destroy function that zeroes the bundle. Errors
// are sanitized: they identify the failed step, never a key or secret value.
func loadMirrorS3Source(m settings.Mirror) (s3.CredentialsSource, func(), error) {
	if m.SecretsDir == "" || m.AgeIdentityFile == "" {
		return nil, nil, errors.New("mirror secrets directory and age identity are required")
	}
	ids, err := secrets.LoadIdentityFile(m.AgeIdentityFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load mirror age identity: %w", err)
	}
	bundle, err := sopsage.Load(m.SecretsDir, secrets.Mirror, ids)
	if err != nil {
		return nil, nil, fmt.Errorf("load mirror secrets: %w", err)
	}
	source := &mirrorBundleSource{bundle: bundle}
	// Fail closed at startup on a missing or empty credential before building
	// the S3 client; the probe copy is cleared immediately.
	probe, err := source.Credentials()
	if err != nil {
		bundle.Destroy()
		return nil, nil, fmt.Errorf("load mirror credentials: %w", err)
	}
	probe.Clear()
	return source, bundle.Destroy, nil
}

// loadMirrorReadS3Source loads the separate host-side read-only age identity
// and sealed secrets/mirror-read.sops.yaml (never mirror.sops.yaml) for
// `mc audit verify --mirror` and `mc doctor --host`. Errors are sanitized and
// preserve the secrets sentinel classes without echoing secret values.
func loadMirrorReadS3Source(secretsDir, identityFile string) (s3.CredentialsSource, func(), error) {
	if secretsDir == "" || identityFile == "" {
		return nil, nil, errors.New("mirror-read secrets directory and age identity are required")
	}
	ids, err := secrets.LoadIdentityFile(identityFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load mirror-read age identity: %w", err)
	}
	bundle, err := sopsage.Load(secretsDir, secrets.MirrorRead, ids)
	if err != nil {
		return nil, nil, fmt.Errorf("load mirror-read secrets: %w", err)
	}
	source := &mirrorBundleSource{bundle: bundle}
	probe, err := source.Credentials()
	if err != nil {
		bundle.Destroy()
		return nil, nil, fmt.Errorf("load mirror-read credentials: %w", err)
	}
	probe.Clear()
	return source, bundle.Destroy, nil
}
