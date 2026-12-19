package main

import (
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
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
