// Package appkey provides the "sign this JWT" seam for the GitHub App key.
// The v0.5 KMS keyslot can implement JWTSigner without exposing key bytes.
package appkey

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// JWTSigner mints GitHub App JWTs.
type JWTSigner interface {
	// SignAppJWT returns an RS256 GitHub App JWT: iss=appID, iat=now-60s,
	// exp=now+9m.
	SignAppJWT(ctx context.Context, appID string, now time.Time) (string, error)
}

// FromPEM parses one unencrypted RSA private key in PKCS#1 or PKCS#8 PEM form.
// Keys smaller than 2048 bits, other key types, encrypted blocks and trailing
// data are rejected.
func FromPEM(pemBytes []byte) (JWTSigner, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("appkey: no PEM block")
	}
	if len(block.Headers) != 0 {
		return nil, errors.New("appkey: encrypted or decorated PEM block")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("appkey: trailing data after PEM block")
	}
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("appkey: invalid PKCS#1 private key")
		}
		key = parsed
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("appkey: invalid PKCS#8 private key")
		}
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("appkey: not an RSA private key")
		}
		key = rsaKey
	default:
		return nil, errors.New("appkey: unsupported PEM block type")
	}
	if key == nil || key.N == nil || key.N.BitLen() < 2048 {
		return nil, errors.New("appkey: RSA key smaller than 2048 bits")
	}
	if err := key.Validate(); err != nil {
		return nil, errors.New("appkey: invalid RSA private key")
	}
	return &pemSigner{key: key}, nil
}

type pemSigner struct {
	key *rsa.PrivateKey
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type jwtClaims struct {
	Iss string `json:"iss"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
}

func (s *pemSigner) SignAppJWT(ctx context.Context, appID string, now time.Time) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if appID == "" {
		return "", errors.New("appkey: empty app id")
	}
	headerJSON, err := json.Marshal(jwtHeader{Alg: "RS256", Typ: "JWT"})
	if err != nil {
		return "", fmt.Errorf("appkey: encode header: %w", err)
	}
	claimsJSON, err := json.Marshal(jwtClaims{
		Iss: appID,
		Iat: now.Add(-60 * time.Second).Unix(),
		Exp: now.Add(9 * time.Minute).Unix(),
	})
	if err != nil {
		return "", fmt.Errorf("appkey: encode claims: %w", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", errors.New("appkey: sign failed")
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (s *pemSigner) String() string {
	return "appkey.JWTSigner(redacted)"
}

func (s *pemSigner) GoString() string {
	return "appkey.JWTSigner(redacted)"
}

func (s *pemSigner) Format(state fmt.State, verb rune) {
	_, _ = state.Write([]byte("appkey.JWTSigner(redacted)"))
}
