package ingest

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/signer"
)

// Token is one repository-scoped ingest read token.
type Token struct {
	Token     string
	ExpiresAt time.Time
}

// TokenSource mints repository-scoped ingest read tokens.
type TokenSource interface {
	Mint(ctx context.Context, repo string) (Token, error)
}

// SignerTokenSource gets ingest tokens from the signer's mint-read-token
// endpoint.
type SignerTokenSource struct {
	Client *signer.Client
}

// Mint asks the signer for an ingest token for repo.
func (s SignerTokenSource) Mint(ctx context.Context, repo string) (Token, error) {
	if s.Client == nil {
		return Token{}, errors.New("ingest: signer client is required")
	}
	resp, err := s.Client.MintReadToken(ctx, signer.MintRequest{Repo: repo, Purpose: "ingest"})
	if err != nil {
		return Token{}, fmt.Errorf("ingest: mint read token: %w", err)
	}
	if resp.Token == "" {
		return Token{}, errors.New("ingest: signer returned an empty token")
	}
	exp, err := time.Parse(time.RFC3339, resp.ExpiresAt)
	if err != nil {
		return Token{}, fmt.Errorf("ingest: signer token expiry: %w", err)
	}
	return Token{Token: resp.Token, ExpiresAt: exp}, nil
}
