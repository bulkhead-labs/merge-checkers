package ingest_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ingest"
)

type storefrontTokenSource struct {
	mu   sync.Mutex
	seen []string
}

func (s *storefrontTokenSource) Mint(_ context.Context, repo string) (ingest.Token, error) {
	s.mu.Lock()
	s.seen = append(s.seen, repo)
	s.mu.Unlock()
	return ingest.Token{}, errors.New("stop after recording the gated repo")
}

func TestS_259_8_PolicyStorefrontGatesLowercaseWebhookRepo(t *testing.T) {
	const secret = "whsec_storefront_0123456789"
	tokens := &storefrontTokenSource{}
	env := newEnv(t, envOptions{tokenSource: tokens})
	p := env.basePolicy()
	p.Repos = []string{"local/Storefront"}
	env.appendPolicy(p)

	receiver, err := ingest.NewReceiver(ingest.ReceiverOptions{
		Secret:  secret,
		Repos:   p.Repos,
		Service: env.svc,
	})
	if err != nil {
		t.Fatalf("NewReceiver: %v", err)
	}
	t.Cleanup(receiver.Close)
	server := httptest.NewServer(http.HandlerFunc(receiver.ServeHTTP))
	t.Cleanup(server.Close)

	body := []byte(`{"action":"opened","number":1,"pull_request":{"number":1},"repository":{"name":"storefront","owner":{"login":"local"}}}`)
	if status := postWebhook(t, server.URL, secret, "pull_request", body); status != http.StatusAccepted {
		t.Fatalf("webhook status = %d, want 202", status)
	}
	waitIdle(t, receiver)
	tokens.mu.Lock()
	seen := append([]string(nil), tokens.seen...)
	tokens.mu.Unlock()
	if len(seen) == 0 {
		t.Fatal("policy repo local/Storefront did not gate webhook repo local/storefront")
	}
	for _, repo := range seen {
		if !strings.EqualFold(repo, "local/storefront") {
			t.Errorf("minted token for %q, want local/storefront", repo)
		}
	}
}
