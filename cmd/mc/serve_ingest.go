package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/ingest"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

type missingTokenSource struct{}

func (missingTokenSource) Mint(context.Context, string) (ingest.Token, error) {
	return ingest.Token{}, errors.New("ingest: MC_SIGNER_URL is not configured")
}

// ingestManager builds and refreshes the ingest receiver and reconciler from
// the org's latest policy (which carries the gated repo list). Before any
// policy exists there is no gated repo and deliveries get 503.
type ingestManager struct {
	pool          *pgxpool.Pool
	producer      *queue.Client
	github        *gh.Client
	blobs         *pgblob.Store
	signerClient  *signer.Client
	webhookSecret string

	buildMu  sync.Mutex
	mu       sync.RWMutex
	org      string
	repoSig  string
	receiver *ingest.Receiver
	cancel   context.CancelFunc
	closed   bool
}

func newIngestManager(pool *pgxpool.Pool, producer *queue.Client, github *gh.Client, blobs *pgblob.Store, signerClient *signer.Client, webhookSecret string) *ingestManager {
	return &ingestManager{
		pool:          pool,
		producer:      producer,
		github:        github,
		blobs:         blobs,
		signerClient:  signerClient,
		webhookSecret: webhookSecret,
	}
}

func (m *ingestManager) loadPolicy(ctx context.Context) (org string, repos []string, ok bool, err error) {
	orgs, err := queries.New(m.pool).PolicyVersionOrgs(ctx)
	if err != nil {
		return "", nil, false, fmt.Errorf("load policy orgs: %w", err)
	}
	if len(orgs) == 0 {
		return "", nil, false, nil
	}
	org = orgs[0]
	tx, err := m.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return "", nil, false, fmt.Errorf("begin policy read: %w", err)
	}
	defer tx.Rollback(context.Background())
	policy, _, err := facts.LatestPolicy(ctx, tx, org)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return "", nil, false, nil
		}
		return "", nil, false, err
	}
	repos = append([]string(nil), policy.Repos...)
	sort.Strings(repos)
	return org, repos, true, nil
}

func repoSignature(repos []string) string {
	return strings.Join(repos, "\x00")
}

func (m *ingestManager) ensure(ctx context.Context) error {
	m.buildMu.Lock()
	defer m.buildMu.Unlock()
	org, repos, ok, err := m.loadPolicy(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	sig := repoSignature(repos)

	m.mu.RLock()
	same := m.receiver != nil && m.org == org && m.repoSig == sig && !m.closed
	m.mu.RUnlock()
	if same {
		return nil
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	if m.receiver != nil && m.org == org && m.repoSig == sig {
		m.mu.Unlock()
		return nil
	}
	oldCancel := m.cancel
	oldReceiver := m.receiver
	m.cancel = nil
	m.receiver = nil
	m.mu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	if oldReceiver != nil {
		oldReceiver.Close()
	}

	var tokens ingest.TokenSource = missingTokenSource{}
	if m.signerClient != nil {
		tokens = ingest.SignerTokenSource{Client: m.signerClient}
	}
	log := flow.LiveLog(m.producer)
	svc, err := ingest.New(ingest.Options{
		Org:    org,
		Github: m.github,
		Tokens: tokens,
		Blobs:  m.blobs,
		Pool:   m.pool,
		Log:    log,
	})
	if err != nil {
		return err
	}
	reconciler, err := ingest.NewReconciler(ingest.ReconcilerOptions{
		Service: svc,
		Repos:   repos,
	})
	if err != nil {
		return err
	}
	receiver, err := ingest.NewReceiver(ingest.ReceiverOptions{
		Secret:     m.webhookSecret,
		Repos:      repos,
		Service:    svc,
		Reconciler: reconciler,
	})
	if err != nil {
		return err
	}
	reconcileCtx, cancel := context.WithCancel(context.Background())
	go func() { _ = reconciler.Run(reconcileCtx) }()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		cancel()
		receiver.Close()
		return nil
	}
	m.org = org
	m.repoSig = sig
	m.receiver = receiver
	m.cancel = cancel
	m.mu.Unlock()
	return nil
}

func (m *ingestManager) run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = m.ensure(ctx)
		}
	}
}

func (m *ingestManager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := m.ensure(r.Context()); err != nil {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.receiver == nil || m.closed {
		http.Error(w, "not configured", http.StatusServiceUnavailable)
		return
	}
	m.receiver.ServeHTTP(w, r)
}

func (m *ingestManager) Close() {
	m.mu.Lock()
	m.closed = true
	cancel := m.cancel
	recv := m.receiver
	m.cancel = nil
	m.receiver = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if recv != nil {
		recv.Close()
	}
}
