package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
)

// serveRootHandler composes /v1 and the UI through apiHandler while keeping
// the GitHub webhook receiver on its own path.
func serveRootHandler(apiHandler, webhook http.Handler) http.Handler {
	root := http.NewServeMux()
	root.Handle("/v1/", apiHandler)
	root.Handle("/webhooks/github", webhook)
	root.Handle("/", apiHandler)
	return root
}

func runServe(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: mc serve")
		return 2
	}
	s := settings.Load(nil)
	required := []struct {
		env string
		val string
	}{
		{settings.EnvDatabaseURL, s.DatabaseURL},
		{settings.EnvListenAddr, s.ListenAddr},
		{settings.EnvGitHubAPIURL, s.GitHubAPIURL},
		{settings.EnvSecretsDir, s.SecretsDir},
		{settings.EnvAgeIdentityFile, s.AgeIdentityFile},
	}
	for _, r := range required {
		if r.val == "" {
			fmt.Fprintf(stderr, "mc serve: %s is required\n", r.env)
			return 1
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runServeRole(ctx, s, stdout); err != nil {
		fmt.Fprintf(stderr, "mc serve: %v\n", err)
		return 1
	}
	return 0
}

type appSecrets struct {
	WebhookSecret     string
	OAuthClientID     string
	OAuthClientSecret []byte
}

func (a *appSecrets) clear() {
	if a == nil {
		return
	}
	a.WebhookSecret = ""
	clear(a.OAuthClientSecret)
	a.OAuthClientSecret = nil
}

func loadAppSecrets(s settings.Settings) (appSecrets, error) {
	if s.SecretsDir == "" || s.AgeIdentityFile == "" {
		return appSecrets{}, errors.New("app secrets directory and age identity are required")
	}
	ids, err := secrets.LoadIdentityFile(s.AgeIdentityFile)
	if err != nil {
		return appSecrets{}, fmt.Errorf("load app age identity: %w", err)
	}
	bundle, err := sopsage.Load(s.SecretsDir, secrets.App, ids)
	if err != nil {
		return appSecrets{}, fmt.Errorf("load app secrets: %w", err)
	}
	defer bundle.Destroy()
	rawHook, err := bundle.Bytes(secrets.GitHubWebhookSecret)
	if err != nil {
		return appSecrets{}, fmt.Errorf("read %s: %w", secrets.GitHubWebhookSecret, err)
	}
	defer clear(rawHook)
	if len(rawHook) == 0 {
		return appSecrets{}, errors.New("webhook secret is empty")
	}
	rawID, err := bundle.Bytes(secrets.GitHubOAuthClientID)
	if err != nil {
		return appSecrets{}, fmt.Errorf("read %s: %w", secrets.GitHubOAuthClientID, err)
	}
	defer clear(rawID)
	if len(rawID) == 0 {
		return appSecrets{}, errors.New("OAuth client id is empty")
	}
	rawSecret, err := bundle.Bytes(secrets.GitHubOAuthClientSecret)
	if err != nil {
		return appSecrets{}, fmt.Errorf("read %s: %w", secrets.GitHubOAuthClientSecret, err)
	}
	if len(rawSecret) == 0 {
		clear(rawSecret)
		return appSecrets{}, errors.New("OAuth client secret is empty")
	}
	return appSecrets{
		WebhookSecret:     string(rawHook),
		OAuthClientID:     string(rawID),
		OAuthClientSecret: append([]byte(nil), rawSecret...),
	}, nil
}

type signerSettler struct {
	client *signer.Client
}

func (s signerSettler) Settle(ctx context.Context, req flow.SettleTarget) error {
	if s.client == nil {
		return errors.New("serve: MC_SIGNER_URL is not configured")
	}
	_, err := s.client.Settle(ctx, signer.SettleRequest{
		Org:        req.Org,
		Repo:       req.Repo,
		PR:         req.PR,
		Head:       req.Head,
		Base:       req.Base,
		PolicyHash: req.PolicyHash,
		DecisionID: req.DecisionID,
	})
	if err == nil {
		return nil
	}
	var apiErr *signer.APIError
	if errors.As(err, &apiErr) && (apiErr.Status == http.StatusNotFound || apiErr.Status == http.StatusConflict) {
		return nil
	}
	return err
}

// proposalsSweepPeriodic builds the serve-side periodic proposals.sweep job
// that applies approved proposals once applies_at passes and supersedes
// stale-base ones.
func proposalsSweepPeriodic() *river.PeriodicJob {
	return river.NewPeriodicJob(
		river.PeriodicInterval(time.Minute),
		func() (river.JobArgs, *river.InsertOpts) { return proposals.SweepArgs{}, nil },
		&river.PeriodicJobOpts{ID: "proposals-sweep", RunOnStart: true},
	)
}

func runServeRole(ctx context.Context, s settings.Settings, stdout io.Writer) error {
	pool, err := openAppPool(ctx, s.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	appSec, err := loadAppSecrets(s)
	if err != nil {
		return fmt.Errorf("webhook secret: %w", err)
	}
	defer appSec.clear()
	if err := settings.ValidateGitHubWebURL(s.GitHubWebURL); err != nil {
		return fmt.Errorf("%s: %w", settings.EnvGitHubWebURL, err)
	}
	webhookSecret := appSec.WebhookSecret
	oauthClient, err := gh.NewOAuth(s.GitHubAPIURL, s.GitHubWebURL, appSec.OAuthClientID, appSec.OAuthClientSecret, nil)
	if err != nil {
		return fmt.Errorf("github OAuth client: %w", err)
	}
	clear(appSec.OAuthClientSecret)
	appSec.OAuthClientSecret = nil

	ghClient, err := gh.New(s.GitHubAPIURL, nil)
	if err != nil {
		return fmt.Errorf("github client: %w", err)
	}
	var signerClient *signer.Client
	if s.SignerURL != "" {
		signerClient, err = signer.NewClient(s.SignerURL, nil)
		if err != nil {
			return fmt.Errorf("signer client: %w", err)
		}
	}
	blobs, err := pgblob.New(pool)
	if err != nil {
		return fmt.Errorf("blob store: %w", err)
	}
	producer, err := queue.NewProducer(pool)
	if err != nil {
		return fmt.Errorf("queue producer: %w", err)
	}
	log := events.NewLog(append(append(append(flow.Projectors(), keys.Projectors()...), release.Projectors()...), proposals.Projectors()...)...)
	flowSvc, err := flow.NewService(flow.Options{
		Pool:     pool,
		Producer: producer,
		Log:      log,
		Blobs:    blobs,
		Settler:  signerSettler{client: signerClient},
	})
	if err != nil {
		return err
	}
	workers := river.NewWorkers()
	river.AddWorker(workers, &flow.OpenWorker{Svc: flowSvc})
	river.AddWorker(workers, &flow.CombineWorker{Svc: flowSvc})
	river.AddWorker(workers, &flow.SettleWorker{Svc: flowSvc})
	river.AddWorker(workers, &flow.SweepWorker{Svc: flowSvc})
	river.AddWorker(workers, &proposals.SweepWorker{Svc: proposals.NewSweeper(pool)})
	periodic := []*river.PeriodicJob{
		river.NewPeriodicJob(
			river.PeriodicInterval(time.Minute),
			func() (river.JobArgs, *river.InsertOpts) { return flow.SweepArgs{}, nil },
			&river.PeriodicJobOpts{ID: "runs-sweep", RunOnStart: true},
		),
		proposalsSweepPeriodic(),
	}
	serveQueue, err := queue.NewClient(pool, queue.Config{
		Queues: map[string]river.QueueConfig{
			queue.QueueDecide: {MaxWorkers: 4},
			queue.QueueSettle: {MaxWorkers: 4},
		},
		Workers:      workers,
		PeriodicJobs: periodic,
	})
	if err != nil {
		return err
	}
	if err := serveQueue.Start(ctx); err != nil {
		return fmt.Errorf("start queue: %w", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = serveQueue.Stop(stopCtx)
	}()

	manager := newIngestManager(pool, producer, ghClient, blobs, signerClient, webhookSecret)
	defer manager.Close()
	if err := manager.ensure(ctx); err != nil {
		return fmt.Errorf("ingest setup: %w", err)
	}
	go manager.run(ctx)

	httpOpts := httpapi.DefaultOptions()
	httpOpts.OAuth = oauthClient
	httpOpts.Producer = producer
	httpOpts.Blobs = blobs
	httpOpts.MDS3 = mds3.NewVerifier(s.MDS3Metadata, mds3.PinnedRoots())
	apiHandler := httpapi.NewServer(pool, httpOpts).Handler()
	root := serveRootHandler(apiHandler, manager)

	listener, err := net.Listen("tcp", s.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.IP == nil || !tcpAddr.IP.IsLoopback() {
		_ = listener.Close()
		return fmt.Errorf("listen address %s is not loopback", s.ListenAddr)
	}
	server := &http.Server{
		Handler:           root,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		// No global WriteTimeout: SSE streams manage per-write deadlines.
	}
	url := "http://" + listener.Addr().String()
	line, err := json.Marshal(struct {
		Event string `json:"event"`
		URL   string `json:"url"`
	}{Event: "ready", URL: url})
	if err != nil {
		_ = listener.Close()
		return fmt.Errorf("encode ready line: %w", err)
	}
	if _, err := fmt.Fprintln(stdout, string(line)); err != nil {
		_ = listener.Close()
		return fmt.Errorf("write ready line: %w", err)
	}

	serveErr := make(chan error, 1)
	go func() {
		err := server.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		serveErr <- err
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
		if err := <-serveErr; err != nil {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	case err := <-serveErr:
		if err != nil {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	}
}
