package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/alerts"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/flow/checkrun"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/mcp"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/watch"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// serveRootHandler composes /v1, the MCP endpoint and the UI through
// apiHandler while keeping the GitHub webhook receiver on its own path. The
// exact /mcp path is mounted ahead of the UI catch-all; /mcp/ subtree paths are
// not served.
func serveRootHandler(apiHandler, mcpHandler, webhook http.Handler) http.Handler {
	root := http.NewServeMux()
	root.Handle("/mcp", mcpHandler)
	root.HandleFunc("/mcp/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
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
	if err := runServeRole(ctx, s, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "mc serve: %v\n", err)
		return 1
	}
	return 0
}

type appSecrets struct {
	WebhookSecret     string
	OAuthClientID     string
	OAuthClientSecret []byte
	// Optional interim mirror alert webhook settings from app.sops.yaml.
	AlertURL     string
	AlertSecret  []byte
	AlertWarning string
}

func (a *appSecrets) clear() {
	if a == nil {
		return
	}
	a.WebhookSecret = ""
	clear(a.OAuthClientSecret)
	a.OAuthClientSecret = nil
	clear(a.AlertSecret)
	a.AlertSecret = nil
	a.AlertURL = ""
}

// cloneAndClearSecret copies raw into a new byte slice and zeroes raw so the
// temporary decrypted copy does not linger after the copy is handed off.
func cloneAndClearSecret(raw []byte) []byte {
	out := append([]byte(nil), raw...)
	clear(raw)
	return out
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
	defer clear(rawSecret)
	if len(rawSecret) == 0 {
		return appSecrets{}, errors.New("OAuth client secret is empty")
	}
	out := appSecrets{
		WebhookSecret:     string(rawHook),
		OAuthClientID:     string(rawID),
		OAuthClientSecret: cloneAndClearSecret(rawSecret),
	}
	// Optional interim mirror alert webhook: both alert_webhook_url and
	// alert_webhook_secret present (non-empty) enables delivery; both absent
	// keeps log-only mode; partial or invalid values warn and disable
	// delivery without failing serve.
	rawURL, urlErr := bundle.Bytes(secrets.AlertWebhookURL)
	rawAlertSecret, secErr := bundle.Bytes(secrets.AlertWebhookSecret)
	urlMissing := errors.Is(urlErr, secrets.ErrMissingKey)
	secMissing := errors.Is(secErr, secrets.ErrMissingKey)
	switch {
	case urlErr == nil:
		defer clear(rawURL)
	case !urlMissing:
		out.AlertWarning = "alert webhook URL is unreadable"
	}
	switch {
	case secErr == nil:
		defer clear(rawAlertSecret)
	case !secMissing:
		if out.AlertWarning == "" {
			out.AlertWarning = "alert webhook secret is unreadable"
		}
	}
	if out.AlertWarning == "" {
		switch {
		case urlMissing && secMissing:
			// log-only, no warning
		case urlMissing || secMissing:
			out.AlertWarning = "alert webhook configuration is partial"
		case len(rawURL) == 0 || len(rawAlertSecret) == 0:
			out.AlertWarning = "alert webhook configuration is empty or invalid"
		default:
			out.AlertURL = string(rawURL)
			out.AlertSecret = cloneAndClearSecret(rawAlertSecret)
		}
	}
	return out, nil
}

type signerSettler struct {
	client *signer.Client
	logger *slog.Logger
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
		BaseRef:    req.BaseRef,
		PolicyHash: req.PolicyHash,
		DecisionID: req.DecisionID,
	})
	if err == nil {
		return nil
	}
	var apiErr *signer.APIError
	// 400 invalid_request is terminal too: retrying a request the signer
	// deterministically refuses (for example a base branch too long to encode
	// as a check name) would just exhaust River attempts and loop through the
	// recovery sweep. The decision already records base_ref_unencodable so the
	// PR stays blocked with a visible reason.
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusBadRequest {
		logger := s.logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("signer settle refused as terminal",
			"status", apiErr.Status,
			"code", apiErr.Code,
			"repo", req.Repo,
			"pr", req.PR,
			"base_ref", req.BaseRef,
			"decision_id", req.DecisionID,
		)
		return nil
	}
	if errors.As(err, &apiErr) && (apiErr.Status == http.StatusNotFound || apiErr.Status == http.StatusConflict) {
		return nil
	}
	return err
}

// proposalsSweepPeriodic builds the serve-side periodic proposals.sweep job
// that applies approved proposals once applies_at passes and supersedes
// stale-base ones.
// serveQueues returns the River queues serve works. Every job inserted by
// serve (including the mirror watcher periodic job) must target one of these.
func serveQueues() map[string]river.QueueConfig {
	return map[string]river.QueueConfig{
		queue.QueueDecide: {MaxWorkers: 4},
		queue.QueueSettle: {MaxWorkers: 4},
	}
}

// serveWorkers returns serve's River worker registry. Besides the flow,
// proposal and optional mirror workers, serve registers a rescue-only
// check.run worker so serve's River leader rescuer knows the kind and its
// WorkerRescueAfter timeout without serving the checks queue itself.
func serveWorkers(flowSvc *flow.Service, sweeper *proposals.Sweeper, watcher *watch.Watcher, logger *slog.Logger) *river.Workers {
	workers := river.NewWorkers()
	river.AddWorker(workers, &flow.OpenWorker{Svc: flowSvc})
	river.AddWorker(workers, &flow.CombineWorker{Svc: flowSvc})
	river.AddWorker(workers, &flow.DenyApplyWorker{Svc: flowSvc})
	river.AddWorker(workers, &flow.SettleWorker{Svc: flowSvc})
	river.AddWorker(workers, &flow.SweepWorker{Svc: flowSvc})
	river.AddWorker(workers, &proposals.SweepWorker{Svc: sweeper})
	river.AddWorker(workers, &checkrun.RescueOnlyWorker{})
	if watcher != nil {
		river.AddWorker(workers, &watch.Worker{Watcher: watcher, Logger: logger})
	}
	return workers
}

// serveQueueConfig returns the serve role's River client config. Serve is
// the only role that participates in leader election and owns periodic jobs,
// retries, rescues and cleanup.
func serveQueueConfig(workers *river.Workers, periodic []*river.PeriodicJob) queue.Config {
	return queue.Config{
		Queues:       serveQueues(),
		Workers:      workers,
		PeriodicJobs: periodic,
	}
}

func proposalsSweepPeriodic() *river.PeriodicJob {
	return river.NewPeriodicJob(
		river.PeriodicInterval(time.Minute),
		func() (river.JobArgs, *river.InsertOpts) { return proposals.SweepArgs{}, nil },
		&river.PeriodicJobOpts{ID: "proposals-sweep", RunOnStart: true},
	)
}

func runServeRole(ctx context.Context, s settings.Settings, stdout, stderr io.Writer) error {
	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	pool, err := openRolePool(ctx, s.DatabaseURL, store.RoleApp)
	if err != nil {
		return err
	}
	defer pool.Close()
	appSec, err := loadAppSecrets(s)
	if err != nil {
		return fmt.Errorf("webhook secret: %w", err)
	}
	defer appSec.clear()
	if appSec.AlertWarning != "" {
		logger.Warn("mirror alert webhook delivery disabled", "reason", appSec.AlertWarning)
	}
	var alertSender *alerts.Sender
	if appSec.AlertURL != "" && len(appSec.AlertSecret) > 0 {
		sender, serr := alerts.NewSender(alerts.Config{URL: appSec.AlertURL, Secret: appSec.AlertSecret})
		clear(appSec.AlertSecret)
		appSec.AlertSecret = nil
		if serr != nil {
			logger.Warn("mirror alert webhook delivery disabled", "reason", "invalid webhook configuration")
		} else {
			alertSender = sender
			defer alertSender.Close()
		}
	}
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
		Settler:  signerSettler{client: signerClient, logger: logger},
	})
	if err != nil {
		return err
	}
	periodic := []*river.PeriodicJob{
		river.NewPeriodicJob(
			river.PeriodicInterval(time.Minute),
			func() (river.JobArgs, *river.InsertOpts) { return flow.SweepArgs{}, nil },
			&river.PeriodicJobOpts{ID: "runs-sweep", RunOnStart: true},
		),
		proposalsSweepPeriodic(),
	}
	// Optional mirror watcher: invalid thresholds log and disable the watcher
	// without failing serve; the watcher reads only Postgres as mc_app and
	// never touches S3 or gate paths.
	var watcher *watch.Watcher
	alertCfg, alertErr := settings.LoadMirrorAlert(nil)
	if alertErr != nil {
		logger.Warn("mirror watcher disabled", "reason", alertErr.Error())
	} else if w, werr := watch.New(watch.Options{
		Pool:          pool,
		Sender:        alertSender,
		AlertFailures: alertCfg.Failures,
		AlertLag:      alertCfg.Lag,
		Logger:        logger,
	}); werr != nil {
		logger.Warn("mirror watcher disabled", "reason", "invalid watcher settings")
	} else {
		watcher = w
		periodic = append(periodic, watch.NewPeriodicJob())
	}
	workers := serveWorkers(flowSvc, proposals.NewSweeper(pool), watcher, logger)
	serveQueue, err := queue.NewClient(pool, serveQueueConfig(workers, periodic))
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

	var doctorAppID int64
	if s.GitHubAppID != "" {
		if v, perr := strconv.ParseInt(s.GitHubAppID, 10, 64); perr == nil && v > 0 {
			doctorAppID = v
		}
	}
	httpOpts := httpapi.DefaultOptions()
	httpOpts.OAuth = oauthClient
	httpOpts.Producer = producer
	httpOpts.Blobs = blobs
	httpOpts.MDS3 = mds3.NewVerifier(s.MDS3Metadata, mds3.PinnedRoots())
	httpOpts.DoctorClient = ghClient
	httpOpts.DoctorTokens = signerDoctorTokens{client: signerClient}
	httpOpts.DoctorAppID = doctorAppID
	apiServer := httpapi.NewServer(pool, httpOpts)
	apiHandler := apiServer.Handler()
	mcpHandler := mcp.NewHandler(mcp.Options{
		Service:       apiServer.Service(),
		Authenticator: apiServer.Authenticator(),
	})
	root := serveRootHandler(apiHandler, mcpHandler, manager)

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
	// End open event streams as shutdown starts so an open browser tab does
	// not hold Shutdown for its whole timeout. Other requests still finish.
	server.RegisterOnShutdown(apiServer.CloseStreams)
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
