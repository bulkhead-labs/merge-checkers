package flow_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v93/github"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/flow/checkrun"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/ingest"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/policystore"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
	"github.com/bulkhead-labs/merge-checkers/internal/store"

	"bytes"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"strconv"
	"strings"
)

// testLogWriter sends the webhook receiver's log lines to the test log so a
// swallowed ingest-trigger error surfaces instead of a bare timeout.
type testLogWriter struct{ t *testing.T }

func (w testLogWriter) Write(p []byte) (int, error) {
	w.t.Helper()
	w.t.Logf("flow receiver: %s", bytes.TrimRight(p, "\n"))
	return len(p), nil
}

type flowOptions struct {
	registry          *checks.Registry
	modelRunner       checks.ModelRunner
	runDeadline       time.Duration
	clock             func() time.Time
	startQueues       bool
	noRuleset         bool
	maxCommits        int
	retryDelay        time.Duration
	maxRetryDelay     time.Duration
	sweepPhaseTimeout time.Duration
	appMaxConns       int32
	wrapGitHub        func(http.Handler) http.Handler
}

type flowEnv struct {
	t             *testing.T
	db            *pgtest.DB
	appPool       *pgxpool.Pool
	workerPool    *pgxpool.Pool
	signerPool    *pgxpool.Pool
	adminPool     *pgxpool.Pool
	fake          *ghfaketest.Env
	ghApp         *ghfaketest.App
	inst          *ghfake.Installation
	ghClient      *gh.Client
	signerSvc     *signer.Service
	signerClient  *signer.Client
	signerURL     string
	signerDown    *atomic.Bool
	blobs         *pgblob.Store
	producer      *queue.Client
	flowSvc       *flow.Service
	checkSvc      *checkrun.Service
	ingestSvc     *ingest.Service
	receiver      *ingest.Receiver
	receiverSrv   *httptest.Server
	serveQueue    *queue.Client
	workerQueue   *queue.Client
	retryDelay    time.Duration
	maxRetryDelay time.Duration
	webhookSecret string
	org           string
	repo          string
	aliceTok      string
	baseSHA       string
	prSeq         int
	mu            sync.Mutex
	custom        map[string]func(context.Context, string, *gogithub.Client)
}

type flowSettler struct{ client *signer.Client }

func (s flowSettler) Settle(ctx context.Context, req flow.SettleTarget) error {
	_, err := s.client.Settle(ctx, signer.SettleRequest{
		Org: req.Org, Repo: req.Repo, PR: req.PR, Head: req.Head, Base: req.Base, BaseRef: req.BaseRef,
		PolicyHash: req.PolicyHash, DecisionID: req.DecisionID,
	})
	if err == nil {
		return nil
	}
	var apiErr *signer.APIError
	if errors.As(err, &apiErr) && (apiErr.Status == http.StatusBadRequest || apiErr.Status == http.StatusNotFound || apiErr.Status == http.StatusConflict) {
		return nil
	}
	return err
}

// newEnv builds a complete in-process M1 flow environment.
func newEnv(t *testing.T, opts flowOptions) *flowEnv {
	t.Helper()
	if opts.registry == nil {
		opts.registry = checks.DefaultRegistry()
	}
	if opts.runDeadline <= 0 {
		opts.runDeadline = 10 * time.Minute
	}
	if opts.clock == nil {
		opts.clock = time.Now
	}
	db := pgtest.NewDB(t)
	var fake *ghfaketest.Env
	if opts.wrapGitHub != nil {
		fake = ghfaketest.StartWithHandler(t, ghfake.Config{}, opts.wrapGitHub)
	} else {
		fake = ghfaketest.Start(t)
	}
	fake.CreateOrg(t, "acme")
	fake.CreateRepo(t, "acme", "app", true)
	alice, aliceTok := fake.User(t, "alice")
	fake.SetOrgRole(t, "alice", "acme", "owner")
	bob, _ := fake.User(t, "bob")
	fake.SetOrgRole(t, "bob", "acme", "write")
	_ = alice
	_ = bob
	baseSHA := fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")

	ghApp := fake.NewApp(t, ghfaketest.DesignPermissions())
	inst := fake.InstallApp(t, ghApp, "acme", []string{"acme/app"}, nil)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(ghApp.PrivateKey)})
	defer clear(keyPEM)
	appKey, err := appkey.FromPEM(keyPEM)
	if err != nil {
		t.Fatalf("appkey.FromPEM: %v", err)
	}
	ghClient, err := gh.New(fake.APIURL, nil)
	if err != nil {
		t.Fatalf("github.New: %v", err)
	}
	appClient, err := ghClient.NewAppClient(appKey, strconv.FormatInt(ghApp.ID, 10))
	if err != nil {
		t.Fatalf("NewAppClient: %v", err)
	}
	appPool := db.PoolAs(t, store.RoleApp)
	if opts.appMaxConns > 0 {
		cfg, err := pgxpool.ParseConfig(db.DSNAs(store.RoleApp))
		if err != nil {
			t.Fatalf("parse app pool config: %v", err)
		}
		cfg.MaxConns = opts.appMaxConns
		pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
		if err != nil {
			t.Fatalf("open bounded app pool: %v", err)
		}
		t.Cleanup(pool.Close)
		appPool = pool
	}
	signerPool := db.PoolAs(t, store.RoleSigner)
	signerSvc, err := signer.NewService(signerPool, appClient, nil)
	if err != nil {
		t.Fatalf("signer.NewService: %v", err)
	}
	var signerDown atomic.Bool
	signerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if signerDown.Load() {
			http.Error(w, "signer unavailable", http.StatusServiceUnavailable)
			return
		}
		signerSvc.Handler().ServeHTTP(w, r)
	})
	signerSrv := httptest.NewServer(signerHandler)
	t.Cleanup(signerSrv.Close)
	signerClient, err := signer.NewClient(signerSrv.URL, signerSrv.Client())
	if err != nil {
		t.Fatalf("signer.NewClient: %v", err)
	}
	workerPool := db.PoolAs(t, store.RoleWorker)
	blobs, err := pgblob.New(appPool)
	if err != nil {
		t.Fatalf("pgblob.New: %v", err)
	}
	producer, err := queue.NewProducer(appPool)
	if err != nil {
		t.Fatalf("queue.NewProducer: %v", err)
	}
	workerBlobs, err := pgblob.New(workerPool)
	if err != nil {
		t.Fatalf("pgblob.New(worker): %v", err)
	}
	workerProducer, err := queue.NewProducer(workerPool)
	if err != nil {
		t.Fatalf("queue.NewProducer(worker): %v", err)
	}
	flowLog := events.NewLog(append(flow.Projectors(), release.Projectors()...)...)
	flowSvc, err := flow.NewService(flow.Options{
		Pool:              appPool,
		Producer:          producer,
		Log:               flowLog,
		Blobs:             blobs,
		Settler:           flowSettler{client: signerClient},
		Clock:             opts.clock,
		RunDeadline:       opts.runDeadline,
		SweepPhaseTimeout: opts.sweepPhaseTimeout,
	})
	if err != nil {
		t.Fatalf("flow.NewService: %v", err)
	}
	checkLog := events.NewLog(flow.Projectors()...)
	checkSvc, err := checkrun.NewService(checkrun.Options{
		Pool:        workerPool,
		Producer:    workerProducer,
		Log:         checkLog,
		Blobs:       workerBlobs,
		Registry:    opts.registry,
		ModelRunner: opts.modelRunner,
		Clock:       opts.clock,
	})
	if err != nil {
		t.Fatalf("checkrun.NewService: %v", err)
	}
	liveLog := flow.LiveLog(producer)
	ingestSvc, err := ingest.New(ingest.Options{
		Org:        "acme",
		Github:     ghClient,
		Tokens:     ingest.SignerTokenSource{Client: signerClient},
		Blobs:      blobs,
		Pool:       appPool,
		Log:        liveLog,
		Clock:      opts.clock,
		MaxCommits: opts.maxCommits,
	})
	if err != nil {
		t.Fatalf("ingest.New: %v", err)
	}
	secretRaw := make([]byte, 32)
	if _, err := rand.Read(secretRaw); err != nil {
		t.Fatal(err)
	}
	secret := hex.EncodeToString(secretRaw)
	clear(secretRaw)
	receiver, err := ingest.NewReceiver(ingest.ReceiverOptions{
		Secret:  secret,
		Repos:   []string{"acme/app"},
		Service: ingestSvc,
		Logger:  slog.New(slog.NewTextHandler(testLogWriter{t: t}, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatalf("ingest.NewReceiver: %v", err)
	}
	t.Cleanup(receiver.Close)
	receiverSrv := httptest.NewServer(receiver)
	t.Cleanup(receiverSrv.Close)
	fake.UpdateAppHookConfig(t, ghApp, receiverSrv.URL, secret)

	// Per-base ruleset requiring merge-checkers/main pinned to the App on exact refs/heads/main.
	if !opts.noRuleset {
		appID := ghApp.ID
		target := gogithub.RulesetTargetBranch
		checksRule := gogithub.RepositoryRulesetRules{
			RequiredStatusChecks: &gogithub.RequiredStatusChecksRuleParameters{
				RequiredStatusChecks: []*gogithub.RuleStatusCheck{
					{Context: checkname.ContextFor("main"), IntegrationID: gogithub.Int64(appID)},
				},
				StrictRequiredStatusChecksPolicy: false,
			},
		}
		rs := gogithub.RepositoryRuleset{
			Name:        checkname.ContextFor("main"),
			Target:      &target,
			Enforcement: gogithub.RulesetEnforcementActive,
			Conditions: &gogithub.RepositoryRulesetConditions{
				RefName: &gogithub.RepositoryRulesetRefConditionParameters{Include: []string{"refs/heads/main"}, Exclude: []string{}},
			},
			BypassActors: []*gogithub.BypassActor{},
			Rules:        &checksRule,
		}
		fake.CreateRuleset(t, "alice", "acme", "app", rs)
	}

	e := &flowEnv{
		t:             t,
		db:            db,
		appPool:       appPool,
		workerPool:    workerPool,
		signerPool:    signerPool,
		adminPool:     db.Pool(t),
		fake:          fake,
		ghApp:         ghApp,
		inst:          inst,
		ghClient:      ghClient,
		signerSvc:     signerSvc,
		signerClient:  signerClient,
		signerURL:     signerSrv.URL,
		signerDown:    &signerDown,
		blobs:         blobs,
		producer:      producer,
		flowSvc:       flowSvc,
		checkSvc:      checkSvc,
		ingestSvc:     ingestSvc,
		receiver:      receiver,
		receiverSrv:   receiverSrv,
		webhookSecret: secret,
		org:           "acme",
		repo:          "app",
		aliceTok:      aliceTok,
		baseSHA:       baseSHA,
		retryDelay:    opts.retryDelay,
		maxRetryDelay: opts.maxRetryDelay,
	}
	if opts.startQueues {
		e.startQueues(opts.clock)
	}
	if _, err := policystore.SeedFirst(context.Background(), appPool, events.NewLog(flow.Projectors()...), policystore.Seed{
		Org:    "acme",
		Actor:  "init",
		Policy: checks.M1Policy([]string{"alice"}, []string{"acme/app"}),
	}); err != nil {
		t.Fatalf("SeedFirst: %v", err)
	}
	return e
}

func (e *flowEnv) startQueues(clock func() time.Time) {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	retryDelay := e.retryDelay
	if retryDelay <= 0 {
		retryDelay = 20 * time.Millisecond
	}
	serveWorkers := river.NewWorkers()
	river.AddWorker(serveWorkers, &flow.OpenWorker{Svc: e.flowSvc})
	river.AddWorker(serveWorkers, &flow.CombineWorker{Svc: e.flowSvc})
	river.AddWorker(serveWorkers, &flow.DenyApplyWorker{Svc: e.flowSvc})
	river.AddWorker(serveWorkers, &flow.SettleWorker{Svc: e.flowSvc})
	river.AddWorker(serveWorkers, &flow.SweepWorker{Svc: e.flowSvc})
	river.AddWorker(serveWorkers, &checkrun.RescueOnlyWorker{})
	serveQueue, err := queue.NewClient(e.appPool, queue.Config{
		Queues: map[string]river.QueueConfig{
			queue.QueueDecide: {MaxWorkers: 2},
			queue.QueueSettle: {MaxWorkers: 2},
		},
		Workers:           serveWorkers,
		RetryDelay:        retryDelay,
		MaxRetryDelay:     e.maxRetryDelay,
		FetchPollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		e.t.Fatalf("serve queue: %v", err)
	}
	if err := serveQueue.Start(ctx); err != nil {
		e.t.Fatalf("start serve queue: %v", err)
	}
	workerWorkers := river.NewWorkers()
	river.AddWorker(workerWorkers, &checkrun.Worker{Svc: e.checkSvc})
	workerQueue, err := queue.NewClient(e.workerPool, queue.Config{
		Queues:                 map[string]river.QueueConfig{queue.QueueChecks: {MaxWorkers: 2}},
		Workers:                workerWorkers,
		RetryDelay:             retryDelay,
		MaxRetryDelay:          e.maxRetryDelay,
		FetchPollInterval:      10 * time.Millisecond,
		JobTimeout:             checkrun.MaxModelJobTimeout,
		RescueAfter:            checkrun.WorkerRescueAfter,
		LeaderElectionDisabled: true,
	})
	if err != nil {
		e.t.Fatalf("worker queue: %v", err)
	}
	if err := workerQueue.Start(ctx); err != nil {
		e.t.Fatalf("start worker queue: %v", err)
	}
	e.serveQueue = serveQueue
	e.workerQueue = workerQueue
	e.t.Cleanup(func() {
		cancel()
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = serveQueue.Stop(stopCtx)
		_ = workerQueue.Stop(stopCtx)
	})
}

func (e *flowEnv) createPR(files map[string]any, title string) (number int, headSHA string, branch string) {
	e.t.Helper()
	e.mu.Lock()
	e.prSeq++
	n := e.prSeq
	e.mu.Unlock()
	branch = fmt.Sprintf("feature-%d", n)
	headSHA = e.fake.Push(e.t, "alice", "acme", "app", branch, files, title)
	number = e.fake.CreatePR(e.t, "alice", "acme", "app", title, "", branch, "main")
	return number, headSHA, branch
}

func (e *flowEnv) createPRWithHead(files map[string]any, title, branch string) (int, string) {
	e.t.Helper()
	head := e.fake.Push(e.t, "alice", "acme", "app", branch, files, title)
	num := e.fake.CreatePR(e.t, "alice", "acme", "app", title, "", branch, "main")
	return num, head
}

func (e *flowEnv) appendPolicy(p engine.Policy) string {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		e.t.Fatalf("begin policy: %v", err)
	}
	defer tx.Rollback(context.Background())
	hash := engine.HashPolicy(p)
	if _, err := events.NewLog(flow.Projectors()...).Append(ctx, tx, e.org, events.Draft{
		Type:    "policy.version",
		Actor:   "init",
		Subject: hash,
		Payload: struct {
			Policy engine.Policy `json:"policy"`
		}{Policy: p},
	}); err != nil {
		e.t.Fatalf("append policy: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		e.t.Fatalf("commit policy: %v", err)
	}
	return hash
}

type eventRow struct {
	Seq     int64
	Type    string
	Subject string
	Writer  string
	Payload map[string]any
}

func (e *flowEnv) events() []eventRow {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := e.adminPool.Query(ctx, `
		SELECT seq, type, subject, writer, body
		FROM public.events
		WHERE org_id = $1
		ORDER BY seq ASC`, e.org)
	if err != nil {
		e.t.Fatalf("query events: %v", err)
	}
	defer rows.Close()
	var out []eventRow
	for rows.Next() {
		var r eventRow
		var body []byte
		if err := rows.Scan(&r.Seq, &r.Type, &r.Subject, &r.Writer, &body); err != nil {
			e.t.Fatalf("scan event: %v", err)
		}
		var env struct {
			Payload map[string]any `json:"payload"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			e.t.Fatalf("decode event: %v", err)
		}
		r.Payload = env.Payload
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

func (e *flowEnv) eventTypes() []string {
	var out []string
	for _, ev := range e.events() {
		out = append(out, ev.Type)
	}
	return out
}

func (e *flowEnv) waitEvents(desc string, pred func([]eventRow) bool) []eventRow {
	e.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		evs := e.events()
		if pred(evs) {
			return evs
		}
		if time.Now().After(deadline) {
			var ds []string
			for _, d := range e.fake.Fake.Deliveries() {
				ds = append(ds, fmt.Sprintf("%s/%s status=%s code=%d err=%s url=%s", d.Event, d.Action, d.Status, d.StatusCode, d.Error, d.URL))
			}
			e.t.Fatalf("timed out waiting for %s; events: %v; deliveries: %v", desc, typesOf(evs), ds)
		}
		<-ticker.C
	}
}

func typesOf(evs []eventRow) []string {
	out := make([]string, 0, len(evs))
	for _, ev := range evs {
		out = append(out, ev.Type)
	}
	return out
}

func hasEvent(evs []eventRow, typ string) bool {
	for _, ev := range evs {
		if ev.Type == typ {
			return true
		}
	}
	return false
}

func findEvent(evs []eventRow, typ string) *eventRow {
	for i := range evs {
		if evs[i].Type == typ {
			return &evs[i]
		}
	}
	return nil
}

func (e *flowEnv) runs(head string, all bool) []*gogithub.CheckRun {
	e.t.Helper()
	perms := &gogithub.InstallationPermissions{Checks: gogithub.String("read")}
	tok := e.fake.InstallationToken(e.t, e.ghApp, e.inst.ID, &gogithub.InstallationTokenOptions{Permissions: perms})
	client := e.fake.Client(e.t, tok.GetToken())
	filter := "latest"
	if all {
		filter = "all"
	}
	res, _, err := client.Checks.ListCheckRunsForRef(context.Background(), "acme", "app", head, &gogithub.ListCheckRunsOptions{Filter: gogithub.String(filter)})
	if err != nil {
		e.t.Fatalf("ListCheckRunsForRef: %v", err)
	}
	return res.CheckRuns
}

func (e *flowEnv) waitRun(desc, head string, pred func([]*gogithub.CheckRun) bool) []*gogithub.CheckRun {
	e.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		runs := e.runs(head, true)
		if pred(runs) {
			return runs
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("timed out waiting for %s; runs=%d", desc, len(runs))
		}
		<-ticker.C
	}
}

func (e *flowEnv) merge(login string, pr int) (*gogithub.PullRequestMergeResult, *gogithub.Response, error) {
	e.t.Helper()
	return e.fake.Merge(e.t, login, "acme", "app", pr, "merge")
}

func (e *flowEnv) waitUntil(desc string, fn func() bool) {
	e.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if fn() {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("timed out waiting for %s", desc)
		}
		<-ticker.C
	}
}

func (e *flowEnv) decisionEventsByID(decisionID string) []eventRow {
	var out []eventRow
	for _, ev := range e.events() {
		if ev.Subject == decisionID {
			out = append(out, ev)
		}
	}
	return out
}

func titleMatches(got, want string) bool {
	return got == want || (strings.HasPrefix(got, want+" (base ") && strings.HasSuffix(got, ")"))
}
