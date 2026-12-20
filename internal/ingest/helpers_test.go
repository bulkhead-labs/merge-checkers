package ingest_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/ingest"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

type testEnv struct {
	t          *testing.T
	db         *pgtest.DB
	appPool    *pgxpool.Pool
	signerPool *pgxpool.Pool
	adminPool  *pgxpool.Pool
	fake       *ghfaketest.Env
	ghApp      *ghfaketest.App
	inst       *ghfake.Installation
	ghClient   *gh.Client
	appClient  *gh.AppClient
	signerHTTP *signer.Client
	blobs      *pgblob.Store
	svc        *ingest.Service
	clock      *time.Time
	clockMu    *sync.Mutex
	org        string
	repo       string
	tokens     map[string]string
	userIDs    map[string]int64
}

type envOptions struct {
	wrap        func(http.Handler) http.Handler
	clock       *time.Time
	clockMu     *sync.Mutex
	tokenSource ingest.TokenSource
	serviceOpts func(*ingest.Options)
	maxCommits  int
}

func newEnv(t *testing.T, opts envOptions) *testEnv {
	t.Helper()
	db := pgtest.NewDB(t)
	cfg := ghfake.Config{}
	if opts.clock != nil {
		clk := opts.clock
		mu := opts.clockMu
		if mu == nil {
			mu = &sync.Mutex{}
		}
		cfg.Now = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return *clk
		}
	}
	var fake *ghfaketest.Env
	if opts.wrap != nil {
		fake = ghfaketest.StartWithHandler(t, cfg, opts.wrap)
	} else {
		fake = ghfaketest.StartWithConfig(t, cfg)
	}
	fake.CreateOrg(t, "acme")
	fake.CreateRepo(t, "acme", "app", true)
	alice, aliceTok := fake.User(t, "alice")
	fake.SetOrgRole(t, "alice", "acme", "owner")
	bob, bobTok := fake.User(t, "bob")
	fake.SetOrgRole(t, "bob", "acme", "write")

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
	signerSvc, err := signer.NewService(db.PoolAs(t, store.RoleSigner), appClient, nil)
	if err != nil {
		t.Fatalf("signer.NewService: %v", err)
	}
	signerServer := httptest.NewServer(signerSvc.Handler())
	t.Cleanup(signerServer.Close)
	signerClient, err := signer.NewClient(signerServer.URL, signerServer.Client())
	if err != nil {
		t.Fatalf("signer.NewClient: %v", err)
	}
	appPool := db.PoolAs(t, store.RoleApp)
	blobs, err := pgblob.New(appPool)
	if err != nil {
		t.Fatalf("pgblob.New: %v", err)
	}
	tokSource := opts.tokenSource
	if tokSource == nil {
		tokSource = ingest.SignerTokenSource{Client: signerClient}
	}
	sopts := ingest.Options{
		Org:    "acme",
		Github: ghClient,
		Tokens: tokSource,
		Blobs:  blobs,
		Pool:   appPool,
	}
	if opts.maxCommits > 0 {
		sopts.MaxCommits = opts.maxCommits
	}
	if opts.clock != nil {
		clk := opts.clock
		mu := opts.clockMu
		if mu == nil {
			mu = &sync.Mutex{}
		}
		sopts.Clock = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return *clk
		}
	}
	if opts.serviceOpts != nil {
		opts.serviceOpts(&sopts)
	}
	svc, err := ingest.New(sopts)
	if err != nil {
		t.Fatalf("ingest.New: %v", err)
	}
	return &testEnv{
		t:          t,
		db:         db,
		appPool:    appPool,
		signerPool: db.PoolAs(t, store.RoleSigner),
		adminPool:  db.Pool(t),
		fake:       fake,
		ghApp:      ghApp,
		inst:       inst,
		ghClient:   ghClient,
		appClient:  appClient,
		signerHTTP: signerClient,
		blobs:      blobs,
		svc:        svc,
		clock:      opts.clock,
		clockMu:    opts.clockMu,
		org:        "acme",
		repo:       "app",
		tokens:     map[string]string{"alice": aliceTok, "bob": bobTok},
		userIDs:    map[string]int64{"alice": alice.ID, "bob": bob.ID},
	}
}

type prRef struct{ number int }

func (p prRef) GetNumber() int { return p.number }

func (e *testEnv) basePolicy() engine.Policy {
	p := engine.DefaultPolicy([]engine.Check{{ID: "review", Mode: engine.ModeRequired}})
	p.Release.Approvers = []string{"alice"}
	p.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {".github/workflows"},
	}
	return p
}

func (e *testEnv) appendPolicy(p engine.Policy) string {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		e.t.Fatalf("begin policy: %v", err)
	}
	defer tx.Rollback(context.Background())
	hash := engine.HashPolicy(p)
	if _, err := events.NewLog().Append(ctx, tx, e.org, events.Draft{
		Type:    facts.TypePolicyVersion,
		Actor:   "ingest",
		Subject: hash,
		Payload: facts.PolicyVersion{Policy: p},
	}); err != nil {
		e.t.Fatalf("append policy: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		e.t.Fatalf("commit policy: %v", err)
	}
	return hash
}

func (e *testEnv) createPR(login, title, body, head, base string) prRef {
	e.t.Helper()
	n := e.fake.CreatePR(e.t, login, e.org, e.repo, title, body, head, base)
	return prRef{number: n}
}

func (e *testEnv) createReview(login string, number int, event string) {
	e.t.Helper()
	e.fake.CreateReview(e.t, login, e.org, e.repo, number, event, "review "+event)
}

func (e *testEnv) latestSnapshot(pr int64) facts.PRSnapshot {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := e.appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		e.t.Fatalf("begin snapshot read: %v", err)
	}
	defer tx.Rollback(context.Background())
	snap, err := facts.LatestSnapshot(ctx, tx, e.org, e.repo, pr)
	if err != nil {
		e.t.Fatalf("LatestSnapshot: %v", err)
	}
	return snap
}

func (e *testEnv) latestSnapshotOK(pr int64) (facts.PRSnapshot, bool) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := e.appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		e.t.Fatalf("begin snapshot read: %v", err)
	}
	defer tx.Rollback(context.Background())
	snap, err := facts.LatestSnapshot(ctx, tx, e.org, e.repo, pr)
	if errors.Is(err, facts.ErrNotFound) {
		return facts.PRSnapshot{}, false
	}
	if err != nil {
		e.t.Fatalf("LatestSnapshot: %v", err)
	}
	return snap, true
}

func (e *testEnv) latestInput(pr int64) facts.PRInput {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := e.appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		e.t.Fatalf("begin input read: %v", err)
	}
	defer tx.Rollback(context.Background())
	in, err := facts.LatestInput(ctx, tx, e.org, e.repo, pr)
	if err != nil {
		e.t.Fatalf("LatestInput: %v", err)
	}
	return in
}

func (e *testEnv) manifest(in facts.PRInput) ingest.Manifest {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, err := blob.ParseDigest(in.InputHash)
	if err != nil {
		e.t.Fatalf("ParseDigest: %v", err)
	}
	raw, err := e.blobs.Get(ctx, e.org, d)
	if err != nil {
		e.t.Fatalf("get manifest: %v", err)
	}
	var m ingest.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		e.t.Fatalf("unmarshal manifest: %v", err)
	}
	return m
}

func (e *testEnv) blobData(hexDigest string) []byte {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, err := blob.ParseDigest(hexDigest)
	if err != nil {
		e.t.Fatalf("ParseDigest(%s): %v", hexDigest, err)
	}
	data, err := e.blobs.Get(ctx, e.org, d)
	if err != nil {
		e.t.Fatalf("blob Get(%s): %v", hexDigest, err)
	}
	return data
}

func (e *testEnv) eventCount() int {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var n int
	if err := e.appPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id=$1`, e.org).Scan(&n); err != nil {
		e.t.Fatalf("event count: %v", err)
	}
	return n
}

func (e *testEnv) blobCount() int {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var n int
	if err := e.appPool.QueryRow(ctx, `SELECT count(*) FROM public.blobs WHERE org_id=$1`, e.org).Scan(&n); err != nil {
		e.t.Fatalf("blob count: %v", err)
	}
	return n
}

func (e *testEnv) bareDir() string {
	return filepath.Join(e.fake.Dir, "repos", "acme", "app.git")
}

func localGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := localGitBytes(t, dir, args...)
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func localGitBytes(t *testing.T, dir string, args ...string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	)
	return cmd.CombinedOutput()
}

func (e *testEnv) diffText(base, head string) string {
	e.t.Helper()
	cmd := exec.Command("git", "-C", e.bareDir(), "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", base, head)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		e.t.Fatalf("git diff: %v", err)
	}
	return string(out)
}

func (e *testEnv) mergeBase(base, head string) string {
	e.t.Helper()
	out := localGit(e.t, e.bareDir(), "merge-base", base, head)
	return trimSpace(out)
}

func trimSpace(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n' || s[start] == '\r') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\n' || s[end-1] == '\r') {
		end--
	}
	return s[start:end]
}

// staticTokenSource returns one already-minted token; used by reconciler
// clock tests so tokens do not depend on the advanced clock.
type staticTokenSource struct {
	token     string
	expiresAt time.Time
}

func (s staticTokenSource) Mint(_ context.Context, _ string) (ingest.Token, error) {
	return ingest.Token{Token: s.token, ExpiresAt: s.expiresAt}, nil
}

func (e *testEnv) mintIngestToken() (string, time.Time) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := e.signerHTTP.MintReadToken(ctx, signer.MintRequest{Repo: "acme/app", Purpose: "ingest"})
	if err != nil {
		e.t.Fatalf("MintReadToken: %v", err)
	}
	exp, err := time.Parse(time.RFC3339, resp.ExpiresAt)
	if err != nil {
		e.t.Fatalf("parse expiry: %v", err)
	}
	return resp.Token, exp
}
