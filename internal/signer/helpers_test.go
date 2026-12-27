package signer

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v93/github"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/store/storetest"
)

func TestMain(m *testing.M) { pgtest.Main(m, storetest.Options()) }

type testEnv struct {
	t          *testing.T
	db         *pgtest.DB
	appPool    *pgxpool.Pool
	signerPool *pgxpool.Pool
	adminPool  *pgxpool.Pool
	fake       *ghfaketest.Env
	ghApp      *ghfaketest.App
	inst       *ghfake.Installation
	appSigner  appkey.JWTSigner
	appClient  *gh.AppClient
	service    *Service
	server     *httptest.Server
	httpClient *Client
	userToken  string
	head       string
	base       string
	org        string
	repo       string
}

func newTestEnv(t *testing.T, wrap func(http.Handler) http.Handler) *testEnv {
	t.Helper()
	return newTestEnvWithAppPermissions(t, wrap, ghfaketest.DesignPermissions())
}

func newTestEnvWithAppPermissions(t *testing.T, wrap func(http.Handler) http.Handler, appPerms map[string]string) *testEnv {
	t.Helper()
	db := pgtest.NewDB(t)
	var fake *ghfaketest.Env
	if wrap != nil {
		fake = ghfaketest.StartWithHandler(t, ghfake.Config{}, wrap)
	} else {
		fake = ghfaketest.Start(t)
	}
	fake.CreateOrg(t, "acme")
	fake.CreateRepo(t, "acme", "app", true)
	_, token := fake.User(t, "alice")
	fake.SetOrgRole(t, "alice", "acme", "owner")
	base := fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "hello\n"}, "initial")
	head := fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"feature.txt": "change\n"}, "feature")

	ghApp := fake.NewApp(t, appPerms)
	inst := fake.InstallApp(t, ghApp, "acme", []string{"acme/app"}, nil)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(ghApp.PrivateKey)})
	defer clear(keyPEM)
	signerKey, err := appkey.FromPEM(keyPEM)
	if err != nil {
		t.Fatalf("appkey.FromPEM: %v", err)
	}
	ghClient, err := gh.New(fake.APIURL, nil)
	if err != nil {
		t.Fatalf("github.New: %v", err)
	}
	appClient, err := ghClient.NewAppClient(signerKey, strconv.FormatInt(ghApp.ID, 10))
	if err != nil {
		t.Fatalf("NewAppClient: %v", err)
	}
	service, err := NewService(db.PoolAs(t, store.RoleSigner), appClient, nil)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	server := httptest.NewServer(service.Handler())
	t.Cleanup(server.Close)
	httpClient, err := NewClient(server.URL, server.Client())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return &testEnv{
		t:          t,
		db:         db,
		appPool:    db.PoolAs(t, store.RoleApp),
		signerPool: db.PoolAs(t, store.RoleSigner),
		adminPool:  db.Pool(t),
		fake:       fake,
		ghApp:      ghApp,
		inst:       inst,
		appSigner:  signerKey,
		appClient:  appClient,
		service:    service,
		server:     server,
		httpClient: httpClient,
		userToken:  token,
		head:       head,
		base:       base,
		org:        "acme",
		repo:       "app",
	}
}

func basePolicy() engine.Policy {
	p := engine.DefaultPolicy([]engine.Check{{ID: "review", Mode: engine.ModeRequired}})
	p.Release.Approvers = []string{"alice"}
	return p
}

func defaultSnapshot(repo string, pr int64, head, base string) facts.PRSnapshot {
	return facts.PRSnapshot{
		Repo:               repo,
		PR:                 pr,
		Head:               head,
		Base:               base,
		BaseRef:            "main",
		Entries:            []facts.SnapshotEntry{{Status: "modified", Path: "docs/readme.md"}},
		Links:              []facts.SnapshotLink{},
		Complete:           true,
		Initiators:         []int64{101},
		InitiatorsComplete: true,
	}
}

func makeVerdict(decisionID, check string, kind engine.VerdictKind, at int64) engine.Verdict {
	return engine.Verdict{
		Check:    check,
		Decision: decisionID,
		Kind:     kind,
		At:       at,
		Run:      "run-" + check,
	}
}

func (e *testEnv) appendDrafts(drafts ...events.Draft) []events.Event {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		e.t.Fatalf("begin append: %v", err)
	}
	defer tx.Rollback(context.Background())
	log := events.NewLog()
	evs, err := log.Append(ctx, tx, e.org, drafts...)
	if err != nil {
		e.t.Fatalf("append events: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		e.t.Fatalf("commit append: %v", err)
	}
	return evs
}

func (e *testEnv) seedPolicy(p engine.Policy) string {
	e.t.Helper()
	ph := engine.HashPolicy(p)
	if ph == "" {
		e.t.Fatal("HashPolicy returned empty")
	}
	e.appendDrafts(events.Draft{
		Type:    facts.TypePolicyVersion,
		Actor:   "ingest",
		Subject: ph,
		Payload: facts.PolicyVersion{Policy: p},
	})
	return ph
}

func (e *testEnv) seedSnapshot(s facts.PRSnapshot) {
	e.t.Helper()
	e.appendDrafts(events.Draft{
		Type:    facts.TypePRSnapshot,
		Actor:   "ingest",
		Subject: fmt.Sprintf("%s#%d", s.Repo, s.PR),
		Payload: s,
	})
}

// seedDecision inserts the decisions projection row a normal flow would have
// for this key. The signer's cross-policy head guard joins decisions to find
// other decisions on the same head, so tests that settle seeded decisions on a
// shared head need their decisions rows present.
func (e *testEnv) seedDecision(k engine.Key, decisionID string, pr int64) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := e.appPool.Exec(ctx, `
		INSERT INTO public.decisions (
			org_id, decision_id, repo, pr, head_sha, base_sha, base_ref, policy_hash,
			class, snapshot_seq, input_hash, opened_seq
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'ordinary', 1, $9, 1)
		ON CONFLICT (org_id, decision_id) DO NOTHING`,
		k.Org, decisionID, k.Repo, pr, k.Head, k.Base, k.BaseRef, k.PolicyHash,
		fmt.Sprintf("%064d", pr)); err != nil {
		e.t.Fatalf("seed decision %s: %v", decisionID, err)
	}
}

func (e *testEnv) seedVerdicts(decisionID string, vs ...engine.Verdict) {
	e.t.Helper()
	drafts := make([]events.Draft, 0, len(vs))
	for _, v := range vs {
		drafts = append(drafts, events.Draft{
			Type:    facts.TypeVerdictRecorded,
			Actor:   "worker",
			Subject: decisionID,
			Payload: v,
		})
	}
	e.appendDrafts(drafts...)
}

func (e *testEnv) seedRelease(decisionID string, rec facts.ReleaseRecord) {
	e.t.Helper()
	e.appendDrafts(events.Draft{
		Type:    facts.TypeReleaseRecorded,
		Actor:   "app",
		Subject: decisionID,
		Payload: rec,
	})
}

func decisionFor(p engine.Policy, repo string, pr int64, head, base string) (engine.Key, string) {
	k := engine.Key{Org: "acme", Repo: repo, Head: head, Base: base, BaseRef: "main", PolicyHash: engine.HashPolicy(p)}
	return k, engine.DecisionID(k)
}

func settleReq(k engine.Key, id string, pr int64) SettleRequest {
	return SettleRequest{
		Org:        k.Org,
		Repo:       k.Repo,
		PR:         pr,
		Head:       k.Head,
		Base:       k.Base,
		BaseRef:    k.BaseRef,
		PolicyHash: k.PolicyHash,
		DecisionID: id,
	}
}

func (e *testEnv) runs(head string, all bool) []*gogithub.CheckRun {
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

func (e *testEnv) latestRun(head string) *gogithub.CheckRun {
	e.t.Helper()
	runs := e.runs(head, true)
	if len(runs) == 0 {
		e.t.Fatalf("no check runs on %s", head)
	}
	return runs[len(runs)-1]
}

func (e *testEnv) assertNoSuccessEver(head string) {
	e.t.Helper()
	for _, r := range e.runs(head, true) {
		if r.GetConclusion() == "success" {
			e.t.Errorf("unexpected success check run id=%d name=%q", r.GetID(), r.GetName())
		}
		if r.GetConclusion() == "neutral" {
			e.t.Errorf("check run id=%d posted neutral, which ghfake counts as passing", r.GetID())
		}
	}
}

func (e *testEnv) signerSettledFacts() []map[string]any {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := e.adminPool.Query(ctx, `
		SELECT body, writer, subject
		FROM public.events
		WHERE org_id = $1 AND type = 'signer.settled'
		ORDER BY seq ASC`, e.org)
	if err != nil {
		e.t.Fatalf("query signer.settled: %v", err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var body []byte
		var writer, subject string
		if err := rows.Scan(&body, &writer, &subject); err != nil {
			e.t.Fatalf("scan settled: %v", err)
		}
		if writer != facts.WriterSigner {
			e.t.Errorf("signer.settled writer = %q, want %q", writer, facts.WriterSigner)
		}
		var env struct {
			Payload map[string]any `json:"payload"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			e.t.Fatalf("decode settled event: %v", err)
		}
		env.Payload["_writer"] = writer
		env.Payload["_subject"] = subject
		out = append(out, env.Payload)
	}
	if err := rows.Err(); err != nil {
		e.t.Fatalf("rows: %v", err)
	}
	return out
}

func (e *testEnv) postRaw(path string, contentType string, body []byte) (*http.Response, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.server.URL+path, bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp, buf.Bytes()
}

func hasReasonCode(reasons []engine.Reason, code string) bool {
	for _, r := range reasons {
		if r.Code == code {
			return true
		}
	}
	return false
}

func titleMatches(got, want string) bool {
	return got == want || (strings.HasPrefix(got, want+" (base ") && strings.HasSuffix(got, ")"))
}
