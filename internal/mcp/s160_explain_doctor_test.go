package mcp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

// tokenLeakLikePattern is the SQL LIKE pattern for a plaintext API token
// prefix in an event body. The underscore is escaped because LIKE treats an
// unescaped "_" as any single character, so random base64url text such as a
// signature containing "mctA" would otherwise match the leak check (#402).
const tokenLeakLikePattern = `%mct\_%`

type mcpFakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *mcpFakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *mcpFakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type mcpRecordingDoctorTokens struct {
	t           *testing.T
	client      *gh.Client
	app         *ghfaketest.App
	mu          sync.Mutex
	tokens      []string
	unavailable bool
}

func mcpAppSigner(t *testing.T, app *ghfaketest.App) appkey.JWTSigner {
	t.Helper()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(app.PrivateKey)})
	s, err := appkey.FromPEM(pemBytes)
	if err != nil {
		t.Fatalf("appkey.FromPEM: %v", err)
	}
	return s
}

func (r *mcpRecordingDoctorTokens) MintDoctorToken(ctx context.Context, repo string) (doctor.Token, error) {
	if r.unavailable {
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenUnavailable, Detail: "signer is unavailable"}
	}
	appClient, err := r.client.NewAppClient(mcpAppSigner(r.t, r.app), strconv.FormatInt(r.app.ID, 10))
	if err != nil {
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenUnavailable}
	}
	owner, name, _ := strings.Cut(repo, "/")
	inst, err := appClient.RepoInstallation(ctx, owner, name)
	if err != nil {
		if gh.IsNotFound(err) {
			return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenNotFound}
		}
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenUnavailable}
	}
	perms := map[string]string{
		"contents": "read", "pull_requests": "read", "members": "read",
		"administration": "read", "organization_administration": "read",
		"organization_rulesets": "read",
	}
	tok, err := appClient.CreateInstallationToken(ctx, inst.GetID(), perms, []string{name})
	if err != nil {
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenRefused}
	}
	r.mu.Lock()
	r.tokens = append(r.tokens, tok.GetToken())
	r.mu.Unlock()
	return doctor.Token{Value: tok.GetToken(), Permissions: tok.GetPermissions(), Repository: repo}, nil
}

func (r *mcpRecordingDoctorTokens) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.tokens...)
}

func mcpCreateRulesetWithBypass(t *testing.T, env *ghfaketest.Env, token string) {
	t.Helper()
	body := map[string]any{
		"name": "merge-checkers", "target": "branch", "enforcement": "active",
		"bypass_actors": []any{map[string]any{"actor_type": "OrganizationAdmin", "bypass_mode": "always"}},
		"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"~DEFAULT_BRANCH"}}},
		"rules": []any{
			map[string]any{"type": "deletion"},
			map[string]any{"type": "non_fast_forward"},
		},
	}
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, env.APIURL+"repos/acme/app/rulesets", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create ruleset: %d %s", resp.StatusCode, out)
	}
}

func mcpRawGET(t *testing.T, baseURL, path, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

type mcpDoctorWorld struct {
	t            *testing.T
	ctx          context.Context
	admin        *pgxpool.Pool
	appPool      *pgxpool.Pool
	clock        *mcpFakeClock
	apiSrv       *httptest.Server
	mcpSrv       *httptest.Server
	env          *ghfaketest.Env
	client       *gh.Client
	fakeApp      *ghfaketest.App
	doctorTokens *mcpRecordingDoctorTokens
	readToken    string
	proposeToken string
	rpID         string
	origin       string
	personID     string
	credentialID string
	auth         *webauthntest.Authenticator
	policy       engine.Policy
	policyHash   string
}

func newMCPDoctorWorld(t *testing.T) *mcpDoctorWorld {
	t.Helper()
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	appPool := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	env := ghfaketest.Start(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "app", true)
	env.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	fakeApp := env.NewApp(t, ghfaketest.DesignPermissions())
	env.InstallApp(t, fakeApp, "acme", nil, nil)
	mcpCreateRulesetWithBypass(t, env, env.Token(t, "alice"))
	ghClient, err := gh.New(env.APIURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := &mcpFakeClock{now: time.Now().UTC().Truncate(time.Second)}
	doctorTokens := &mcpRecordingDoctorTokens{t: t, client: ghClient, app: fakeApp}
	apiServer := httpapi.NewServer(appPool, httpapi.Options{
		Now: clock.Now, SessionTTL: 72 * time.Hour,
		PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
		DoctorClient: ghClient, DoctorTokens: doctorTokens, DoctorAppID: fakeApp.ID,
	})
	apiSrv := httptest.NewServer(apiServer.Handler())
	t.Cleanup(apiSrv.Close)
	mcpMux := http.NewServeMux()
	mcpMux.Handle("/mcp", NewHandler(Options{Service: apiServer.Service(), Authenticator: apiServer.Authenticator()}))
	mcpSrv := httptest.NewServer(mcpMux)
	t.Cleanup(mcpSrv.Close)
	readToken, err := apitest.IssueToken(ctx, appPool, "acme", api.ScopeRead, "mcp-test", 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	proposeToken, err := apitest.IssueToken(ctx, appPool, "acme", api.ScopePropose, "mcp-test", 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return &mcpDoctorWorld{
		t: t, ctx: ctx, admin: admin, appPool: appPool, clock: clock,
		apiSrv: apiSrv, mcpSrv: mcpSrv, env: env, client: ghClient, fakeApp: fakeApp,
		doctorTokens: doctorTokens, readToken: readToken, proposeToken: proposeToken,
		rpID: "gate.example.com", origin: "https://gate.example.com",
	}
}

func (w *mcpDoctorWorld) seedKeysAndPolicy(t *testing.T, delaySeconds int) {
	t.Helper()
	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth.MakeCredential(w.rpID, w.origin, []byte("registration-challenge-00000000000"), []byte("user-handle"))
	if err != nil {
		t.Fatal(err)
	}
	w.auth = auth
	w.credentialID = base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	personID, err := keys.NewPersonID()
	if err != nil {
		t.Fatal(err)
	}
	w.personID = personID
	tx, err := w.appPool.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	writer := keys.NewWriter(nil)
	if _, err := writer.ConfigureRP(w.ctx, tx, "acme", "init", w.rpID, w.origin); err != nil {
		t.Fatalf("ConfigureRP: %v", err)
	}
	if _, err := writer.AddPerson(w.ctx, tx, "acme", "init", personID, []string{facts.RoleAdmin}); err != nil {
		t.Fatalf("AddPerson: %v", err)
	}
	if _, err := writer.LinkGitHub(w.ctx, tx, "acme", "init", personID, "alice", 42); err != nil {
		t.Fatalf("LinkGitHub: %v", err)
	}
	if _, err := writer.EnrollCredential(w.ctx, tx, "acme", "init", facts.CredentialEnrolled{
		CredentialID:   w.credentialID,
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: false,
		UsableAfter:    0,
	}); err != nil {
		t.Fatalf("EnrollCredential: %v", err)
	}
	if err := tx.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	policy := checks.M1Policy([]string{personID}, []string{"acme/app"})
	policy.Governance = &engine.Governance{
		Admins:             []string{personID},
		AdminQuorum:        intPtrMCP(1),
		ChangeDelaySeconds: intPtrMCP(delaySeconds),
	}
	if err := engine.ValidatePolicy(policy); err != nil {
		t.Fatalf("policy invalid: %v", err)
	}
	w.policy = policy
	w.policyHash = engine.HashPolicy(policy)
	appendMCPEvents(t, w.ctx, w.appPool, "acme", events.Draft{
		Type: facts.TypePolicyVersion, Actor: "init", Subject: w.policyHash,
		Payload: facts.PolicyVersion{Policy: policy},
	})
}

func intPtrMCP(v int) *int { return &v }

func TestS_160_4_MCPExplainHoldMatchesVerifiedDecisionAndPolicy(t *testing.T) {
	w := newMCPTestWorld(t)
	ctx := w.ctx
	session := connectMCPClient(t, ctx, w.mcpSrv.URL, w.readToken)

	res, small, text := callTool(t, ctx, session, ToolExplainHold, map[string]any{
		"owner": "acme", "repo": "app", "number": 1,
	})
	if res.IsError {
		t.Fatalf("explain_hold error: %s", text)
	}
	if len(text) > MaxToolResultBytes {
		t.Errorf("explain_hold result %d exceeds bound", len(text))
	}
	if small["repo"] != "app" || small["number"] != float64(1) || small["decision_id"] != w.decisionID ||
		small["outcome"] != "held" || small["held"] != true || small["passes"] != false || small["requires_person"] != true {
		t.Errorf("explain_hold small = %+v", small)
	}
	reasons, _ := small["reasons"].([]any)
	if len(reasons) != 1 {
		t.Fatalf("explain_hold reasons = %+v", small["reasons"])
	}
	reason := reasons[0].(map[string]any)
	if reason["check_id"] != "ci-workflow-edits" || reason["verdict"] != "deny" || reason["weight"] != float64(1) {
		t.Errorf("explain_hold reason = %+v", reason)
	}
	if pending, _ := small["pending_checks"].([]any); len(pending) != 0 {
		t.Errorf("explain_hold pending_checks = %+v", small["pending_checks"])
	}
	rel, _ := small["release"].(map[string]any)
	if rel["allowed"] != true || rel["required_approvals"] != float64(1) || rel["initiator_rule"] != "initiators_excluded" {
		t.Errorf("explain_hold release = %+v", rel)
	}
	if _, has := rel["approve_url"]; has {
		t.Errorf("explain_hold release unexpectedly has approve_url: %+v", rel)
	}
	if summary, _ := small["summary"].(string); !strings.Contains(summary, "Held:") || !strings.Contains(summary, "release") {
		t.Errorf("explain_hold summary = %q", summary)
	}
	if _, has := small["findings"]; has {
		t.Errorf("small explain_hold included findings: %+v", small)
	}

	// detail=true adds verified path-rule findings and matches the API response.
	res, detail, _ := callTool(t, ctx, session, ToolExplainHold, map[string]any{
		"owner": "acme", "repo": "app", "number": 1, "detail": true,
	})
	if res.IsError {
		t.Fatalf("explain_hold detail error: %s", firstTextContent(res))
	}
	findings, _ := detail["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("explain_hold detail findings = %+v", detail["findings"])
	}
	f := findings[0].(map[string]any)
	if f["check"] != "ci-workflow-edits" || f["path"] != ".github/workflows/ci.yml" || f["status"] != "modified" {
		t.Errorf("explain_hold finding = %+v", f)
	}
	if detail["findings_truncated"] != false {
		t.Errorf("findings_truncated = %v, want false", detail["findings_truncated"])
	}
	var apiExplain, toolExplain apigen.ExplainHold
	if err := json.Unmarshal(apiGET(t, ctx, w.apiSrv.URL, w.readToken, "/v1/prs/acme/app/1/explain?detail=true", ""), &apiExplain); err != nil {
		t.Fatal(err)
	}
	remarshal(t, detail, &toolExplain)
	if apiExplain.Summary != toolExplain.Summary || apiExplain.DecisionId != toolExplain.DecisionId ||
		len(*apiExplain.Findings) != len(*toolExplain.Findings) {
		t.Errorf("explain_hold detail != API explainHold")
	}

	// Argument validation and error mapping.
	if code := toolErrorCode(t, ctx, session, ToolExplainHold, map[string]any{"owner": "other", "repo": "app", "number": 1}); code != problemCodeNotFound {
		t.Errorf("other owner code = %q, want not_found", code)
	}
	if code := toolErrorCode(t, ctx, session, ToolExplainHold, map[string]any{"owner": "acme", "repo": "app", "number": 999}); code != problemCodeNotFound {
		t.Errorf("unknown PR code = %q, want not_found", code)
	}
	if code := toolErrorCode(t, ctx, session, ToolExplainHold, map[string]any{"owner": "acme", "repo": "bad repo", "number": 1}); code != problemCodeInvalidParameter {
		t.Errorf("bad repo code = %q, want invalid_parameter", code)
	}
	if code := toolErrorCode(t, ctx, session, ToolExplainHold, map[string]any{"owner": "acme", "repo": "app"}); code != problemCodeInvalidParameter {
		t.Errorf("missing number code = %q, want invalid_parameter", code)
	}
	if code := toolErrorCode(t, ctx, session, ToolExplainHold, map[string]any{"owner": "acme", "repo": "app", "number": 0}); code != problemCodeInvalidParameter {
		t.Errorf("zero number code = %q, want invalid_parameter", code)
	}
	if code := toolErrorCode(t, ctx, session, ToolExplainHold, map[string]any{"owner": "acme", "repo": "app", "number": 1, "bogus": true}); code != problemCodeInvalidParameter {
		t.Errorf("unknown field code = %q, want invalid_parameter", code)
	}

	// A tampered decision.recorded fact fails closed chain_invalid.
	tamper := newMCPTestWorld(t)
	tamperCtx := tamper.ctx
	tamperSession := connectMCPClient(t, tamperCtx, tamper.mcpSrv.URL, tamper.readToken)
	if _, err := tamper.admin.Exec(tamperCtx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := tamper.admin.Exec(tamperCtx, `UPDATE public.events SET body = body || ' ' WHERE org_id='acme' AND type='decision.recorded'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tamper.admin.Exec(tamperCtx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if code := toolErrorCode(t, tamperCtx, tamperSession, ToolExplainHold, map[string]any{
		"owner": "acme", "repo": "app", "number": 1,
	}); code != problemCodeChainInvalid {
		t.Errorf("tampered explain_hold code = %q, want chain_invalid", code)
	}
}

func TestS_160_5_MCPRunDoctorAgainstGithubFake(t *testing.T) {
	w := newMCPDoctorWorld(t)
	ctx := w.ctx
	session := connectMCPClient(t, ctx, w.mcpSrv.URL, w.readToken)

	beforeStatus, beforeRules := mcpRawGET(t, w.env.APIURL, "repos/acme/app/rulesets", w.env.Token(t, "alice"))
	if beforeStatus != http.StatusOK {
		t.Fatalf("rulesets before status = %d", beforeStatus)
	}

	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	names := map[string]bool{}
	for _, tool := range list.Tools {
		names[tool.Name] = true
	}
	if !names[ToolExplainHold] || !names[ToolRunDoctor] || len(list.Tools) != 7 {
		t.Errorf("tool list = %v", names)
	}

	res, small, text := callTool(t, ctx, session, ToolRunDoctor, map[string]any{
		"repo": "acme/app", "branches": []string{"main"},
	})
	if res.IsError {
		t.Fatalf("run_doctor small error: %s", text)
	}
	if small["schema"] != "mc-doctor-report-v1" {
		t.Errorf("run_doctor schema = %v", small["schema"])
	}
	summary, _ := small["summary"].(map[string]any)
	if summary["total"] == nil || summary["finding"] == nil || summary["unknown"] == nil || summary["ok"] == nil {
		t.Errorf("run_doctor summary = %+v", summary)
	}
	findings, _ := small["findings"].([]any)
	if len(findings) == 0 {
		t.Fatalf("run_doctor small findings = %+v", small)
	}
	byID := map[string]map[string]any{}
	for _, raw := range findings {
		f := raw.(map[string]any)
		id, _ := f["id"].(string)
		byID[id] = f
		if f["status"] == "ok" {
			t.Errorf("small run_doctor included closed ok finding: %+v", f)
		}
		if _, has := f["evidence"]; has {
			t.Errorf("small run_doctor included evidence: %+v", f)
		}
		if _, has := f["expected"]; has {
			t.Errorf("small run_doctor included expected: %+v", f)
		}
		for _, field := range []string{"id", "scope", "target", "severity", "status", "person_only", "fix"} {
			if _, ok := f[field]; !ok {
				t.Errorf("run_doctor small finding missing %q: %+v", field, f)
			}
		}
	}
	fixable, ok := byID["MC-D-002"]
	if !ok || fixable["status"] != "finding" || fixable["person_only"] != false || fixable["fix"] == "" {
		t.Errorf("MC-D-002 = %+v ok=%v, want fixable finding", fixable, ok)
	}
	personOnly, ok := byID["MC-D-004"]
	if !ok || personOnly["status"] != "finding" || personOnly["person_only"] != true {
		t.Errorf("MC-D-004 = %+v ok=%v, want person_only finding", personOnly, ok)
	}
	if fix, _ := personOnly["fix"].(string); !strings.Contains(strings.ToLower(fix), "person-only") {
		t.Errorf("person_only fix = %q, want hand-to-person wording", fix)
	}

	// detail=true adds evidence and expected text.
	res, detail, _ := callTool(t, ctx, session, ToolRunDoctor, map[string]any{
		"repo": "acme/app", "branches": []string{"main"}, "detail": true,
	})
	if res.IsError {
		t.Fatalf("run_doctor detail error: %s", firstTextContent(res))
	}
	detailFindings, _ := detail["findings"].([]any)
	foundEvidence := false
	for _, raw := range detailFindings {
		f := raw.(map[string]any)
		if ev, ok := f["evidence"].(string); ok && ev != "" {
			foundEvidence = true
		}
		if _, ok := f["expected"].(string); !ok {
			t.Errorf("detail finding missing expected: %+v", f)
		}
	}
	if !foundEvidence {
		t.Errorf("detail run_doctor findings lack evidence: %+v", detailFindings)
	}

	// Input validation and error mapping.
	if code := toolErrorCode(t, ctx, session, ToolRunDoctor, map[string]any{"repo": "other/app"}); code != problemCodeInvalidParameter {
		t.Errorf("org mismatch code = %q, want invalid_parameter", code)
	}
	if code := toolErrorCode(t, ctx, session, ToolRunDoctor, map[string]any{"repo": "acme"}); code != problemCodeInvalidParameter {
		t.Errorf("bad repo code = %q, want invalid_parameter", code)
	}
	if code := toolErrorCode(t, ctx, session, ToolRunDoctor, map[string]any{"repo": "acme/app", "branches": []string{"../main"}}); code != problemCodeInvalidParameter {
		t.Errorf("bad branch code = %q, want invalid_parameter", code)
	}
	if code := toolErrorCode(t, ctx, session, ToolRunDoctor, map[string]any{"repo": "acme/app", "branches": []string{"main", "main"}}); code != problemCodeInvalidParameter {
		t.Errorf("duplicate branch code = %q, want invalid_parameter", code)
	}
	overCapBranches := make([]string, 0, api.MaxDoctorBranches+1)
	for i := 0; i <= api.MaxDoctorBranches; i++ {
		overCapBranches = append(overCapBranches, "b"+strconv.Itoa(i))
	}
	if code := toolErrorCode(t, ctx, session, ToolRunDoctor, map[string]any{"repo": "acme/app", "branches": overCapBranches}); code != problemCodeInvalidParameter {
		t.Errorf("over-cap branches code = %q, want invalid_parameter", code)
	}
	if code := toolErrorCode(t, ctx, session, ToolRunDoctor, map[string]any{"repo": "acme/app", "bogus": true}); code != problemCodeInvalidParameter {
		t.Errorf("unknown field code = %q, want invalid_parameter", code)
	}
	if code := toolErrorCode(t, ctx, session, ToolRunDoctor, map[string]any{"repo": "acme/app", "branches": "main"}); code != problemCodeInvalidParameter {
		t.Errorf("bad branches type code = %q, want invalid_parameter", code)
	}

	// Signer unavailable: read gaps report unknown, never a false ok.
	unavailable := &mcpRecordingDoctorTokens{t: w.t, client: w.client, app: w.fakeApp, unavailable: true}
	apiUnknown := httpapi.NewServer(w.appPool, httpapi.Options{
		Now: w.clock.Now, PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
		DoctorClient: w.client, DoctorTokens: unavailable, DoctorAppID: w.fakeApp.ID,
	})
	unknownSrv := httptest.NewServer(apiUnknown.Handler())
	t.Cleanup(unknownSrv.Close)
	unknownMux := http.NewServeMux()
	unknownMux.Handle("/mcp", NewHandler(Options{Service: apiUnknown.Service(), Authenticator: apiUnknown.Authenticator()}))
	unknownMCPSrv := httptest.NewServer(unknownMux)
	t.Cleanup(unknownMCPSrv.Close)
	unknownSession := connectMCPClient(t, ctx, unknownMCPSrv.URL, w.readToken)
	res, unknownOut, _ := callTool(t, ctx, unknownSession, ToolRunDoctor, map[string]any{"repo": "acme/app", "branches": []string{"main"}})
	if res.IsError {
		t.Fatalf("run_doctor unavailable error: %s", firstTextContent(res))
	}
	unknownFindings, _ := unknownOut["findings"].([]any)
	if len(unknownFindings) == 0 {
		t.Fatalf("run_doctor unavailable findings = %+v", unknownOut)
	}
	for _, raw := range unknownFindings {
		f := raw.(map[string]any)
		switch f["id"] {
		case "MC-D-010", "MC-D-002":
			if f["status"] != "unknown" {
				t.Errorf("%s with unavailable signer = %v, want unknown", f["id"], f["status"])
			}
		}
		if f["status"] == "ok" {
			t.Errorf("unavailable signer produced false ok: %+v", f)
		}
	}

	// No token leaked into tool output and no GitHub mutation happened.
	allText := text + firstTextContent(res)
	for _, mcpOut := range []map[string]any{small, detail, unknownOut} {
		raw, _ := json.Marshal(mcpOut)
		allText += string(raw)
	}
	for _, tok := range w.doctorTokens.snapshot() {
		if strings.Contains(allText, tok) {
			t.Errorf("run_doctor output leaked a doctor token")
		}
	}
	if strings.Contains(allText, w.readToken) || strings.Contains(allText, w.proposeToken) {
		t.Errorf("run_doctor output leaked an API token")
	}
	afterStatus, afterRules := mcpRawGET(t, w.env.APIURL, "repos/acme/app/rulesets", w.env.Token(t, "alice"))
	if afterStatus != beforeStatus || afterRules != beforeRules {
		t.Errorf("run_doctor mutated GitHub rulesets")
	}
}

func TestS_160_6_MCPM6DoneCriterionScenario(t *testing.T) {
	w := newMCPDoctorWorld(t)
	w.seedKeysAndPolicy(t, 60)
	ctx := w.ctx
	session := connectMCPClient(t, ctx, w.mcpSrv.URL, w.proposeToken)

	// A read+propose token runs doctor and sees an agent-fixable finding and
	// a person_only finding.
	res, doctorOut, doctorText := callTool(t, ctx, session, ToolRunDoctor, map[string]any{
		"repo": "acme/app", "branches": []string{"main"}, "detail": true,
	})
	if res.IsError {
		t.Fatalf("run_doctor error: %s", doctorText)
	}
	findings, _ := doctorOut["findings"].([]any)
	var fixable, personOnly map[string]any
	for _, raw := range findings {
		f := raw.(map[string]any)
		switch f["id"] {
		case "MC-D-002":
			fixable = f
		case "MC-D-004":
			personOnly = f
		}
	}
	if fixable == nil || fixable["person_only"] != false || fixable["status"] != "finding" {
		t.Fatalf("agent-fixable finding missing: %+v", fixable)
	}
	if personOnly == nil || personOnly["person_only"] != true || personOnly["status"] != "finding" {
		t.Fatalf("person_only finding missing: %+v", personOnly)
	}
	if fix, _ := personOnly["fix"].(string); !strings.Contains(strings.ToLower(fix), "person-only") {
		t.Errorf("person_only finding fix = %q", fix)
	}
	for _, tool := range mustListTools(t, ctx, session) {
		if tool.Name == "apply_fix" || strings.Contains(tool.Name, "enforce") || strings.Contains(tool.Name, "release") {
			t.Errorf("MCP exposed a mutating tool %q", tool.Name)
		}
	}
	beforeStatus, beforeRules := mcpRawGET(t, w.env.APIURL, "repos/acme/app/rulesets", w.env.Token(t, "alice"))
	if beforeStatus != http.StatusOK {
		t.Fatalf("rulesets before status = %d", beforeStatus)
	}

	// The agent reads the policy and proposes a policy.change; it stays
	// pending and changes nothing.
	_, policyOut, policyText := callTool(t, ctx, session, ToolGetPolicy, map[string]any{"detail": true})
	if _, isErr := policyOut["error"]; isErr {
		t.Fatalf("get_policy error: %s", policyText)
	}
	policyView, ok := policyOut["policy"].(map[string]any)
	if !ok {
		t.Fatalf("get_policy detail missing policy: %+v", policyOut)
	}
	rawPolicy, err := json.Marshal(policyView)
	if err != nil {
		t.Fatal(err)
	}
	var newPolicy map[string]any
	if err := json.Unmarshal(rawPolicy, &newPolicy); err != nil {
		t.Fatal(err)
	}
	repos, _ := newPolicy["repos"].([]any)
	newPolicy["repos"] = append(repos, "acme/other")

	_, proposalOut, proposalText := callTool(t, ctx, session, ToolProposeChange, map[string]any{
		"action": "policy.change", "policy": newPolicy,
	})
	if _, isErr := proposalOut["error"]; isErr {
		t.Fatalf("propose_change error: %s", proposalText)
	}
	proposalID, _ := proposalOut["proposal_id"].(string)
	if !strings.HasPrefix(proposalID, "prp_") || proposalOut["status"] != "pending" || proposalOut["approve_url"] != "/proposals/"+proposalID {
		t.Errorf("proposal = %+v", proposalOut)
	}
	if approvals, _ := proposalOut["approvals"].([]any); len(approvals) != 0 {
		t.Errorf("proposal approvals = %v, want none", proposalOut["approvals"])
	}
	_, hashStill, _ := callTool(t, ctx, session, ToolGetPolicy, map[string]any{})
	if hashStill["policy_hash"] != w.policyHash {
		t.Errorf("policy changed before person approval: %v, want %s", hashStill["policy_hash"], w.policyHash)
	}

	// A person signs in with a fresh assertion and approves; settings stay
	// unchanged until the change delay elapses and the sweep applies it.
	signIn := api.NewSignInService(w.appPool, api.SignInOptions{Now: w.clock.Now, SessionTTL: 72 * time.Hour})
	begin, err := signIn.BeginSignIn(ctx)
	if err != nil {
		t.Fatalf("BeginSignIn: %v", err)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(begin.Options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := w.auth.GetAssertion(w.rpID, w.origin, challenge, webauthntest.Mutate{})
	if err != nil {
		t.Fatalf("GetAssertion: %v", err)
	}
	signInRes, err := signIn.FinishSignIn(ctx, api.SignInAssertion{
		CredentialID: assertion.CredentialID, AuthenticatorData: assertion.AuthenticatorData,
		ClientDataJSON: assertion.ClientDataJSON, Signature: assertion.Signature, UserHandle: assertion.UserHandle,
	})
	if err != nil {
		t.Fatalf("FinishSignIn: %v", err)
	}

	digest, _ := proposalOut["digest"].(string)
	challengeBytes, err := base64.RawURLEncoding.DecodeString(digest)
	if err != nil || len(challengeBytes) != 32 {
		t.Fatalf("proposal digest %q invalid: %v", digest, err)
	}
	a, err := w.auth.GetAssertion(w.rpID, w.origin, challengeBytes, webauthntest.Mutate{})
	if err != nil {
		t.Fatalf("GetAssertion approval: %v", err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire := apigen.WebAuthnAssertion{
		CredentialId:      b64(a.CredentialID),
		AuthenticatorData: b64(a.AuthenticatorData),
		ClientDataJson:    b64(a.ClientDataJSON),
		Signature:         b64(a.Signature),
	}
	if len(a.UserHandle) > 0 {
		uh := b64(a.UserHandle)
		wire.UserHandle = &uh
	}
	body, err := json.Marshal(apigen.AssertionApprovalRequest{Assertion: wire})
	if err != nil {
		t.Fatal(err)
	}
	approveReq, err := http.NewRequestWithContext(ctx, http.MethodPost, w.apiSrv.URL+"/v1/proposals/"+proposalID+"/approve", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	approveReq.Host = w.rpID
	approveReq.Header.Set("Content-Type", "application/json")
	approveReq.Header.Set("Origin", w.origin)
	approveReq.AddCookie(&http.Cookie{Name: api.SessionCookieName, Value: signInRes.Token})
	approveResp, err := http.DefaultClient.Do(approveReq)
	if err != nil {
		t.Fatal(err)
	}
	approveData, _ := io.ReadAll(approveResp.Body)
	approveResp.Body.Close()
	if approveResp.StatusCode != http.StatusOK {
		t.Fatalf("approve status = %d body=%s", approveResp.StatusCode, approveData)
	}
	var approved apigen.Proposal
	if err := json.Unmarshal(approveData, &approved); err != nil {
		t.Fatal(err)
	}
	if approved.Status != apigen.ProposalStatusApproved {
		t.Errorf("proposal status after approval = %v, want approved", approved.Status)
	}
	_, hashAfterApprove, _ := callTool(t, ctx, session, ToolGetPolicy, map[string]any{})
	if hashAfterApprove["policy_hash"] != w.policyHash {
		t.Errorf("policy changed before delay elapsed: %v, want %s", hashAfterApprove["policy_hash"], w.policyHash)
	}
	w.clock.Advance(61 * time.Second)
	if err := proposals.NewSweeperWithClock(w.appPool, w.clock.Now).RunSweep(ctx); err != nil {
		t.Fatalf("RunSweep: %v", err)
	}
	_, appliedPolicy, _ := callTool(t, ctx, session, ToolGetPolicy, map[string]any{"detail": true})
	if appliedPolicy["policy_hash"] == w.policyHash {
		t.Errorf("policy did not change after approval and delay")
	}
	var appliedDoc apigen.PolicyDocument
	remarshal(t, appliedPolicy["policy"], &appliedDoc)
	if appliedDoc.Repos == nil || len(*appliedDoc.Repos) != 2 || (*appliedDoc.Repos)[1] != "acme/other" {
		t.Errorf("applied policy repos = %v, want acme/other", appliedDoc.Repos)
	}

	// No MCP path changed GitHub and no token appears in any tool output.
	allOut, _ := json.Marshal([]any{doctorOut, policyOut, proposalOut, appliedPolicy})
	for _, raw := range []string{doctorText, policyText, proposalText, string(allOut)} {
		if strings.Contains(raw, w.readToken) || strings.Contains(raw, w.proposeToken) || strings.Contains(raw, signInRes.Token) {
			t.Errorf("MCP output leaked a token")
		}
		for _, tok := range w.doctorTokens.snapshot() {
			if strings.Contains(raw, tok) {
				t.Errorf("MCP output leaked a doctor token")
			}
		}
	}
	var leaked int
	if err := w.admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND convert_from(body,'UTF8') LIKE $1`,
		tokenLeakLikePattern).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Errorf("plaintext mct_ token found in %d events", leaked)
	}
	afterStatus, afterRules := mcpRawGET(t, w.env.APIURL, "repos/acme/app/rulesets", w.env.Token(t, "alice"))
	if afterStatus != beforeStatus || afterRules != beforeRules {
		t.Errorf("MCP path mutated GitHub rulesets")
	}
}

func mustListTools(t *testing.T, ctx context.Context, session *sdkmcp.ClientSession) []*sdkmcp.Tool {
	t.Helper()
	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	return list.Tools
}
