package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

type s235MCPOrg struct {
	org          string
	personID     string
	credentialID string
	githubLogin  string
	policy       engine.Policy
	policyHash   string
	decisionID   string
	readToken    string
	proposeToken string
	head         int64
}

type s235MCPWorld struct {
	t      *testing.T
	ctx    context.Context
	admin  *pgxpool.Pool
	app    *pgxpool.Pool
	clock  *mcpFakeClock
	apiSrv *httptest.Server
	mcpSrv *httptest.Server
	acme   s235MCPOrg
	beta   s235MCPOrg
}

func s235SeedMCPOrg(t *testing.T, ctx context.Context, admin, app *pgxpool.Pool, org string) s235MCPOrg {
	t.Helper()
	rpID := org + "-gate.example.com"
	origin := "https://" + rpID
	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth.MakeCredential(rpID, origin, []byte("registration-challenge-00000000000"), []byte("user-handle"))
	if err != nil {
		t.Fatal(err)
	}
	credID := base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	personID, err := keys.NewPersonID()
	if err != nil {
		t.Fatal(err)
	}
	login := org + "-user"
	ghID := int64(42)
	if org == "beta" {
		ghID = 57
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kw := keys.NewWriter(nil)
	if _, err := kw.ConfigureRP(ctx, tx, org, "init", rpID, origin); err != nil {
		t.Fatal(err)
	}
	if _, err := kw.AddPerson(ctx, tx, org, "init", personID, []string{facts.RoleAdmin}); err != nil {
		t.Fatal(err)
	}
	if _, err := kw.LinkGitHub(ctx, tx, org, "init", personID, login, ghID); err != nil {
		t.Fatal(err)
	}
	if _, err := kw.EnrollCredential(ctx, tx, org, "init", facts.CredentialEnrolled{
		CredentialID: credID, PersonID: personID, Alg: facts.AlgES256,
		PublicKey: base64.RawURLEncoding.EncodeToString(reg.SPKI), AAGUID: hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: false, UsableAfter: 0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	policy := checks.M1Policy([]string{personID}, []string{org + "/app"})
	quorum := 1
	policy.Governance = &engine.Governance{Admins: []string{personID}, AdminQuorum: &quorum}
	if err := engine.ValidatePolicy(policy); err != nil {
		t.Fatalf("policy %s invalid: %v", org, err)
	}
	policyHash := engine.HashPolicy(policy)
	appendMCPEvents(t, ctx, app, org, events.Draft{
		Type: facts.TypePolicyVersion, Actor: "init", Subject: policyHash,
		Payload: facts.PolicyVersion{Policy: policy},
	})

	const (
		repo  = "app"
		pr    = int64(1)
		check = "ci-workflow-edits"
	)
	head := strings.Repeat("a", 40)
	base := strings.Repeat("b", 40)
	if org == "beta" {
		head = strings.Repeat("c", 40)
		base = strings.Repeat("d", 40)
	}
	sum := sha256String(org + "/" + repo + "/1/" + head)
	inputHash := sum
	snapKey := engine.Key{Org: org, Repo: repo, Head: head, Base: base, PolicyHash: policyHash}
	decisionID := engine.DecisionID(snapKey)
	runID := facts.RunID(decisionID, check, inputHash)
	evs := appendMCPEvents(t, ctx, app, org,
		events.Draft{
			Type: facts.TypePRSnapshot, Actor: "ingest", Subject: "app#1",
			Payload: facts.PRSnapshot{
				Repo: repo, PR: pr, Head: head, Base: base,
				Entries: []facts.SnapshotEntry{{Status: "modified", Path: "docs/" + org + ".md"}},
				Links:   []facts.SnapshotLink{}, Complete: true, Initiators: []int64{101},
			},
		},
		events.Draft{
			Type: facts.TypePRInput, Actor: "ingest", Subject: "app#1",
			Payload: facts.PRInput{
				Repo: repo, PR: pr, Head: head, Base: base,
				InputHash: inputHash, Complete: true, Readable: true, Reasons: []string{},
			},
		},
	)
	snapshotSeq := evs[0].Seq
	blobs, err := pgblob.New(app)
	if err != nil {
		t.Fatal(err)
	}
	outRaw, err := jcs.Marshal(pathrule.Result{Outcome: pathrule.Deny})
	if err != nil {
		t.Fatal(err)
	}
	outDigest, err := blobs.Put(ctx, org, outRaw)
	if err != nil {
		t.Fatalf("put output blob %s: %v", org, err)
	}
	appendMCPEvents(t, ctx, app, org,
		events.Draft{
			Type: facts.TypeDecisionOpened, Actor: flow.ActorApp, Subject: decisionID,
			Payload: facts.DecisionOpened{
				DecisionID: decisionID, Key: snapKey, PR: pr, Class: engine.ClassOrdinary,
				SnapshotSeq: snapshotSeq, InputHash: inputHash, Checks: []string{check},
			},
		},
		events.Draft{
			Type: facts.TypeRunRecorded, Actor: "worker", Subject: decisionID,
			Payload: facts.RunRecorded{
				Run: runID, Decision: decisionID, Check: check, InputHash: inputHash,
				Attempts: 1, Outcome: engine.VerdictDeny, Error: "", Provider: org + "-provider",
				Model: org + "-model", Output: outDigest.Hex(), CostMicros: 12, TokensIn: 3, TokensOut: 4, LatencyMS: 56,
			},
		},
		events.Draft{
			Type: facts.TypeVerdictRecorded, Actor: "worker", Subject: decisionID,
			Payload: engine.Verdict{Check: check, Decision: decisionID, Kind: engine.VerdictDeny, At: 100, Run: runID},
		},
		events.Draft{
			Type: facts.TypeDecisionRecorded, Actor: flow.ActorApp, Subject: decisionID,
			Payload: facts.DecisionRecorded{
				DecisionID: decisionID, Class: engine.ClassOrdinary, Outcome: engine.OutcomeHeld,
				Valid: true, Complete: true, Passes: false, Reasons: []engine.Reason{{Code: "deny_threshold"}},
			},
		},
	)
	// Marker and extra beta events make each log identifiable and give beta a
	// larger head for cross-org seq guesses.
	s235MCPMarker(t, ctx, app, org, "marker")
	if org == "beta" {
		s235MCPMarker(t, ctx, app, org, "extra-1")
		s235MCPMarker(t, ctx, app, org, "extra-2")
	}
	readToken, err := apitest.IssueToken(ctx, app, org, api.ScopeRead, "mcp-read", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	proposeToken, err := apitest.IssueToken(ctx, app, org, api.ScopePropose, "mcp-propose", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var headSeq int64
	if err := admin.QueryRow(ctx, `SELECT seq FROM public.event_heads WHERE org_id=$1`, org).Scan(&headSeq); err != nil {
		t.Fatal(err)
	}
	return s235MCPOrg{
		org: org, personID: personID, credentialID: credID, githubLogin: login,
		policy: policy, policyHash: policyHash, decisionID: decisionID,
		readToken: readToken, proposeToken: proposeToken, head: headSeq,
	}
}

func sha256String(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func s235MCPMarker(t *testing.T, ctx context.Context, app *pgxpool.Pool, org, kind string) {
	t.Helper()
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := events.NewLog().Append(ctx, tx, org, events.Draft{
		Type: "fixture.added", Actor: "tester", Subject: "marker-" + org,
		Payload: map[string]any{"org_marker": org, "kind": kind},
	}); err != nil {
		t.Fatalf("marker %s: %v", org, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func newS235MCPWorld(t *testing.T) *s235MCPWorld {
	t.Helper()
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	now := time.Now().UTC().Truncate(time.Second)
	clock := &mcpFakeClock{now: now}
	apiServer := httpapi.NewServer(app, httpapi.Options{Now: clock.Now})
	apiSrv := httptest.NewServer(apiServer.Handler())
	t.Cleanup(apiSrv.Close)
	mux := http.NewServeMux()
	mux.Handle("/mcp", NewHandler(Options{Service: apiServer.Service(), Authenticator: apiServer.Authenticator()}))
	mcpSrv := httptest.NewServer(mux)
	t.Cleanup(mcpSrv.Close)
	return &s235MCPWorld{
		t: t, ctx: ctx, admin: admin, app: app, clock: clock,
		apiSrv: apiSrv, mcpSrv: mcpSrv,
		acme: s235SeedMCPOrg(t, ctx, admin, app, "acme"),
		beta: s235SeedMCPOrg(t, ctx, admin, app, "beta"),
	}
}

func s235MCPNoLeak(t *testing.T, data []byte, o s235MCPOrg) {
	t.Helper()
	for _, marker := range []string{
		"marker-" + o.org, o.decisionID, o.policyHash, o.personID, o.credentialID,
		o.githubLogin, o.readToken, o.proposeToken,
	} {
		if marker != "" && strings.Contains(string(data), marker) {
			t.Errorf("MCP result leaked %q: %s", marker, data)
		}
	}
}

func s235MCPError(t *testing.T, ctx context.Context, session *sdkmcp.ClientSession, name string, args map[string]any) (string, string) {
	t.Helper()
	res, structured, _ := callTool(t, ctx, session, name, args)
	if !res.IsError {
		t.Fatalf("%s %v: expected tool error, got %v", name, args, structured)
	}
	errObj, ok := structured["error"].(map[string]any)
	if !ok {
		t.Fatalf("%s error structured = %+v", name, structured)
	}
	code, _ := errObj["code"].(string)
	msg, _ := errObj["message"].(string)
	return code, msg
}

func TestS_235_5_MCPToolsSeparated(t *testing.T) {
	w := newS235MCPWorld(t)
	orgs := []s235MCPOrg{w.acme, w.beta}
	other := map[string]s235MCPOrg{"acme": w.beta, "beta": w.acme}
	sharedProposals := map[string]any{}
	for _, o := range orgs {
		o := o
		oo := other[o.org]
		t.Run(o.org, func(t *testing.T) {
			ctx := w.ctx
			readSession := connectMCPClient(t, ctx, w.mcpSrv.URL, o.readToken)
			proposeSession := connectMCPClient(t, ctx, w.mcpSrv.URL, o.proposeToken)
			list, err := readSession.ListTools(ctx, nil)
			if err != nil {
				t.Fatalf("ListTools: %v", err)
			}
			if len(list.Tools) != 7 {
				t.Errorf("tool count = %d, want 7", len(list.Tools))
			}

			// list_prs
			res, out, _ := callTool(t, ctx, readSession, ToolListPRs, map[string]any{})
			if res.IsError {
				t.Fatalf("list_prs error: %+v", out)
			}
			raw, _ := json.Marshal(out)
			s235MCPNoLeak(t, raw, oo)
			if !strings.Contains(string(raw), o.decisionID) {
				t.Errorf("list_prs = %s, want own decision %s", raw, o.decisionID)
			}
			if res, out, _ = callTool(t, ctx, readSession, ToolListPRs, map[string]any{"detail": true}); res.IsError {
				t.Fatalf("list_prs detail error: %+v", out)
			}
			raw, _ = json.Marshal(out)
			s235MCPNoLeak(t, raw, oo)
			if res, out, _ = callTool(t, ctx, readSession, ToolListPRs, map[string]any{"repo": o.org + "/app"}); res.IsError {
				t.Errorf("list_prs own repo error: %+v", out)
			}
			crossCode, crossMsg := s235MCPError(t, ctx, readSession, ToolListPRs, map[string]any{"repo": oo.org + "/app"})
			missingCode, missingMsg := s235MCPError(t, ctx, readSession, ToolListPRs, map[string]any{"repo": "nope/app"})
			if crossCode != problemCodeNotFound || crossCode != missingCode || crossMsg != missingMsg {
				t.Errorf("list_prs cross repo = %s/%q, missing = %s/%q", crossCode, crossMsg, missingCode, missingMsg)
			}

			// get_decision
			res, out, _ = callTool(t, ctx, readSession, ToolGetDecision, map[string]any{"decision_id": o.decisionID})
			if res.IsError {
				t.Fatalf("get_decision own error: %+v", out)
			}
			raw, _ = json.Marshal(out)
			s235MCPNoLeak(t, raw, oo)
			if !strings.Contains(string(raw), o.decisionID) {
				t.Errorf("get_decision = %s, want %s", raw, o.decisionID)
			}
			crossCode, crossMsg = s235MCPError(t, ctx, readSession, ToolGetDecision, map[string]any{"decision_id": oo.decisionID})
			missingCode, missingMsg = s235MCPError(t, ctx, readSession, ToolGetDecision, map[string]any{"decision_id": strings.Repeat("0", 64)})
			if crossCode != problemCodeNotFound || crossCode != missingCode || crossMsg != missingMsg {
				t.Errorf("get_decision cross = %s/%q, missing = %s/%q", crossCode, crossMsg, missingCode, missingMsg)
			}
			crossCode, _ = s235MCPError(t, ctx, readSession, ToolGetDecision, map[string]any{"decision_id": oo.decisionID, "detail": true})
			if crossCode != problemCodeNotFound {
				t.Errorf("get_decision detail cross code = %q", crossCode)
			}

			// explain_hold
			res, out, _ = callTool(t, ctx, readSession, ToolExplainHold, map[string]any{"owner": o.org, "repo": "app", "number": 1})
			if res.IsError {
				t.Fatalf("explain_hold own error: %+v", out)
			}
			raw, _ = json.Marshal(out)
			s235MCPNoLeak(t, raw, oo)
			if !strings.Contains(string(raw), o.decisionID) || out["outcome"] != "held" {
				t.Errorf("explain_hold = %s", raw)
			}
			crossCode, crossMsg = s235MCPError(t, ctx, readSession, ToolExplainHold, map[string]any{"owner": oo.org, "repo": "app", "number": 1})
			missingCode, missingMsg = s235MCPError(t, ctx, readSession, ToolExplainHold, map[string]any{"owner": o.org, "repo": "app", "number": 999})
			if crossCode != problemCodeNotFound || crossCode != missingCode || crossMsg != missingMsg {
				t.Errorf("explain_hold cross = %s/%q, missing = %s/%q", crossCode, crossMsg, missingCode, missingMsg)
			}

			// list_events
			res, out, _ = callTool(t, ctx, readSession, ToolListEvents, map[string]any{})
			if res.IsError {
				t.Fatalf("list_events error: %+v", out)
			}
			raw, _ = json.Marshal(out)
			s235MCPNoLeak(t, raw, oo)
			if head, _ := out["head"].(float64); int64(head) != o.head {
				t.Errorf("list_events head = %v, want %d", out["head"], o.head)
			}
			if strings.Contains(string(raw), "marker-"+oo.org) || strings.Contains(string(raw), oo.org+"-user") {
				t.Errorf("list_events leaked other org marker: %s", raw)
			}
			res, out, _ = callTool(t, ctx, readSession, ToolListEvents, map[string]any{"detail": true})
			if res.IsError {
				t.Fatalf("list_events detail error: %+v", out)
			}
			raw, _ = json.Marshal(out)
			s235MCPNoLeak(t, raw, oo)
			if !strings.Contains(string(raw), `"org":"`+o.org+`"`) {
				t.Errorf("list_events detail missing own org: %s", raw)
			}
			if o.org == "acme" {
				code, _ := s235MCPError(t, ctx, readSession, ToolListEvents, map[string]any{"after": oo.head})
				if code != problemCodeInvalidCursor {
					t.Errorf("list_events after beta head code = %q, want invalid_cursor", code)
				}
			}
			res, out, _ = callTool(t, ctx, readSession, ToolListEvents, map[string]any{"after": o.head})
			if res.IsError {
				t.Fatalf("list_events own tail error: %+v", out)
			}
			if events, _ := out["events"].([]any); len(events) != 0 {
				t.Errorf("list_events own tail events = %v, want none", events)
			}

			// get_policy
			res, out, _ = callTool(t, ctx, readSession, ToolGetPolicy, map[string]any{})
			if res.IsError {
				t.Fatalf("get_policy error: %+v", out)
			}
			raw, _ = json.Marshal(out)
			s235MCPNoLeak(t, raw, oo)
			if out["policy_hash"] != o.policyHash {
				t.Errorf("get_policy hash = %v, want %s", out["policy_hash"], o.policyHash)
			}
			res, out, _ = callTool(t, ctx, readSession, ToolGetPolicy, map[string]any{"detail": true})
			if res.IsError {
				t.Fatalf("get_policy detail error: %+v", out)
			}
			raw, _ = json.Marshal(out)
			s235MCPNoLeak(t, raw, oo)
			if !strings.Contains(string(raw), o.org+"/app") {
				t.Errorf("get_policy detail missing own repo: %s", raw)
			}

			// run_doctor: other org's existing repo looks like a missing owner.
			crossCode, crossMsg = s235MCPError(t, ctx, readSession, ToolRunDoctor, map[string]any{"repo": oo.org + "/app"})
			missingCode, missingMsg = s235MCPError(t, ctx, readSession, ToolRunDoctor, map[string]any{"repo": "nope/app"})
			if crossCode != problemCodeInvalidParameter || crossCode != missingCode || crossMsg != missingMsg {
				t.Errorf("run_doctor cross = %s/%q, missing = %s/%q", crossCode, crossMsg, missingCode, missingMsg)
			}
			if code, _ := s235MCPError(t, ctx, readSession, ToolRunDoctor, map[string]any{"repo": o.org + "/app"}); code != problemCodeInternal {
				t.Errorf("run_doctor own nil deps code = %q, want internal", code)
			}

			// propose_change: cross-org targets are identical not_found and
			// append nothing anywhere.
			eventsA := countMCPEvents(t, ctx, w.admin, "acme")
			eventsB := countMCPEvents(t, ctx, w.admin, "beta")
			crossCode, crossMsg = s235MCPError(t, ctx, proposeSession, ToolProposeChange, map[string]any{
				"action": "key.enroll", "person_id": oo.personID,
			})
			missingCode, missingMsg = s235MCPError(t, ctx, proposeSession, ToolProposeChange, map[string]any{
				"action": "key.enroll", "person_id": "per_" + strings.Repeat("0", 32),
			})
			if crossCode != problemCodeNotFound || crossCode != missingCode || crossMsg != missingMsg {
				t.Errorf("propose_change cross person = %s/%q, missing = %s/%q", crossCode, crossMsg, missingCode, missingMsg)
			}
			crossCode, crossMsg = s235MCPError(t, ctx, proposeSession, ToolProposeChange, map[string]any{
				"action": "key.revoke", "credential_id": oo.credentialID,
			})
			missingCode, missingMsg = s235MCPError(t, ctx, proposeSession, ToolProposeChange, map[string]any{
				"action": "key.revoke", "credential_id": "AQID",
			})
			if crossCode != problemCodeNotFound || crossCode != missingCode || crossMsg != missingMsg {
				t.Errorf("propose_change cross credential = %s/%q, missing = %s/%q", crossCode, crossMsg, missingCode, missingMsg)
			}
			if countMCPEvents(t, ctx, w.admin, "acme") != eventsA || countMCPEvents(t, ctx, w.admin, "beta") != eventsB {
				t.Errorf("cross-org propose_change appended events")
			}

			res, out, _ = callTool(t, ctx, proposeSession, ToolProposeChange, map[string]any{
				"action": "key.enroll", "person_id": o.personID,
			})
			if res.IsError {
				t.Fatalf("propose_change own error: %+v", out)
			}
			raw, _ = json.Marshal(out)
			s235MCPNoLeak(t, raw, oo)
			if !strings.Contains(string(raw), `"org":"`+o.org+`"`) || out["status"] != "pending" {
				t.Errorf("propose_change own = %s", raw)
			}
			// A GitHub login linked only in the other org does not conflict here.
			res, out, _ = callTool(t, ctx, proposeSession, ToolProposeChange, map[string]any{
				"action": "person.add", "github_login": oo.githubLogin, "roles": []string{"member"},
			})
			if res.IsError {
				t.Fatalf("propose_change cross-org login error: %+v", out)
			}
			s235MCPNoLeakExcept(t, mustJSON(t, out), oo, oo.githubLogin)
			// Same idempotency key and body in both orgs stays independent.
			res, out, _ = callTool(t, ctx, proposeSession, ToolProposeChange, map[string]any{
				"action": "person.add", "github_login": "shared-login", "roles": []string{"member"},
				"idempotency_key": "shared-mcp-key",
			})
			if res.IsError {
				t.Fatalf("propose_change shared key error: %+v", out)
			}
			sharedProposals[o.org] = out["proposal_id"]
		})
	}
	if sharedProposals["acme"] == nil || sharedProposals["beta"] == nil || sharedProposals["acme"] == sharedProposals["beta"] {
		t.Errorf("MCP shared idempotency key across orgs = %v", sharedProposals)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func s235MCPNoLeakExcept(t *testing.T, data []byte, o s235MCPOrg, except string) {
	t.Helper()
	for _, marker := range []string{
		"marker-" + o.org, o.decisionID, o.policyHash, o.personID, o.credentialID,
		o.githubLogin, o.readToken, o.proposeToken,
	} {
		if marker == "" || marker == except || strings.HasPrefix(marker, o.org+"-user") {
			continue
		}
		if strings.Contains(string(data), marker) {
			t.Errorf("MCP result leaked %q: %s", marker, data)
		}
	}
}

func countMCPEvents(t *testing.T, ctx context.Context, admin *pgxpool.Pool, org string) int {
	t.Helper()
	var n int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id=$1`, org).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
