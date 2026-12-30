package flow_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/modelcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/models"
	"github.com/bulkhead-labs/merge-checkers/internal/models/fakemodel"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

const flowModelKeyMarker = "flow-worker-key-MARKER-98765"

type modelFlow struct {
	e      *flowEnv
	srv    *fakemodel.Server
	http   *httptest.Server
	runner *modelcheck.Runner
	base   string
}

func modelEndpoint(baseURL string) engine.ModelEndpoint {
	return engine.ModelEndpoint{
		Provider: engine.ProviderOpenAICompatible,
		Model:    "fake-model",
		BaseURL:  baseURL,
		KeyName:  secrets.WorkerModelAPIKey,
		Price:    engine.TokenPrice{InputMicrosPerMTok: 1000, OutputMicrosPerMTok: 2000},
		Limits:   engine.ModelLimits{ContextTokens: 128000, MaxOutputTokens: 4096},
		Capability: engine.CapabilityProfile{
			V: 1, StructuredOutputTier: 1, Refusals: "error",
		},
	}
}

func newModelFlow(t *testing.T, script string, clock func() time.Time, runnerOpts func(*modelcheck.Options)) *modelFlow {
	t.Helper()
	sc, err := fakemodel.ParseScript([]byte(script))
	if err != nil {
		t.Fatalf("ParseScript: %v", err)
	}
	srv, err := fakemodel.NewServer(sc)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	id := sopsagetest.NewIdentity(t)
	dir := filepath.Join(t.TempDir(), "secrets")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hostEntry, err := models.HostEntryForURL(hs.URL)
	if err != nil {
		t.Fatalf("HostEntryForURL: %v", err)
	}
	binding, err := models.ParseHostBinding(hostEntry)
	if err != nil {
		t.Fatalf("ParseHostBinding: %v", err)
	}
	sopsagetest.Seal(t, dir, secrets.Worker, secrets.WorkerModelAPIKey, []byte(flowModelKeyMarker), id)
	sopsagetest.Seal(t, dir, secrets.Worker, secrets.WorkerModelAPIKeyHosts, []byte(hostEntry), id)
	bundle := sopsagetest.Load(t, dir, secrets.Worker, id)
	ks := models.NewHostBoundKeySource(func(name string) ([]byte, error) {
		if name != secrets.WorkerModelAPIKey {
			return nil, fmt.Errorf("missing key %s", name)
		}
		return bundle.Bytes(name)
	}, map[string]models.HostBinding{secrets.WorkerModelAPIKey: binding})
	opts := modelcheck.Options{
		KeySource: ks,
		Sleep:     func(context.Context, time.Duration) error { return nil },
	}
	if runnerOpts != nil {
		runnerOpts(&opts)
	}
	runner := modelcheck.NewRunner(opts)
	e := newEnv(t, flowOptions{startQueues: true, modelRunner: runner, clock: clock})
	base := hs.URL + "/v1"
	mf := &modelFlow{e: e, srv: srv, http: hs, runner: runner, base: base}
	e.appendPolicy(modelPolicy(base, nil))
	return mf
}

func modelPolicy(baseURL string, mutate func(*engine.Policy)) engine.Policy {
	p := firstcheck.FirstCheckPolicy("m", []string{"alice"}, []string{"acme/app"})
	p.Models = map[string]engine.ModelEndpoint{"m": modelEndpoint(baseURL)}
	if mutate != nil {
		mutate(&p)
	}
	return p
}

func decisionOpenedForHead(evs []eventRow, head string) *eventRow {
	for i := range evs {
		if evs[i].Type != facts.TypeDecisionOpened {
			continue
		}
		if key, ok := evs[i].Payload["key"].(map[string]any); ok && key["head"] == head {
			return &evs[i]
		}
	}
	return nil
}

func waitDecisionForHead(t *testing.T, e *flowEnv, head string) (string, []eventRow) {
	t.Helper()
	evs := e.waitEvents("decision for head "+head, func(evs []eventRow) bool {
		if op := decisionOpenedForHead(evs, head); op != nil {
			return decisionRecordedFor(evs, op.Subject) != nil && signerSettledFor(evs, op.Subject) != nil
		}
		return false
	})
	op := decisionOpenedForHead(evs, head)
	if op == nil {
		t.Fatalf("no decision.opened for head %s", head)
	}
	return op.Subject, evs
}

// waitChecksForHead is waitDecisionForHead for tests that read more than the first
// recorded result: a deny is recorded and settled while other checks still run.
func waitChecksForHead(t *testing.T, e *flowEnv, head string, checkIDs ...string) (string, []eventRow) {
	t.Helper()
	id, _ := waitDecisionForHead(t, e, head)
	return id, e.waitEvents("every check for head "+head, func(evs []eventRow) bool {
		return !slices.ContainsFunc(checkIDs, func(check string) bool { return verdictForCheck(evs, id, check) == "" })
	})
}

func runForCheck(t *testing.T, evs []eventRow, decisionID, check string) *eventRow {
	t.Helper()
	for i := range evs {
		if evs[i].Type == facts.TypeRunRecorded && evs[i].Payload["decision"] == decisionID && evs[i].Payload["check"] == check {
			return &evs[i]
		}
	}
	t.Fatalf("no run.recorded for decision %s check %s", decisionID, check)
	return nil
}

func verdictForCheck(evs []eventRow, decisionID, check string) string {
	for _, ev := range evs {
		if ev.Type == facts.TypeVerdictRecorded && ev.Subject == decisionID && ev.Payload["check"] == check {
			s, _ := ev.Payload["kind"].(string)
			return s
		}
	}
	return ""
}

func decodeRunOutput(t *testing.T, e *flowEnv, run *eventRow) llmcheck.OutputRecord {
	t.Helper()
	hexDigest, _ := run.Payload["output"].(string)
	d, err := blob.ParseDigest(hexDigest)
	if err != nil {
		t.Fatalf("output digest: %v", err)
	}
	raw, err := e.blobs.Get(context.Background(), e.org, d)
	if err != nil {
		t.Fatalf("get output blob: %v", err)
	}
	if _, ok := prinput.DecodePathruleOutput(raw); ok {
		t.Error("LLM output record decoded as a path-rule output")
	}
	rec, err := llmcheck.DecodeOutputRecord(raw)
	if err != nil {
		t.Fatalf("DecodeOutputRecord: %v", err)
	}
	return rec
}

func assertNoKeyLeak(t *testing.T, e *flowEnv, extra ...[]byte) {
	t.Helper()
	marker := []byte(flowModelKeyMarker)
	for _, b := range extra {
		if bytes.Contains(b, marker) {
			t.Error("secret marker found in blob or output")
		}
	}
	rows, err := e.adminPool.Query(context.Background(), `SELECT body FROM public.events WHERE org_id=$1`, e.org)
	if err != nil {
		t.Fatalf("query events for secret scan: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, marker) {
			t.Error("secret marker found in event log")
		}
	}
	rows.Close()
	if _, err := e.adminPool.Exec(context.Background(), `SELECT 1`); err != nil {
		t.Fatal(err)
	}
	var policyBodies [][]byte
	prows, err := e.adminPool.Query(context.Background(), `SELECT body FROM public.policy_versions WHERE org_id=$1`, e.org)
	if err != nil {
		t.Fatal(err)
	}
	for prows.Next() {
		var b []byte
		if err := prows.Scan(&b); err != nil {
			t.Fatal(err)
		}
		policyBodies = append(policyBodies, b)
	}
	prows.Close()
	for _, b := range policyBodies {
		if bytes.Contains(b, marker) || strings.Contains(string(b), "Bearer") {
			t.Error("policy body contains secret or authorization material")
		}
	}
}

func runBudgetFlow(t *testing.T, script string, mutate func(*engine.Policy), title string) (*modelFlow, int, string, []eventRow) {
	t.Helper()
	mf := newModelFlow(t, script, nil, nil)
	if mutate != nil {
		p := modelPolicy(mf.base, mutate)
		mf.e.appendPolicy(p)
	}
	pr, head, _ := mf.e.createPR(map[string]any{"docs/a.md": "a\n"}, title)
	id, evs := waitDecisionForHead(t, mf.e, head)
	return mf, pr, id, evs
}

func TestS_90_3_FlowModelCheckDenyPassError(t *testing.T) {
	t.Run("deny holds", func(t *testing.T) {
		mf, pr, id, evs := runBudgetFlow(t, `{"v":1,"default":{"kind":"ok","verdict":"deny","findings":[{"path":"docs/a.md","line":1,"message":"bad"}]}}`, nil, "deny pr")
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		if run.Payload["outcome"] != "deny" || run.Payload["error"] != "" ||
			run.Payload["provider"] != "openai-compatible" || run.Payload["model"] != "fake-model" ||
			run.Payload["attempts"].(float64) != 1 || run.Payload["cost_micros"].(float64) != 1 ||
			run.Payload["tokens_in"].(float64) != 10 || run.Payload["tokens_out"].(float64) != 5 {
			t.Errorf("run payload = %v", run.Payload)
		}
		rec := decodeRunOutput(t, mf.e, run)
		if rec.Outcome != "deny" || rec.Verdict == nil || rec.Verdict.Verdict != "deny" ||
			rec.Provider != "openai-compatible" || rec.Model != "fake-model" ||
			rec.CapabilityTier != 1 || rec.Attempts != 1 || len(rec.Verdict.Findings) != 1 {
			t.Errorf("output record = %+v", rec)
		}
		if verdictForCheck(evs, id, firstcheck.CheckID) != "deny" {
			t.Errorf("verdict kind = %q, want deny", verdictForCheck(evs, id, firstcheck.CheckID))
		}
		recEvent := decisionRecordedFor(evs, id)
		if recEvent.Payload["outcome"] != "held" || recEvent.Payload["passes"] != false {
			t.Errorf("decision.recorded = %v, want held/false", recEvent.Payload)
		}
		if settled := signerSettledFor(evs, id); settled == nil || settled.Payload["conclusion"] != "failure" {
			t.Errorf("signer.settled = %v, want failure", settled)
		}
		if _, _, err := mf.e.merge("alice", pr); err == nil {
			t.Error("merge succeeded for a held model check")
		}
		reqs := mf.srv.Requests()
		if len(reqs) != 1 || !reqs[0].AuthorizationPresent || reqs[0].Headers.Get("Authorization") != "[redacted]" {
			t.Errorf("requests = %+v", reqs)
		}
		assertNoKeyLeak(t, mf.e, nil...)
		if strings.Contains(fmt.Sprintf("%+v", reqs), flowModelKeyMarker) {
			t.Error("captured request leaked key marker")
		}
	})

	t.Run("pass and rule pass approved", func(t *testing.T) {
		mf, _, id, evs := runBudgetFlow(t, `{"v":1,"default":{"kind":"ok","verdict":"pass","findings":[]}}`, nil, "pass pr")
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		if run.Payload["outcome"] != "pass" || run.Payload["attempts"].(float64) != 1 {
			t.Errorf("run = %v", run.Payload)
		}
		rec := decodeRunOutput(t, mf.e, run)
		if rec.Outcome != "pass" || rec.Verdict == nil || rec.Verdict.Verdict != "pass" {
			t.Errorf("record = %+v", rec)
		}
		recEvent := decisionRecordedFor(evs, id)
		if recEvent.Payload["outcome"] != "approved" || recEvent.Payload["passes"] != true {
			t.Errorf("decision.recorded = %v, want approved/true", recEvent.Payload)
		}
		settled := signerSettledFor(evs, id)
		if settled == nil || settled.Payload["conclusion"] != "success" || settled.Payload["passes"] != true {
			t.Errorf("settled = %v, want success/passes", settled)
		}
		assertNoKeyLeak(t, mf.e, nil...)
	})

	t.Run("broken JSON repair retry then error held never pass even permissive thresholds", func(t *testing.T) {
		mf, _, id, evs := runBudgetFlow(t, `{"v":1,"default":{"kind":"broken_json","content":"{broken"}}`, func(p *engine.Policy) {
			p.Thresholds = map[engine.ChangeClass]engine.Thresholds{
				engine.ClassOrdinary: {Hold: 1, Pass: 1}, engine.ClassSensitive: {Hold: 1, Pass: 1}, engine.ClassPrivileged: {Hold: 1, Pass: 1},
			}
		}, "broken pr")
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		if run.Payload["outcome"] != "error" || run.Payload["error"] != "invalid_output" ||
			run.Payload["attempts"].(float64) != 2 || run.Payload["cost_micros"].(float64) != 2 ||
			run.Payload["tokens_in"].(float64) != 20 {
			t.Errorf("run = %v, want error invalid_output attempts 2", run.Payload)
		}
		rec := decodeRunOutput(t, mf.e, run)
		if rec.Outcome != "error" || rec.Error != "invalid_output" || rec.Verdict != nil || rec.Attempts != 2 {
			t.Errorf("record = %+v", rec)
		}
		if verdictForCheck(evs, id, firstcheck.CheckID) != "error" {
			t.Error("verdict is not error")
		}
		if recEvent := decisionRecordedFor(evs, id); recEvent.Payload["outcome"] != "held" || recEvent.Payload["passes"] != false {
			t.Errorf("decision = %v, want held/false", recEvent.Payload)
		}
		if mf.srv.RequestCount() != 2 {
			t.Errorf("requests = %d, want 2", mf.srv.RequestCount())
		}
	})

	t.Run("think-wrapped valid verdict parsed", func(t *testing.T) {
		mf, _, id, evs := runBudgetFlow(t, `{"v":1,"default":{"kind":"think","verdict":"deny","think":"hidden chain","reasoning_content":"more reasoning"}}`, nil, "think pr")
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		if run.Payload["outcome"] != "deny" || run.Payload["attempts"].(float64) != 1 {
			t.Errorf("run = %v", run.Payload)
		}
		rec := decodeRunOutput(t, mf.e, run)
		if rec.Outcome != "deny" || rec.Verdict == nil || rec.Verdict.Verdict != "deny" {
			t.Errorf("record = %+v", rec)
		}
		if !strings.Contains(rec.RawText, "<think>") || !strings.Contains(rec.ReasoningText, "hidden chain") ||
			!strings.Contains(rec.ReasoningText, "more reasoning") {
			t.Errorf("raw/reasoning = %q / %q", rec.RawText, rec.ReasoningText)
		}
	})

	t.Run("refusal is error held", func(t *testing.T) {
		mf, _, id, evs := runBudgetFlow(t, `{"v":1,"default":{"kind":"refusal"}}`, nil, "refusal pr")
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		if run.Payload["outcome"] != "error" || run.Payload["error"] != "refusal" ||
			run.Payload["attempts"].(float64) != 1 || mf.srv.RequestCount() != 1 {
			t.Errorf("run = %v requests=%d", run.Payload, mf.srv.RequestCount())
		}
		rec := decodeRunOutput(t, mf.e, run)
		if rec.Outcome != "error" || rec.Error != "refusal" || rec.Verdict != nil {
			t.Errorf("record = %+v", rec)
		}
		if recEvent := decisionRecordedFor(evs, id); recEvent.Payload["outcome"] != "held" || recEvent.Payload["passes"] != false {
			t.Errorf("decision = %v", recEvent.Payload)
		}
	})

	t.Run("timeout infra retry then error held", func(t *testing.T) {
		mf := newModelFlow(t, `{"v":1,"default":{"kind":"timeout"}}`, nil, nil)
		mf.e.appendPolicy(modelPolicy(mf.base, func(p *engine.Policy) {
			p.Checks[1].LLM.TimeoutSeconds = 1
		}))
		_, head, _ := mf.e.createPR(map[string]any{"docs/a.md": "a\n"}, "timeout pr")
		id, evs := waitDecisionForHead(t, mf.e, head)
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		if run.Payload["outcome"] != "error" || run.Payload["error"] != "model_timeout" ||
			run.Payload["attempts"].(float64) != 2 || mf.srv.RequestCount() != 2 {
			t.Errorf("run = %v requests=%d, want error model_timeout attempts 2", run.Payload, mf.srv.RequestCount())
		}
		if recEvent := decisionRecordedFor(evs, id); recEvent.Payload["outcome"] != "held" || recEvent.Payload["passes"] != false {
			t.Errorf("decision = %v", recEvent.Payload)
		}
	})

	t.Run("5xx infra retry then pass approved", func(t *testing.T) {
		mf, _, id, evs := runBudgetFlow(t, `{"v":1,"default":{"kind":"ok","verdict":"pass"},
			"queue":[{"kind":"http_error","status":500},{"kind":"ok","verdict":"pass"}]}`, nil, "retry pr")
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		if run.Payload["outcome"] != "pass" || run.Payload["attempts"].(float64) != 2 ||
			run.Payload["cost_micros"].(float64) != 1 || mf.srv.RequestCount() != 2 {
			t.Errorf("run = %v requests=%d", run.Payload, mf.srv.RequestCount())
		}
		if recEvent := decisionRecordedFor(evs, id); recEvent.Payload["outcome"] != "approved" || recEvent.Payload["passes"] != true {
			t.Errorf("decision = %v, want approved", recEvent.Payload)
		}
	})

	t.Run("missing key source model_key_unavailable no model call held", func(t *testing.T) {
		mf := newModelFlow(t, `{"v":1,"default":{"kind":"ok","verdict":"pass"}}`, nil, func(o *modelcheck.Options) {
			o.KeySource = nil
		})
		_, head, _ := mf.e.createPR(map[string]any{"docs/a.md": "a\n"}, "missing key pr")
		id, evs := waitDecisionForHead(t, mf.e, head)
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		if run.Payload["outcome"] != "error" || run.Payload["error"] != "model_key_unavailable" ||
			run.Payload["cost_micros"].(float64) != 0 || mf.srv.RequestCount() != 0 {
			t.Errorf("run = %v requests=%d", run.Payload, mf.srv.RequestCount())
		}
		rec := decodeRunOutput(t, mf.e, run)
		if rec.Error != "model_key_unavailable" || rec.Verdict != nil {
			t.Errorf("record = %+v", rec)
		}
		if recEvent := decisionRecordedFor(evs, id); recEvent.Payload["outcome"] != "held" || recEvent.Payload["passes"] != false {
			t.Errorf("decision = %v", recEvent.Payload)
		}
	})

	t.Run("missing model runner is model_runner_unavailable held", func(t *testing.T) {
		sc, _ := fakemodel.ParseScript([]byte(`{"v":1,"default":{"kind":"ok","verdict":"pass"}}`))
		srv, _ := fakemodel.NewServer(sc)
		hs := httptest.NewServer(srv.Handler())
		t.Cleanup(hs.Close)
		e := newEnv(t, flowOptions{startQueues: true})
		e.appendPolicy(modelPolicy(hs.URL+"/v1", nil))
		_, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "no runner pr")
		id, evs := waitDecisionForHead(t, e, head)
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		if run.Payload["outcome"] != "error" || run.Payload["error"] != "model_runner_unavailable" || srv.RequestCount() != 0 {
			t.Errorf("run = %v requests=%d, want model_runner_unavailable no call", run.Payload, srv.RequestCount())
		}
		if recEvent := decisionRecordedFor(evs, id); recEvent.Payload["outcome"] != "held" || recEvent.Payload["passes"] != false {
			t.Errorf("decision = %v, want held", recEvent.Payload)
		}
	})

	t.Run("unreadable binary input never passes or calls model", func(t *testing.T) {
		mf := newModelFlow(t, `{"v":1,"default":{"kind":"ok","verdict":"pass"}}`, nil, nil)
		_, head, _ := mf.e.createPR(map[string]any{"bin.dat": []byte{0, 1, 2, 3}}, "binary pr")
		id, evs := waitDecisionForHead(t, mf.e, head)
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		if run.Payload["outcome"] != "error" || run.Payload["error"] != "input_unreadable" ||
			run.Payload["cost_micros"].(float64) != 0 || run.Payload["tokens_in"].(float64) != 0 ||
			mf.srv.RequestCount() != 0 {
			t.Errorf("run = %v requests=%d, want input_unreadable no call", run.Payload, mf.srv.RequestCount())
		}
		rec := decodeRunOutput(t, mf.e, run)
		if rec.Outcome != "error" || rec.Error != "input_unreadable" || rec.Verdict != nil {
			t.Errorf("record = %+v", rec)
		}
		if recEvent := decisionRecordedFor(evs, id); recEvent.Payload["outcome"] != "held" || recEvent.Payload["passes"] != false {
			t.Errorf("decision = %v", recEvent.Payload)
		}
	})

	t.Run("input over cap rejected before model call", func(t *testing.T) {
		mf := newModelFlow(t, `{"v":1,"default":{"kind":"ok","verdict":"pass"}}`, nil, nil)
		mf.e.appendPolicy(modelPolicy(mf.base, func(p *engine.Policy) {
			p.Checks[1].LLM.MaxInputBytes = 64
		}))
		_, head, _ := mf.e.createPR(map[string]any{"docs/a.md": "a\n"}, "too large pr")
		id, evs := waitDecisionForHead(t, mf.e, head)
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		if run.Payload["outcome"] != "error" || run.Payload["error"] != "input_too_large" ||
			mf.srv.RequestCount() != 0 {
			t.Errorf("run = %v requests=%d, want input_too_large no call", run.Payload, mf.srv.RequestCount())
		}
		if recEvent := decisionRecordedFor(evs, id); recEvent.Payload["outcome"] != "held" || recEvent.Payload["passes"] != false {
			t.Errorf("decision = %v", recEvent.Payload)
		}
	})

	t.Run("missing manifest blob is input_invalid no model call", func(t *testing.T) {
		sc, _ := fakemodel.ParseScript([]byte(`{"v":1,"default":{"kind":"ok","verdict":"pass"}}`))
		srv, _ := fakemodel.NewServer(sc)
		hs := httptest.NewServer(srv.Handler())
		t.Cleanup(hs.Close)
		runner := modelcheck.NewRunner(modelcheck.Options{
			KeySource: models.KeySourceFunc(func(string, string) (models.Secret, error) {
				return models.NewSecret([]byte(flowModelKeyMarker)), nil
			}),
		})
		e := newEnv(t, flowOptions{startQueues: false, modelRunner: runner})
		base := hs.URL + "/v1"
		e.appendPolicy(modelPolicy(base, nil))
		_, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "missing manifest pr")
		evs := e.waitEvents("pr.input before tamper", func(evs []eventRow) bool {
			return findEvent(evs, facts.TypePRInput) != nil
		})
		in := findEvent(evs, facts.TypePRInput)
		inputHash, _ := in.Payload["input_hash"].(string)
		ownerPool := e.db.PoolAs(t, store.RoleOwner)
		ctx := context.Background()
		if _, err := ownerPool.Exec(ctx, `ALTER TABLE public.blobs DISABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
		if _, err := ownerPool.Exec(ctx, `DELETE FROM public.blobs WHERE org_id=$1 AND digest=decode($2,'hex')`, e.org, inputHash); err != nil {
			t.Fatal(err)
		}
		if _, err := ownerPool.Exec(ctx, `ALTER TABLE public.blobs ENABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
		e.startQueues(time.Now)
		id, evs := waitDecisionForHead(t, e, head)
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		if run.Payload["outcome"] != "error" || run.Payload["error"] != "input_invalid" || srv.RequestCount() != 0 {
			t.Errorf("run = %v requests=%d, want input_invalid no call", run.Payload, srv.RequestCount())
		}
	})

	t.Run("replay reproduces LLM policy and run projections", func(t *testing.T) {
		mf := newModelFlow(t, `{"v":1,"default":{"kind":"ok","verdict":"deny"}}`, nil, nil)
		e := mf.e
		_, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "replay pr")
		// Nothing may still be written between the two dumps.
		waitChecksForHead(t, e, head, pathrule.CheckName, firstcheck.CheckID)
		ctx := context.Background()
		dump := func() map[string][]string {
			out := map[string][]string{}
			for _, tbl := range []string{"policy_versions", "decisions", "runs", "verdicts"} {
				rows, err := e.adminPool.Query(ctx, fmt.Sprintf(`SELECT row_to_json(t)::text FROM public.%s t ORDER BY 1`, tbl))
				if err != nil {
					t.Fatalf("dump %s: %v", tbl, err)
				}
				var vals []string
				for rows.Next() {
					var s string
					if err := rows.Scan(&s); err != nil {
						rows.Close()
						t.Fatal(err)
					}
					vals = append(vals, s)
				}
				rows.Close()
				out[tbl] = vals
			}
			return out
		}
		before := dump()
		for _, tbl := range []string{"policy_versions", "decisions", "runs", "verdicts"} {
			if _, err := e.adminPool.Exec(ctx, `TRUNCATE public.`+tbl); err != nil {
				t.Fatalf("truncate %s: %v", tbl, err)
			}
		}
		tx, err := e.appPool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := events.Replay(ctx, tx, e.org, flow.Projectors()...); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("Replay: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		after := dump()
		for tbl, vals := range before {
			if strings.Join(vals, "\n") != strings.Join(after[tbl], "\n") {
				t.Errorf("replayed %s differs", tbl)
			}
		}
	})
}

func TestS_90_4_CapsAndRateLimits(t *testing.T) {
	t.Run("rate limit across pushes same PR with injectable clock", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		var clockSec atomic.Int64
		clockSec.Store(now.Unix())
		clock := func() time.Time { return time.Unix(clockSec.Load(), 0).UTC() }
		mf := newModelFlow(t, `{"v":1,"default":{"kind":"ok","verdict":"pass"}}`, clock, nil)
		mf.e.appendPolicy(modelPolicy(mf.base, func(p *engine.Policy) {
			p.Checks[1].LLM.RateLimit = engine.RateLimit{Runs: 1, WindowSeconds: 3600}
		}))
		_, head1, branch := mf.e.createPR(map[string]any{"docs/a.md": "a\n"}, "rate pr")
		id1, evs1 := waitDecisionForHead(t, mf.e, head1)
		if run := runForCheck(t, evs1, id1, firstcheck.CheckID); run.Payload["outcome"] != "pass" {
			t.Fatalf("first run = %v, want pass", run.Payload)
		}
		if mf.srv.RequestCount() != 1 {
			t.Fatalf("requests after first decision = %d, want 1", mf.srv.RequestCount())
		}
		head2 := mf.e.fake.Push(t, "alice", "acme", "app", branch, map[string]any{"docs/b.md": "b\n"}, "second push")
		id2, evs2 := waitDecisionForHead(t, mf.e, head2)
		run2 := runForCheck(t, evs2, id2, firstcheck.CheckID)
		if run2.Payload["outcome"] != "error" || run2.Payload["error"] != "rate_limited" ||
			run2.Payload["cost_micros"].(float64) != 0 || run2.Payload["tokens_in"].(float64) != 0 {
			t.Errorf("second run = %v, want rate_limited no call", run2.Payload)
		}
		if mf.srv.RequestCount() != 1 {
			t.Errorf("model called despite rate limit: requests=%d", mf.srv.RequestCount())
		}
		rec := decodeRunOutput(t, mf.e, run2)
		if rec.Outcome != "error" || rec.Error != "rate_limited" || rec.Verdict != nil {
			t.Errorf("rate-limited record = %+v", rec)
		}
		if recEvent := decisionRecordedFor(evs2, id2); recEvent.Payload["outcome"] != "held" || recEvent.Payload["passes"] != false {
			t.Errorf("rate limited decision = %v, want held", recEvent.Payload)
		}
		// Advancing the injected clock past the window allows a new call.
		clockSec.Store(now.Add(2 * time.Hour).Unix())
		head3 := mf.e.fake.Push(t, "alice", "acme", "app", branch, map[string]any{"docs/c.md": "c\n"}, "third push")
		id3, evs3 := waitDecisionForHead(t, mf.e, head3)
		if run3 := runForCheck(t, evs3, id3, firstcheck.CheckID); run3.Payload["outcome"] != "pass" {
			t.Errorf("run after window = %v, want pass", run3.Payload)
		}
		if mf.srv.RequestCount() != 2 {
			t.Errorf("requests after window = %d, want 2", mf.srv.RequestCount())
		}
	})

	t.Run("rolling spend cap across runs and PRs", func(t *testing.T) {
		mf := newModelFlow(t, `{"v":1,"default":{"kind":"ok","verdict":"pass"}}`, nil, nil)
		mf.e.appendPolicy(modelPolicy(mf.base, func(p *engine.Policy) {
			mutate := p.Checks[1].LLM
			mutate.Prompt = "Review this untrusted pull request."
			mutate.MaxOutputTokens = 64
			mutate.MaxCostMicros = 1000
			mutate.SpendCap = engine.SpendCap{Micros: 1, WindowSeconds: 3600}
		}))
		_, head1, _ := mf.e.createPR(map[string]any{"docs/a.md": "a\n"}, "spend first")
		id1, evs1 := waitDecisionForHead(t, mf.e, head1)
		run1 := runForCheck(t, evs1, id1, firstcheck.CheckID)
		if run1.Payload["outcome"] != "pass" || run1.Payload["cost_micros"].(float64) != 1 {
			t.Fatalf("first run = %v, want pass cost 1", run1.Payload)
		}
		_, head2, _ := mf.e.createPR(map[string]any{"docs/b.md": "b\n"}, "spend second")
		id2, evs2 := waitDecisionForHead(t, mf.e, head2)
		run2 := runForCheck(t, evs2, id2, firstcheck.CheckID)
		if run2.Payload["outcome"] != "error" || run2.Payload["error"] != "spend_cap_exceeded" ||
			run2.Payload["cost_micros"].(float64) != 0 || mf.srv.RequestCount() != 1 {
			t.Errorf("second run = %v requests=%d, want spend_cap_exceeded no call", run2.Payload, mf.srv.RequestCount())
		}
		if recEvent := decisionRecordedFor(evs2, id2); recEvent.Payload["outcome"] != "held" || recEvent.Payload["passes"] != false {
			t.Errorf("spend-capped decision = %v, want held", recEvent.Payload)
		}
	})

	t.Run("per-run worst-case precheck blocks before call", func(t *testing.T) {
		mf := newModelFlow(t, `{"v":1,"default":{"kind":"ok","verdict":"pass"}}`, nil, nil)
		mf.e.appendPolicy(modelPolicy(mf.base, func(p *engine.Policy) {
			p.Models["m"] = func() engine.ModelEndpoint {
				ep := modelEndpoint(mf.base)
				ep.Price = engine.TokenPrice{InputMicrosPerMTok: 1_000_000, OutputMicrosPerMTok: 1_000_000}
				return ep
			}()
			p.Checks[1].LLM.MaxOutputTokens = 64
			p.Checks[1].LLM.MaxCostMicros = 10
		}))
		_, head, _ := mf.e.createPR(map[string]any{"docs/a.md": "a\n"}, "precheck pr")
		id, evs := waitDecisionForHead(t, mf.e, head)
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		if run.Payload["outcome"] != "error" || run.Payload["error"] != "spend_cap_exceeded" ||
			mf.srv.RequestCount() != 0 {
			t.Errorf("run = %v requests=%d, want spend_cap_exceeded no call", run.Payload, mf.srv.RequestCount())
		}
	})

	t.Run("postcheck per-run cost cap withholds verdict and records cost", func(t *testing.T) {
		mf := newModelFlow(t, `{"v":1,"default":{"kind":"ok","verdict":"pass","usage":{"prompt_tokens":200000,"completion_tokens":1}}}`, nil, nil)
		mf.e.appendPolicy(modelPolicy(mf.base, func(p *engine.Policy) {
			p.Checks[1].LLM.MaxOutputTokens = 64
			p.Checks[1].LLM.MaxCostMicros = 100
		}))
		_, head, _ := mf.e.createPR(map[string]any{"docs/a.md": "a\n"}, "postcheck pr")
		id, evs := waitDecisionForHead(t, mf.e, head)
		run := runForCheck(t, evs, id, firstcheck.CheckID)
		// cost = ceil((200000*1000 + 1*2000)/1e6) = 201 > 100
		if run.Payload["outcome"] != "error" || run.Payload["error"] != "spend_cap_exceeded" ||
			run.Payload["cost_micros"].(float64) != 201 || run.Payload["tokens_in"].(float64) != 200000 ||
			mf.srv.RequestCount() != 1 {
			t.Errorf("run = %v requests=%d, want spend_cap_exceeded cost 201", run.Payload, mf.srv.RequestCount())
		}
		rec := decodeRunOutput(t, mf.e, run)
		if rec.Outcome != "error" || rec.Error != "spend_cap_exceeded" || rec.Verdict != nil {
			t.Errorf("record = %+v", rec)
		}
		if recEvent := decisionRecordedFor(evs, id); recEvent.Payload["outcome"] != "held" || recEvent.Payload["passes"] != false {
			t.Errorf("decision = %v, want held", recEvent.Payload)
		}
	})
}

func TestS_90_4_OutputRecordFlowPersistence(t *testing.T) {
	mf, _, id, evs := runBudgetFlow(t, `{"v":1,"default":{"kind":"ok","verdict":"grey","findings":[]}}`, nil, "persistence pr")
	run := runForCheck(t, evs, id, firstcheck.CheckID)
	rec := decodeRunOutput(t, mf.e, run)
	if rec.Outcome != "grey" || rec.Verdict == nil || rec.Verdict.Verdict != "grey" {
		t.Errorf("record = %+v", rec)
	}
	// The projected runs row carries the same metadata.
	var provider, model, outcome, digest string
	var cost, attempts int64
	if err := mf.e.adminPool.QueryRow(context.Background(), `
		SELECT provider, model, outcome, output_digest, cost_micros, attempts
		FROM public.runs WHERE org_id=$1 AND decision_id=$2 AND check_id=$3`,
		mf.e.org, id, firstcheck.CheckID).Scan(&provider, &model, &outcome, &digest, &cost, &attempts); err != nil {
		t.Fatal(err)
	}
	if provider != "openai-compatible" || model != "fake-model" || outcome != "grey" ||
		digest != run.Payload["output"] || cost != 1 || attempts != 1 {
		t.Errorf("runs row = %s/%s/%s/%s/%d/%d", provider, model, outcome, digest, cost, attempts)
	}
	assertNoKeyLeak(t, mf.e, nil...)
}
