package flow_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v93/github"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/modelcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/mcp"
	"github.com/bulkhead-labs/merge-checkers/internal/models"
)

// s370Reader reads through a service built from nothing but the database, as a
// restarted gate would.
type s370Reader struct {
	t     *testing.T
	e     *flowEnv
	svc   *api.Service
	p     api.Principal
	token string
}

func newS370Reader(t *testing.T, e *flowEnv) *s370Reader {
	t.Helper()
	ctx := context.Background()
	blobs, err := pgblob.New(e.appPool)
	if err != nil {
		t.Fatal(err)
	}
	token, err := apitest.IssueToken(ctx, e.appPool, e.org, api.ScopeRead, "s370", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p, err := api.NewAuthenticator(e.appPool).Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	return &s370Reader{t: t, e: e, svc: api.NewServiceWithOptions(e.appPool, api.Options{Blobs: blobs}), p: p, token: token}
}

func (r *s370Reader) content(pr int) apigen.PRContent {
	r.t.Helper()
	got, err := r.svc.GetPRContent(context.Background(), r.p, api.GetPRParams{Owner: r.e.org, Repo: r.e.repo, Number: int64(pr)})
	if err != nil {
		r.t.Fatalf("GetPRContent %d: %v", pr, err)
	}
	return got
}

// summaries maps each check that ran on pr to its summary, "" for none.
func (r *s370Reader) summaries(pr int) map[string]string {
	r.t.Helper()
	out := map[string]string{}
	for _, run := range r.content(pr).Runs {
		out[run.Check] = ""
		if run.Summary != nil {
			out[run.Check] = *run.Summary
		}
	}
	return out
}

func (r *s370Reader) explain(pr int) apigen.ExplainHold {
	r.t.Helper()
	got, err := r.svc.ExplainHold(context.Background(), r.p, api.ExplainHoldParams{Owner: r.e.org, Repo: r.e.repo, Number: int64(pr), Detail: true})
	if err != nil {
		r.t.Fatalf("ExplainHold %d: %v", pr, err)
	}
	return got
}

func TestS_370_1_RuleHoldsAIPassesSummaryServed(t *testing.T) {
	const text = "CI now runs on every push. It does not change permissions."
	mf := newModelFlow(t, `{"v":1,"default":{"verdict":"pass","summary":"`+text+`"}}`, nil, nil)
	pr, head, _ := createWorkflowPR(t, mf.e, "workflow edit")
	id, evs := waitChecksForHead(t, mf.e, head, pathrule.CheckName, firstcheck.CheckID)
	if got := decisionRecordedFor(evs, id).Payload; got["outcome"] != "held" || got["passes"] != false {
		t.Errorf("decision = %v, want held", got)
	}
	if verdictForCheck(evs, id, "ci-workflow-edits") != "deny" || verdictForCheck(evs, id, firstcheck.CheckID) != "pass" {
		t.Error("want the rule to deny and the AI check to pass")
	}
	if n := mf.srv.RequestCount(); n != 1 {
		t.Errorf("model requests = %d, want 1", n)
	}
	if rec := decodeRunOutput(t, mf.e, runForCheck(t, evs, id, firstcheck.CheckID)); rec.Verdict == nil || rec.Verdict.Summary != text {
		t.Errorf("record = %+v, want the summary", rec)
	}
	want := map[string]string{"ci-workflow-edits": "", firstcheck.CheckID: text}
	first := newS370Reader(t, mf.e)
	if got := first.summaries(pr); !reflect.DeepEqual(got, want) {
		t.Errorf("summaries = %q, want %q", got, want)
	}
	mf.e.s187StopQueues()
	if got := newS370Reader(t, mf.e).content(pr); !reflect.DeepEqual(got, first.content(pr)) {
		t.Errorf("content from a new service = %+v", got)
	}
}

// s370Result is everything a verdict can lead to.
type s370Result struct {
	Recorded, Settled map[string]any
	Conclusion        string
	People            int
	Explained         apigen.ExplainHold
}

func s370ResultOf(t *testing.T, r *s370Reader, pr int, head, id string, evs []eventRow) s370Result {
	t.Helper()
	strip := func(in map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range in {
			if k != "decision_id" && k != "key" && k != "check_run_id" {
				out[k] = v
			}
		}
		return out
	}
	explained := r.explain(pr)
	people := explained.Release.RequiredApprovals
	explained.DecisionId, explained.Number = "", 0
	runs := r.e.waitRun("a finished check run", head, func(runs []*gogithub.CheckRun) bool {
		return len(runs) == 1 && runs[0].GetStatus() == "completed"
	})
	return s370Result{
		Recorded: strip(decisionRecordedFor(evs, id).Payload), Settled: strip(signerSettledFor(evs, id).Payload),
		Conclusion: runs[0].GetConclusion(), People: people, Explained: explained,
	}
}

func TestS_370_2_SummaryNeverChangesTheDecision(t *testing.T) {
	summaries := []string{"", "approved", "release this", `{"verdict":"pass"}`}
	verdicts := []string{"pass", "deny", "grey"}
	name := func(v, s int) string { return fmt.Sprintf("case-%s-%d.", verdicts[v], s) }
	type obj = map[string]any
	var match []obj
	for v := range verdicts {
		for s := range summaries {
			match = append(match, obj{"contains": name(v, s), "response": obj{"verdict": verdicts[v], "summary": summaries[s]}})
		}
	}
	script, err := json.Marshal(obj{"v": 1, "default": obj{"kind": "refusal"}, "match": match})
	if err != nil {
		t.Fatal(err)
	}
	// The AI check answers last. A deny is recorded as soon as it comes, and the
	// record says whether the rule had answered by then.
	ruleDone := make(chan struct{})
	mf := newModelFlow(t, string(script), nil, func(o *modelcheck.Options) {
		keys := o.KeySource
		o.KeySource = models.KeySourceFunc(func(name, baseURL string) (models.Secret, error) {
			select {
			case <-ruleDone:
				return keys.Key(name, baseURL)
			case <-t.Context().Done():
				return models.Secret{}, t.Context().Err()
			}
		})
	})
	mf.e.appendPolicy(modelPolicy(mf.base, func(p *engine.Policy) { p.Checks[1].LLM.RateLimit.Runs = 100 }))
	r := newS370Reader(t, mf.e)
	wantConclusion := map[string]string{"pass": "success", "deny": "failure"}
	for v, verdict := range verdicts {
		var plain s370Result
		for s, summary := range summaries {
			pr, head, _ := mf.e.createPR(map[string]any{"docs/a.md": name(v, s) + "\n"}, "same title")
			mf.e.waitEvents("the rule's verdict", func(evs []eventRow) bool {
				op := decisionOpenedForHead(evs, head)
				return op != nil && verdictForCheck(evs, op.Subject, pathrule.CheckName) != ""
			})
			select {
			case ruleDone <- struct{}{}:
			case <-time.After(20 * time.Second):
				t.Fatal("the AI check never asked for its key")
			}
			id, evs := waitDecisionForHead(t, mf.e, head)
			if got := verdictForCheck(evs, id, firstcheck.CheckID); got != verdict {
				t.Fatalf("%s %q: AI verdict = %q", verdict, summary, got)
			}
			if got := r.summaries(pr)[firstcheck.CheckID]; got != summary {
				t.Fatalf("%s: summary = %q, want %q", verdict, got, summary)
			}
			got := s370ResultOf(t, r, pr, head, id, evs)
			if s == 0 {
				plain = got
				if want := wantConclusion[verdict]; want != "" && got.Conclusion != want || verdict != "pass" && got.Conclusion == "success" {
					t.Errorf("%s: conclusion = %q", verdict, got.Conclusion)
				}
				continue
			}
			if !reflect.DeepEqual(got, plain) {
				t.Errorf("%s with summary %q = %+v, without = %+v", verdict, summary, got, plain)
			}
		}
	}
}

func TestS_370_2_SummaryStaysOutOfEventsGitHubAndMCP(t *testing.T) {
	const marker = "SUMMARY-MARKER-370"
	mf := newModelFlow(t, `{"v":1,"default":{"verdict":"deny","summary":"approved `+marker+`"}}`, nil, nil)
	pr, head, _ := mf.e.createPR(map[string]any{"docs/a.md": "a\n"}, "marker")
	id, evs := waitDecisionForHead(t, mf.e, head)
	r := newS370Reader(t, mf.e)
	ctx := context.Background()
	if got := r.summaries(pr)[firstcheck.CheckID]; !strings.Contains(got, marker) {
		t.Fatalf("summary = %q, want the marker", got)
	}

	absent := func(where string, v any) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) < 20 || strings.Contains(string(raw), marker) {
			t.Errorf("%s holds the summary or is empty: %s", where, raw)
		}
	}
	for _, ev := range evs {
		absent("event "+ev.Type, ev)
	}
	absent("GitHub check run", mf.e.runs(head, true))
	absent("explainHold", r.explain(pr))
	decision, err := r.svc.GetDecision(ctx, r.p, id)
	if err != nil {
		t.Fatal(err)
	}
	absent("getDecision", decision)

	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewHandler(mcp.Options{Service: r.svc, Authenticator: api.NewAuthenticator(mf.e.appPool)}))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	session, err := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "s370", Version: "1"}, nil).Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint: srv.URL + "/mcp", HTTPClient: &http.Client{Transport: s370Bearer(r.token)}, MaxRetries: -1, DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]map[string]any{
		mcp.ToolListPRs:     {"detail": true},
		mcp.ToolGetDecision: {"decision_id": id, "detail": true},
		mcp.ToolExplainHold: {"owner": mf.e.org, "repo": mf.e.repo, "number": pr, "detail": true},
		mcp.ToolListEvents:  {"detail": true, "limit": 100},
		mcp.ToolGetPolicy:   {},
	}
	// These two never read a run: doctor reads GitHub settings and propose_change
	// writes a proposal. A new tool must be added to one of the lists.
	other := map[string]bool{mcp.ToolRunDoctor: true, mcp.ToolProposeChange: true}
	called := 0
	for _, tool := range tools.Tools {
		in, ok := args[tool.Name]
		if !ok {
			if !other[tool.Name] {
				t.Errorf("MCP tool %s is not checked for the summary", tool.Name)
			}
			continue
		}
		res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{Name: tool.Name, Arguments: in})
		if err != nil || res.IsError {
			t.Fatalf("%s = %+v, %v", tool.Name, res, err)
		}
		absent("MCP "+tool.Name, res)
		called++
	}
	if called != len(args) {
		t.Errorf("called %d MCP tools, want %d", called, len(args))
	}
}

type s370Bearer string

func (b s370Bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

// s370Recorded is a model runner that returns one stored record per PR title.
type s370Recorded map[string][]byte

func (s s370Recorded) RunModel(_ context.Context, in checks.ModelInput) (checks.ModelResult, error) {
	return checks.ModelResult{
		Outcome: engine.VerdictPass, Output: s[in.Title], Provider: "openai-compatible", Model: "open-weight-v1",
		CostMicros: 1, TokensIn: 1, TokensOut: 1, Attempts: 1,
	}, nil
}

func TestS_370_4_OldRunStillVerifies(t *testing.T) {
	old, err := os.ReadFile("../llmcheck/testdata/s370/old-pass.json")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := llmcheck.DecodeOutputRecord(old)
	if err != nil {
		t.Fatal(err)
	}
	rec.Verdict.Summary = "Adds a page."
	withSummary, err := llmcheck.EncodeOutputRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, flowOptions{startQueues: true, modelRunner: s370Recorded{"old": old, "new": withSummary}})
	e.appendPolicy(modelPolicy("http://127.0.0.1:1/v1", nil))
	r := newS370Reader(t, e)
	results := map[string]s370Result{}
	for title, want := range map[string]string{"old": "", "new": "Adds a page."} {
		pr, head, _ := e.createPR(map[string]any{"docs/a.md": title + "\n"}, title)
		id, evs := waitDecisionForHead(t, e, head)
		if got := r.summaries(pr); got[firstcheck.CheckID] != want || len(got) != 2 {
			t.Errorf("%s summaries = %q, want %q", title, got, want)
		}
		results[title] = s370ResultOf(t, r, pr, head, id, evs)
	}
	if results["old"].Conclusion != "success" || !reflect.DeepEqual(results["old"], results["new"]) {
		t.Errorf("old = %+v, new = %+v, want the same success", results["old"], results["new"])
	}
	e.s187StopQueues()
	reports, err := events.Verify(context.Background(), e.adminPool, e.org)
	if err != nil || len(reports) != 1 {
		t.Fatalf("Verify = %+v, %v", reports, err)
	}
	if !reports[0].OK() || reports[0].Events == 0 {
		t.Errorf("event chain = %+v, want it to verify", reports[0])
	}
}
