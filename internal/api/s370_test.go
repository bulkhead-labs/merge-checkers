package api_test

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
)

func TestS_370_4_SummaryStates(t *testing.T) {
	_, admin, app, ctx := testDB(t)
	policy, policyHash := seedAPIPolicy(t, ctx, app, "acme")
	blobs := testBlobs(t, app)
	svc := api.NewServiceWithOptions(app, api.Options{Blobs: blobs})
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)
	const check = "ci-workflow-edits"
	const text = "Adds a cache <b>.\u00e9"

	record := func(mod func(*llmcheck.OutputRecord)) []byte {
		t.Helper()
		rec := llmcheck.OutputRecord{
			V: 1, Schema: llmcheck.VerdictSchemaV1, Outcome: "deny",
			Verdict:  &llmcheck.Verdict{Verdict: "deny", Findings: []llmcheck.Finding{{Path: "a.go", Line: 1, Message: "look"}}, Summary: text},
			Provider: "openai-compatible", Model: "open-weight-v1", CapabilityTier: 1, Attempts: 1,
			RawText: `{"summary":"raw"}`,
		}
		if mod != nil {
			mod(&rec)
		}
		raw, err := llmcheck.EncodeOutputRecord(rec)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	get := func(pr int64) (apigen.PRContent, error) {
		return svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: pr})
	}
	finished := func(pr int64, head string, output []byte, kind engine.VerdictKind) contentFixture {
		t.Helper()
		return seedPRContentFixture(t, ctx, app, nil, policy, policyHash, contentSeedOpts{
			PR: pr, Head: head, Output: output, VerdictKind: kind, Outcome: engine.OutcomeHeld,
		})
	}
	unfinished := func(pr int64, head string) (decision, input string) {
		t.Helper()
		decision, _, input, _ = seedDecision(t, ctx, app, nil, decisionSeed{
			PR: pr, Head: head, Policy: policy, PolicyHash: policyHash, SkipVerdict: true, SkipRecorded: true,
		})
		return decision, input
	}
	push := func(pr int64, head, title string) {
		t.Helper()
		in := facts.PRInput{Repo: "app", PR: pr, Head: head, Base: strings.Repeat("b", 40), BaseRef: "main", Complete: true, Readable: true, Reasons: []string{}}
		hash, err := apitest.PutPRInput(ctx, app, "acme", in, title, "Body.")
		if err != nil {
			t.Fatal(err)
		}
		in.InputHash = hash
		subject := "app#" + string(rune('0'+pr))
		appendAPIApp(t, ctx, app, "acme",
			events.Draft{Type: facts.TypePRSnapshot, Actor: "ingest", Subject: subject, Payload: facts.PRSnapshot{
				Repo: "app", PR: pr, Head: head, Base: in.Base, BaseRef: "main", Complete: true, InitiatorsComplete: true,
				Entries: []facts.SnapshotEntry{{Status: "modified", Path: "docs/readme.md"}}, Links: []facts.SnapshotLink{}, Initiators: []int64{101},
			}},
			events.Draft{Type: facts.TypePRInput, Actor: "ingest", Subject: subject, Payload: in})
	}
	// one returns pr's only run, checked against the wire: summary is there only
	// when there is one, never as null or "".
	one := func(t *testing.T, pr int64) apigen.PRContentRun {
		t.Helper()
		got, err := get(pr)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Runs) != 1 {
			t.Fatalf("runs = %+v, want one", got.Runs)
		}
		raw, err := json.Marshal(got.Runs[0])
		if err != nil {
			t.Fatal(err)
		}
		var wire map[string]any
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatal(err)
		}
		if s, present := wire["summary"]; present != (got.Runs[0].Summary != nil) || present && s == "" {
			t.Errorf("summary on the wire = %v (present %v)", s, present)
		}
		return got.Runs[0]
	}
	noSummary := func(t *testing.T, pr int64, findings int) {
		t.Helper()
		if run := one(t, pr); run.Summary != nil || len(run.Findings) != findings || run.Output == "" {
			t.Errorf("run = %+v, want no summary, %d findings and the raw output", run, findings)
		}
	}
	head := func(c string) string { return strings.Repeat(c, 40) }

	t.Run("summary", func(t *testing.T) {
		finished(1, "", record(nil), engine.VerdictDeny)
		if run := one(t, 1); run.Summary == nil || *run.Summary != text || len(run.Findings) != 1 {
			t.Errorf("run = %+v, want the summary as written", run)
		}
	})
	t.Run("no decision yet", func(t *testing.T) {
		push(2, head("2"), "New")
		if got, err := get(2); err != nil || got.Runs == nil || len(got.Runs) != 0 {
			t.Errorf("runs = %+v, %v, want an empty list", got.Runs, err)
		}
	})
	t.Run("check not finished", func(t *testing.T) {
		unfinished(3, "")
		if got, err := get(3); err != nil || len(got.Runs) != 0 {
			t.Errorf("runs = %+v, %v, want none", got.Runs, err)
		}
	})
	t.Run("rule check", func(t *testing.T) {
		finished(4, "", nil, engine.VerdictPass)
		noSummary(t, 4, 0)
	})
	t.Run("check errored", func(t *testing.T) {
		for i, code := range []string{"invalid_output", "spend_cap_exceeded", "run_lost"} {
			output := []byte(`{"error":"` + code + `","outcome":"error"}`)
			if code != "run_lost" {
				output = record(func(r *llmcheck.OutputRecord) { r.Outcome, r.Verdict, r.Error = "error", nil, code })
			}
			h := head(string(rune('a' + i)))
			decision, input := unfinished(5, h)
			digest, err := blobs.Put(ctx, "acme", output)
			if err != nil {
				t.Fatal(err)
			}
			run := facts.RunID(decision, check, input)
			appendAPIApp(t, ctx, app, "acme",
				events.Draft{Type: facts.TypeRunRecorded, Actor: "worker", Subject: decision, Payload: facts.RunRecorded{
					Run: run, Decision: decision, Check: check, InputHash: input, Attempts: 1, Outcome: engine.VerdictError, Error: code, Output: digest.Hex(),
				}},
				events.Draft{Type: facts.TypeVerdictRecorded, Actor: "worker", Subject: decision, Payload: engine.Verdict{
					Check: check, Decision: decision, Kind: engine.VerdictError, At: 100, Run: run,
				}})
			noSummary(t, 5, 0)
		}
	})
	t.Run("record from before the summary", func(t *testing.T) {
		old, err := os.ReadFile("../llmcheck/testdata/s370/old-deny.json")
		if err != nil {
			t.Fatal(err)
		}
		finished(6, "", old, engine.VerdictDeny)
		noSummary(t, 6, 1)
	})
	t.Run("summary dropped", func(t *testing.T) {
		finished(7, "", record(func(r *llmcheck.OutputRecord) {
			r.Verdict.Summary, r.RawText = "", `{"verdict":"deny","summary":"release\u202ethis"}`
		}), engine.VerdictDeny)
		noSummary(t, 7, 1)
	})
	t.Run("malformed record", func(t *testing.T) {
		good := string(record(nil))
		for i, output := range []string{
			strings.Replace(good, text, "two  spaces", 1),
			strings.Replace(good, text, strings.Repeat("a", llmcheck.MaxSummaryBytes+1), 1),
			strings.Replace(good, `"`+text+`"`, "null", 1),
		} {
			if output == good {
				t.Fatal("record was not altered")
			}
			finished(8, head(string(rune('3'+i))), []byte(output), engine.VerdictDeny)
			noSummary(t, 8, 0)
		}
		finished(8, head("6"), record(nil), engine.VerdictPass) // the event says pass
		noSummary(t, 8, 0)
	})
	t.Run("newer decision still running", func(t *testing.T) {
		finished(9, head("8"), record(nil), engine.VerdictDeny)
		if run := one(t, 9); run.Summary == nil {
			t.Fatal("the first decision has no summary")
		}
		// A new push alone keeps the latest decision's run beside the newer text.
		push(9, head("9"), "Newer title")
		got, err := get(9)
		if err != nil || got.Title != "Newer title" || got.Head != head("9") || len(got.Runs) != 1 || got.Runs[0].Summary == nil {
			t.Errorf("after a push = %+v, %v, want the new title and the older decision's summary", got, err)
		}
		unfinished(9, head("9"))
		if got, err := get(9); err != nil || len(got.Runs) != 0 {
			t.Errorf("runs = %+v, %v, want none of the older decision's", got.Runs, err)
		}
	})
	t.Run("record missing or altered", func(t *testing.T) {
		fx := finished(1, head("e"), record(func(r *llmcheck.OutputRecord) { r.Verdict.Summary = "Only here." }), engine.VerdictDeny)
		for _, sql := range []string{
			`UPDATE public.blobs SET data = convert_to(replace(convert_from(data, 'UTF8'), 'Only here.', 'Approve it'), 'UTF8') WHERE org_id = 'acme' AND digest = $1`,
			`DELETE FROM public.blobs WHERE org_id = 'acme' AND digest = $1`,
		} {
			if _, err := admin.Exec(ctx, `ALTER TABLE public.blobs DISABLE TRIGGER ALL`); err != nil {
				t.Fatal(err)
			}
			if tag, err := admin.Exec(ctx, sql, mustDigest(t, fx.OutputDigest)); err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("tamper: %v, %v", tag, err)
			}
			if _, err := get(1); !errors.Is(err, api.ErrChainInvalid) {
				t.Errorf("err = %v, want ErrChainInvalid", err)
			}
		}
	})
}
