package api_test

import (
	"context"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_90_4_GetPRContentShowsLLMRunOutputRecord(t *testing.T) {
	db, _, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	policy, policyHash := seedAPIPolicy(t, ctx, app, "acme")
	blobStore, err := pgblob.New(app)
	if err != nil {
		t.Fatal(err)
	}
	svc := api.NewServiceWithOptions(app, api.Options{Blobs: blobStore})
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)

	rec := llmcheck.OutputRecord{
		V: 1, Schema: llmcheck.VerdictSchemaV1, Outcome: "deny",
		Verdict:  &llmcheck.Verdict{Verdict: "deny", Findings: []llmcheck.Finding{{Path: "auth.go", Line: 3, Message: "backdoor"}}},
		Provider: "openai-compatible", Model: "open-weight-v1", CapabilityTier: 1, Attempts: 1,
		RawText: `{"verdict":"deny"}`, ReasoningText: "think",
	}
	raw, err := llmcheck.EncodeOutputRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
		Org: "acme", Repo: "app", PR: 1, Output: raw,
		Provider: "openai-compatible", Model: "open-weight-v1",
		VerdictKind: engine.VerdictDeny,
	})
	got, err := svc.GetPRContent(context.Background(), readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1})
	if err != nil {
		t.Fatalf("GetPRContent: %v", err)
	}
	if len(got.Runs) != 1 {
		t.Fatalf("runs = %+v", got.Runs)
	}
	if got.Runs[0].Output != string(raw) || got.Runs[0].Truncated || len(got.Runs[0].Findings) != 1 || got.Runs[0].FindingsTruncated {
		t.Errorf("run = %+v, want raw llm-run-output-v1 with its one model finding", got.Runs[0])
	}
	if len(got.Runs[0].Findings) == 1 {
		f := got.Runs[0].Findings[0]
		if f.Check != "ci-workflow-edits" || f.Kind != "model" || f.Path != "auth.go" || f.Line != 3 || f.Message != "backdoor" {
			t.Errorf("finding = %+v", f)
		}
	}
	if got.Diff.State != apigen.Ok {
		t.Errorf("diff state = %s", got.Diff.State)
	}
}
