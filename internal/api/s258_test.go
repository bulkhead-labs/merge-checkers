package api_test

import (
	"context"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func s258ModelRecord(t *testing.T, outcome string, line int64, message string) []byte {
	t.Helper()
	rec := llmcheck.OutputRecord{
		V: 1, Schema: llmcheck.VerdictSchemaV1, Outcome: outcome,
		Verdict: &llmcheck.Verdict{
			Verdict:  outcome,
			Findings: []llmcheck.Finding{{Path: "auth.go", Line: line, Message: message}},
		},
		Provider: "openai-compatible", Model: "open-weight-v1", CapabilityTier: 1, Attempts: 1,
		RawText: `{"verdict":"` + outcome + `"}`, ReasoningText: "think",
	}
	raw, err := llmcheck.EncodeOutputRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestS_258_12_GetPRContentAIFindings(t *testing.T) {
	db, _, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	policy, policyHash := seedAPIPolicy(t, ctx, app, "acme")
	blobStore, err := pgblob.New(app)
	if err != nil {
		t.Fatal(err)
	}
	svc := api.NewServiceWithOptions(app, api.Options{Blobs: blobStore})
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)

	// A decoded AI record whose outcome matches the recorded verdict yields
	// model findings with only check, kind, path, line and message set.
	decoded := s258ModelRecord(t, "deny", 3, "backdoor <script>")
	seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
		Org: "acme", Repo: "app", PR: 1, Output: decoded,
		Provider: "openai-compatible", Model: "open-weight-v1",
		VerdictKind: engine.VerdictDeny,
	})
	got, err := svc.GetPRContent(context.Background(), readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1})
	if err != nil {
		t.Fatalf("GetPRContent: %v", err)
	}
	if len(got.Runs) != 1 || len(got.Runs[0].Findings) != 1 || got.Runs[0].FindingsTruncated {
		t.Fatalf("runs = %+v", got.Runs)
	}
	f := got.Runs[0].Findings[0]
	want := apigen.PRContentFinding{
		Check: "ci-workflow-edits", Kind: "model", Path: "auth.go", Line: 3, Message: "backdoor <script>",
	}
	if f != want {
		t.Errorf("finding = %+v, want %+v", f, want)
	}

	// Outcome mismatch, malformed output and oversized output all keep the
	// empty findings list and return no error.
	mismatch := s258ModelRecord(t, "deny", 3, "backdoor")
	oversized := []byte(strings.Repeat("x", llmcheck.MaxOutputRecordBytes+1))
	cases := []struct {
		name        string
		pr          int64
		output      []byte
		verdictKind engine.VerdictKind
	}{
		{"outcome mismatch", 2, mismatch, engine.VerdictPass},
		{"malformed", 3, []byte(`{"not":"canonical"}`), engine.VerdictDeny},
		{"oversized", 4, oversized, engine.VerdictDeny},
	}
	for _, tc := range cases {
		seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
			Org: "acme", Repo: "app", PR: tc.pr, Output: tc.output,
			Provider: "openai-compatible", Model: "open-weight-v1",
			VerdictKind: tc.verdictKind,
		})
		res, err := svc.GetPRContent(context.Background(), readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: tc.pr})
		if err != nil {
			t.Fatalf("%s: GetPRContent: %v", tc.name, err)
		}
		if len(res.Runs) != 1 {
			t.Fatalf("%s: runs = %+v", tc.name, res.Runs)
		}
		if len(res.Runs[0].Findings) != 0 || res.Runs[0].FindingsTruncated {
			t.Errorf("%s: findings = %+v, want empty", tc.name, res.Runs[0].Findings)
		}
	}
}
