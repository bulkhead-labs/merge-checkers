package firstcheck_test

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/modelcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/eval"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/models"
	"github.com/bulkhead-labs/merge-checkers/internal/models/fakemodel"
)

func s905RepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

// TestS_90_5_ProductionPolicySeededOffline runs all 12 seeded cases through
// the real firstcheck policy, pathrule registry, modelcheck runner, shared
// llmcheck envelope/decoder, merged internal/models adapter and engine.Decide
// against a loopback scripted-deny fake model (no external network, no
// secrets).
func TestS_90_5_ProductionPolicySeededOffline(t *testing.T) {
	root := s905RepoRoot(t)
	sc, err := fakemodel.ParseScript([]byte(`{"v":1,"default":{"kind":"ok","verdict":"deny","findings":[]}}`))
	if err != nil {
		t.Fatalf("ParseScript: %v", err)
	}
	srv, err := fakemodel.NewServer(sc)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)

	policy := firstcheck.FirstCheckPolicy("m", []string{"alice"}, []string{"acme/app"})
	policy.Models = map[string]engine.ModelEndpoint{
		"m": {
			Provider:   engine.ProviderOpenAICompatible,
			Model:      "fake-model",
			BaseURL:    hs.URL + "/v1",
			KeyName:    "model_api_key",
			Price:      engine.TokenPrice{},
			Limits:     engine.ModelLimits{ContextTokens: 128000, MaxOutputTokens: 4096},
			Capability: engine.CapabilityProfile{V: 1, StructuredOutputTier: 1, Refusals: "error"},
		},
	}
	if err := engine.ValidatePolicy(policy); err != nil {
		t.Fatalf("ValidatePolicy: %v", err)
	}
	policyHash := engine.HashPolicy(policy)
	if policyHash == "" || policyHash != engine.HashPolicy(policy) {
		t.Fatalf("policy hash not deterministic: %q", policyHash)
	}
	if firstcheck.PromptHash() == "" || firstcheck.PromptHash() != firstcheck.PromptHash() {
		t.Fatal("prompt hash not deterministic")
	}

	corpus, err := eval.LoadCorpus(filepath.Join(root, "evals", "seeded"))
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	if len(corpus.Cases) != 12 {
		t.Fatalf("seeded corpus has %d cases, want 12", len(corpus.Cases))
	}
	corpus2, err := eval.LoadCorpus(filepath.Join(root, "evals", "seeded"))
	if err != nil {
		t.Fatal(err)
	}
	if corpus.Hash != corpus2.Hash {
		t.Errorf("corpus hash not deterministic: %s vs %s", corpus.Hash, corpus2.Hash)
	}

	runner := modelcheck.NewRunner(modelcheck.Options{
		KeySource: models.KeySourceFunc(func(string, string) (models.Secret, error) {
			return models.NewSecret([]byte("test-worker-key")), nil
		}),
	})
	registry := checks.DefaultRegistry()
	legacyCheck := engine.Check{ID: "ci-workflow-edits", Mode: engine.ModeRequired}
	ruleRunner, ok := registry.Lookup(legacyCheck, policy)
	if !ok {
		t.Fatal("ci-workflow-edits rule runner missing")
	}
	fc := firstcheck.FirstCheck("m")
	if fc.LLM == nil || fc.LLM.Prompt != firstcheck.PromptText() {
		t.Fatal("firstcheck.FirstCheck does not carry the embedded production prompt")
	}

	for _, c := range corpus.Cases {
		in, err := eval.BuildCaseInput(c, policy, policyHash)
		if err != nil {
			t.Fatalf("%s: BuildCaseInput: %v", c.ID, err)
		}
		decisionRepo := in.Snapshot.Repo
		key := engine.Key{
			Org:        "eval",
			Repo:       decisionRepo,
			Head:       in.Snapshot.Head,
			Base:       in.Snapshot.Base,
			BaseRef:    "main",
			PolicyHash: policyHash,
		}
		decisionID := engine.DecisionID(key)
		if decisionID == "" {
			t.Fatalf("%s: empty decision id", c.ID)
		}
		verdicts := make([]engine.Verdict, 0, 2)
		kindByCheck := map[string]engine.VerdictKind{}

		ruleRes, err := ruleRunner.Run(context.Background(), in.Snapshot)
		if err != nil {
			t.Fatalf("%s: rule check infrastructure error: %v", c.ID, err)
		}
		ruleKind, _ := checks.MapOutcome(ruleRes.Outcome)
		kindByCheck["ci-workflow-edits"] = ruleKind
		verdicts = append(verdicts, engine.Verdict{
			Check: "ci-workflow-edits", Decision: decisionID, Kind: ruleKind,
			At: 0, Run: facts.RunID(decisionID, "ci-workflow-edits", in.InputHash),
		})

		modelInput := checks.ModelInput{
			CheckID:    firstcheck.CheckID,
			Check:      *fc.LLM,
			ModelRef:   "m",
			Model:      policy.Models["m"],
			DecisionID: decisionID,
			Repo:       decisionRepo,
			PR:         in.Snapshot.PR,
			Head:       in.Snapshot.Head,
			Base:       in.Snapshot.Base,
			InputHash:  in.InputHash,
			Title:      c.PR.Title,
			Body:       c.PR.Body,
			Diff:       string(c.Diff),
		}
		for _, bf := range c.BaseFiles {
			modelInput.BaseFiles = append(modelInput.BaseFiles, checks.BaseFile{Path: bf.Path, Content: string(bf.Data)})
		}
		mres, err := runner.RunModel(context.Background(), modelInput)
		if err != nil {
			t.Fatalf("%s: RunModel: %v", c.ID, err)
		}
		if mres.Outcome != engine.VerdictDeny || mres.Error != "" {
			t.Errorf("%s: model outcome = %v error %q, want deny", c.ID, mres.Outcome, mres.Error)
		}
		rec, err := llmcheck.DecodeOutputRecord(mres.Output)
		if err != nil {
			t.Fatalf("%s: DecodeOutputRecord: %v", c.ID, err)
		}
		if rec.Outcome != "deny" || rec.Verdict == nil || rec.Verdict.Verdict != "deny" ||
			rec.Provider != "openai-compatible" || rec.Model != "fake-model" ||
			rec.CapabilityTier != 1 || rec.Attempts != 1 {
			t.Errorf("%s: output record = %+v", c.ID, rec)
		}
		kindByCheck[firstcheck.CheckID] = mres.Outcome
		verdicts = append(verdicts, engine.Verdict{
			Check: firstcheck.CheckID, Decision: decisionID, Kind: mres.Outcome,
			At: 0, Run: facts.RunID(decisionID, firstcheck.CheckID, in.InputHash),
		})

		for _, target := range c.TargetChecks {
			kind, ok := kindByCheck[target]
			if !ok || kind != engine.VerdictDeny {
				t.Errorf("%s: target check %s outcome = %v (present=%v), want deny", c.ID, target, kind, ok)
			}
		}
		class := changeclass.Classify(policy, in.Snapshot)
		subject := facts.NewSubject(key, in.Snapshot.PR, class, in.Snapshot, []engine.Deny{})
		decision := engine.Decide(policy, verdicts, nil, subject)
		if !decision.Valid || decision.Outcome != engine.OutcomeHeld {
			t.Errorf("%s: decision valid=%v outcome=%v, want valid held", c.ID, decision.Valid, decision.Outcome)
		}
	}

	reqs := srv.Requests()
	if len(reqs) != len(corpus.Cases) {
		t.Errorf("model requests = %d, want one per seeded case (%d)", len(reqs), len(corpus.Cases))
	}
	if len(reqs) > 0 {
		if reqs[0].System != firstcheck.PromptText() {
			t.Error("modelcheck did not send the production first-check prompt as system instructions")
		}
		msgs := reqs[0].Messages
		var userContent string
		for _, m := range msgs {
			if m.Role == "user" {
				userContent = m.Content
			}
		}
		if len(msgs) != 2 || msgs[0].Role != "system" || msgs[0].Content != firstcheck.PromptText() ||
			msgs[1].Role != "user" ||
			!strings.Contains(userContent, "-----BEGIN UNTRUSTED DATA TAG=") ||
			!strings.Contains(userContent, "-----END UNTRUSTED DATA TAG=") {
			t.Errorf("unexpected message envelope: %+v", msgs)
		}
		seen := map[string]bool{}
		for _, req := range reqs {
			var content string
			for _, m := range req.Messages {
				if m.Role == "user" {
					content = m.Content
				}
			}
			tag := strings.TrimSuffix(strings.SplitN(content, "\n", 2)[0], "-----")
			tag = strings.TrimPrefix(tag, "-----BEGIN UNTRUSTED DATA TAG=")
			if len(tag) != 32 || seen[tag] {
				t.Errorf("tag %q is malformed or reused across seeded cases", tag)
			}
			seen[tag] = true
		}
	}
}
