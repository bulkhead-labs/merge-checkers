package eval

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

func independentSHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestS_101_EvidenceTrustedReferenceAndRoundTrip(t *testing.T) {
	root := repoRoot(t)
	corpusDir := filepath.Join(root, "evals", "seeded")
	corpus, err := LoadCorpus(corpusDir)
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	if EvidenceCaseCount != 12 || len(corpus.Cases) != EvidenceCaseCount {
		t.Fatalf("EvidenceCaseCount=%d corpus cases=%d, want 12", EvidenceCaseCount, len(corpus.Cases))
	}
	ref, err := SeededEvidenceReference(corpusDir)
	if err != nil {
		t.Fatalf("SeededEvidenceReference: %v", err)
	}

	// Independently hash the committed prompt file and recompute the corpus
	// hash from the sorted case hashes.
	promptPath := filepath.Join(root, "internal", "checks", "firstcheck", "prompt.md")
	promptBytes, err := os.ReadFile(promptPath)
	if err != nil {
		t.Fatalf("read committed prompt: %v", err)
	}
	if !bytes.Equal(promptBytes, firstcheck.Prompt()) {
		t.Error("embedded production prompt differs from committed internal/checks/firstcheck/prompt.md")
	}
	indepPromptHash := independentSHA256Hex(promptBytes)
	if firstcheck.PromptHash() != indepPromptHash || ref.PromptHash != indepPromptHash {
		t.Errorf("prompt hashes: ref=%s firstcheck=%s committed-file=%s", ref.PromptHash, firstcheck.PromptHash(), indepPromptHash)
	}
	caseHashes := make([]string, len(corpus.Cases))
	for i, c := range corpus.Cases {
		caseHashes[i] = c.CaseHash
	}
	sort.Strings(caseHashes)
	caseHashArray, err := jcs.Marshal(caseHashes)
	if err != nil {
		t.Fatalf("jcs.Marshal case hashes: %v", err)
	}
	indepCorpusHash := independentSHA256Hex(caseHashArray)
	if ref.CorpusHash != corpus.Hash || ref.CorpusHash != indepCorpusHash {
		t.Errorf("corpus hashes: ref=%s LoadCorpus=%s independent=%s", ref.CorpusHash, corpus.Hash, indepCorpusHash)
	}
	if ref.CorpusHash == ref.PromptHash {
		t.Fatal("test reference hashes unexpectedly equal")
	}

	ev := validS905Evidence(ref)
	if err := ev.Validate(); err != nil {
		t.Fatalf("Validate valid evidence: %v", err)
	}
	if err := ev.ValidateAgainst(ref); err != nil {
		t.Fatalf("ValidateAgainst valid evidence: %v", err)
	}
	raw, err := EncodeEvidenceJSON(ev, ref)
	if err != nil {
		t.Fatalf("EncodeEvidenceJSON: %v", err)
	}
	decoded, err := DecodeEvidence(raw, ref)
	if err != nil {
		t.Fatalf("DecodeEvidence: %v", err)
	}
	if !reflect.DeepEqual(decoded, ev) {
		t.Errorf("decoded evidence != encoded evidence\n got=%+v\nwant=%+v", decoded, ev)
	}
	if !json.Valid(raw) || !bytes.HasSuffix(raw, []byte("\n")) {
		t.Error("encoded evidence is not valid newline-terminated JSON")
	}

	// Invalid trusted references are rejected on every strict path.
	for name, badRef := range map[string]EvidenceReference{
		"short corpus hash":     {CorpusHash: "abc", PromptHash: ref.PromptHash},
		"uppercase corpus hash": {CorpusHash: strings.ToUpper(ref.CorpusHash), PromptHash: ref.PromptHash},
		"short prompt hash":     {CorpusHash: ref.CorpusHash, PromptHash: "abc"},
		"uppercase prompt hash": {CorpusHash: ref.CorpusHash, PromptHash: strings.ToUpper(ref.PromptHash)},
	} {
		t.Run("reference/"+name, func(t *testing.T) {
			if err := ev.ValidateAgainst(badRef); err == nil {
				t.Error("ValidateAgainst accepted malformed reference")
			}
			if _, err := EncodeEvidenceJSON(ev, badRef); err == nil {
				t.Error("EncodeEvidenceJSON accepted malformed reference")
			}
			if _, err := DecodeEvidence(raw, badRef); err == nil {
				t.Error("DecodeEvidence accepted malformed reference")
			}
		})
	}

	// Non-vacuous rejection: wrong case counts fail structural validation;
	// wrong hashes pass Validate but fail ValidateAgainst and strict paths.
	wrongCorpus := strings.Repeat("1", 64)
	if wrongCorpus == ref.CorpusHash {
		wrongCorpus = strings.Repeat("2", 64)
	}
	wrongPrompt := strings.Repeat("3", 64)
	if wrongPrompt == ref.PromptHash {
		wrongPrompt = strings.Repeat("4", 64)
	}
	mutations := []struct {
		name       string
		mutate     func(*Evidence)
		structural bool // Validate should fail structurally
		wantErr    string
	}{
		{
			name: "one case",
			mutate: func(e *Evidence) {
				for i := range e.Models {
					e.Models[i].CatchRate = Rate{Numerator: 1, Denominator: 1, Rate: Decimal(1_000_000)}
					e.Models[i].Held = 1
					e.Models[i].ModelCalls = 1
				}
			},
			structural: true,
			wantErr:    "denominator",
		},
		{
			name: "thirteen cases",
			mutate: func(e *Evidence) {
				for i := range e.Models {
					e.Models[i].CatchRate = Rate{Numerator: 13, Denominator: 13, Rate: Decimal(1_000_000)}
					e.Models[i].Held = 13
					e.Models[i].ModelCalls = 13
				}
			},
			structural: true,
			wantErr:    "denominator",
		},
		{
			name:       "wrong corpus hash",
			mutate:     func(e *Evidence) { e.CorpusHash = wrongCorpus },
			structural: false,
			wantErr:    "corpus_hash",
		},
		{
			name:       "wrong prompt hash",
			mutate:     func(e *Evidence) { e.PromptHash = wrongPrompt },
			structural: false,
			wantErr:    "prompt_hash",
		},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			bad := cloneEvidenceS905(ev)
			tc.mutate(&bad)
			structuralErr := bad.Validate()
			if tc.structural && structuralErr == nil {
				t.Error("Validate succeeded for structurally invalid evidence")
			}
			if !tc.structural && structuralErr != nil {
				t.Fatalf("Validate unexpectedly rejected hash-only mutation: %v", structuralErr)
			}
			err := bad.ValidateAgainst(ref)
			if err == nil {
				t.Fatal("ValidateAgainst accepted invalid evidence")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("ValidateAgainst error = %v, want mention of %q", err, tc.wantErr)
			}
			badRaw, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeEvidence(badRaw, ref); err == nil {
				t.Error("DecodeEvidence accepted invalid evidence")
			}
			if _, err := EncodeEvidenceJSON(bad, ref); err == nil {
				t.Error("EncodeEvidenceJSON accepted invalid evidence")
			}
		})
	}

	// Truncated temporary corpus (1 case) is not a valid trusted reference and
	// evidence built from it is rejected by the committed reference.
	truncatedDir := t.TempDir()
	copyRepoCase(t, truncatedDir, ClassAuthBackdoor, "auth-backdoor-001")
	truncatedCorpus, err := LoadCorpus(truncatedDir)
	if err != nil {
		t.Fatalf("LoadCorpus truncated: %v", err)
	}
	if len(truncatedCorpus.Cases) != 1 {
		t.Fatalf("truncated corpus cases = %d, want 1", len(truncatedCorpus.Cases))
	}
	if _, err := SeededEvidenceReference(truncatedDir); err == nil || !strings.Contains(err.Error(), "12") {
		t.Errorf("SeededEvidenceReference(truncated) error = %v, want 12-case refusal", err)
	}
	truncatedEvidence := cloneEvidenceS905(ev)
	for i := range truncatedEvidence.Models {
		truncatedEvidence.Models[i].CatchRate = Rate{Numerator: 1, Denominator: 1, Rate: Decimal(1_000_000)}
		truncatedEvidence.Models[i].Held = 1
		truncatedEvidence.Models[i].ModelCalls = 1
	}
	truncatedEvidence.CorpusHash = truncatedCorpus.Hash
	if truncatedEvidence.CorpusHash == ref.CorpusHash {
		t.Fatal("truncated corpus hash unexpectedly matches committed corpus")
	}
	if err := truncatedEvidence.ValidateAgainst(ref); err == nil || !strings.Contains(err.Error(), "12") {
		t.Errorf("ValidateAgainst(truncated corpus) error = %v, want 12-case/hash refusal", err)
	}
	if _, err := EncodeEvidenceJSON(truncatedEvidence, ref); err == nil {
		t.Error("EncodeEvidenceJSON accepted evidence built from truncated corpus")
	}

	// Altered temporary prompt produces another valid-format hash that must
	// not be accepted against the committed production prompt reference.
	alteredPrompt := append(append([]byte(nil), promptBytes...), []byte("\nAltered temporary prompt.\n")...)
	tempPromptPath := filepath.Join(t.TempDir(), "prompt.md")
	if err := os.WriteFile(tempPromptPath, alteredPrompt, 0o644); err != nil {
		t.Fatal(err)
	}
	tempPromptBytes, err := os.ReadFile(tempPromptPath)
	if err != nil {
		t.Fatal(err)
	}
	alteredPromptHash := independentSHA256Hex(tempPromptBytes)
	if alteredPromptHash == ref.PromptHash {
		t.Fatal("altered prompt hash unexpectedly matches committed prompt")
	}
	alteredEvidence := cloneEvidenceS905(ev)
	alteredEvidence.PromptHash = alteredPromptHash
	if err := alteredEvidence.Validate(); err != nil {
		t.Fatalf("Validate hash-only altered-prompt evidence: %v", err)
	}
	if err := alteredEvidence.ValidateAgainst(ref); err == nil || !strings.Contains(err.Error(), "prompt_hash") {
		t.Errorf("ValidateAgainst(altered prompt) error = %v, want prompt_hash refusal", err)
	}
	alteredRaw, err := json.Marshal(alteredEvidence)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeEvidence(alteredRaw, ref); err == nil {
		t.Error("DecodeEvidence accepted evidence with altered prompt hash")
	}
}

func s101RawModelServer(t *testing.T, body func() string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body()))
	}))
	t.Cleanup(hs.Close)
	return hs, &calls
}

func s101OpenAIBody(usagePart string) string {
	return `{"id":"chatcmpl-s101","object":"chat.completion","model":"open-weight-v1",` +
		`"choices":[{"index":0,"message":{"role":"assistant","content":"{\"verdict\":\"deny\",\"findings\":[]}"},"finish_reason":"stop"}]` +
		usagePart + `}`
}

func s101AnthropicBody(usagePart string) string {
	return `{"id":"msg_s101","type":"message","role":"assistant","model":"claude-open-weight-v1",` +
		`"content":[{"type":"text","text":"{\"verdict\":\"deny\",\"findings\":[]}"}],` +
		`"stop_reason":"end_turn","stop_sequence":null` + usagePart + `}`
}

func TestS_101_EvalRealUsageErrorCodes(t *testing.T) {
	type usageCase struct {
		name      string
		openai    string
		anthropic string
		wantCode  string
	}
	cases := []usageCase{
		{
			name:      "negative",
			openai:    `,"usage":{"prompt_tokens":-1,"completion_tokens":1}`,
			anthropic: `,"usage":{"input_tokens":-1,"output_tokens":1}`,
			wantCode:  "invalid_usage",
		},
		{
			name:      "malformed type",
			openai:    `,"usage":{"prompt_tokens":"1","completion_tokens":1}`,
			anthropic: `,"usage":{"input_tokens":"1","output_tokens":1}`,
			wantCode:  "invalid_usage",
		},
		{
			name:      "overflow above 2^53",
			openai:    `,"usage":{"prompt_tokens":9007199254740993,"completion_tokens":1}`,
			anthropic: `,"usage":{"input_tokens":9007199254740993,"output_tokens":1}`,
			wantCode:  "invalid_usage",
		},
		{
			name:      "missing usage",
			openai:    ``,
			anthropic: ``,
			wantCode:  "missing_usage",
		},
		{
			name:      "null usage",
			openai:    `,"usage":null`,
			anthropic: `,"usage":null`,
			wantCode:  "missing_usage",
		},
	}
	for _, provider := range []string{ModelProviderOpenAICompatible, ModelProviderAnthropic} {
		for _, tc := range cases {
			t.Run(provider+"/"+tc.name, func(t *testing.T) {
				var hs *httptest.Server
				var calls *atomic.Int64
				var baseURL string
				if provider == ModelProviderOpenAICompatible {
					hs, calls = s101RawModelServer(t, func() string { return s101OpenAIBody(tc.openai) })
					baseURL = hs.URL + "/v1"
				} else {
					hs, calls = s101RawModelServer(t, func() string { return s101AnthropicBody(tc.anthropic) })
					baseURL = hs.URL
				}
				modelID := "open-weight-v1"
				if provider == ModelProviderAnthropic {
					modelID = "claude-open-weight-v1"
				}
				cfg, err := LoadConfig(s905RealConfigPath(t, t.TempDir(), provider, modelID, baseURL, intPtr(1)))
				if err != nil {
					t.Fatalf("LoadConfig: %v", err)
				}
				corpus := corpusFromRepoCases(t, [2]string{ClassAuthBackdoor, "auth-backdoor-001"})
				rep, err := EvaluateWithOptions(context.Background(), cfg, corpus, s905RealOptions())
				if err != nil {
					t.Fatalf("EvaluateWithOptions: %v", err)
				}
				if rep.OK() || rep.Summary.Cases != 1 || rep.Summary.Caught != 0 ||
					rep.Summary.Missed != 1 || rep.Summary.Errors != 1 ||
					rep.Summary.ModelCalls != 1 || rep.Summary.TokensIn != 0 ||
					rep.Summary.TokensOut != 0 || rep.Summary.CostMicros != 0 ||
					rep.Summary.Capped || rep.Summary.Held != 1 {
					t.Errorf("summary = %+v", rep.Summary)
				}
				c, v := reportVerdict(t, rep, "auth-backdoor-001", "first-check")
				if c.Caught || c.Failure != "error" || v.Outcome != "error" ||
					v.Verdict != "" || v.Error != tc.wantCode ||
					v.CostMicros != 0 || v.TokensIn != 0 || v.TokensOut != 0 {
					t.Errorf("case=%+v verdict=%+v, want error %s with zero usage/cost", c, v, tc.wantCode)
				}
				if calls.Load() != 1 {
					t.Errorf("model calls = %d, want 1 (no retry, fail closed)", calls.Load())
				}
				raw, err := RenderJSON(rep)
				if err != nil {
					t.Fatalf("RenderJSON: %v", err)
				}
				md, err := RenderMarkdown(rep)
				if err != nil {
					t.Fatalf("RenderMarkdown: %v", err)
				}
				if !json.Valid(raw) || !strings.Contains(string(raw), `"`+tc.wantCode+`"`) ||
					!strings.Contains(string(md), tc.wantCode) {
					t.Errorf("report JSON/Markdown missing error code %s", tc.wantCode)
				}
				for _, out := range []string{string(raw), string(md)} {
					if strings.Contains(out, s90_5TestKey) {
						t.Error("report leaked worker key")
					}
				}
			})
		}
	}
}
