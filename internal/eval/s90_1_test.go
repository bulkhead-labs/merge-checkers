package eval

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/models"
)

func TestS_90_1_CostFormulaSharedWithEval(t *testing.T) {
	const testKey = "worker-model-key-S90"
	price := models.Price{InputMicrosPerMTok: 1000, OutputMicrosPerMTok: 3000}
	usage := models.Usage{PromptTokens: 1500, CompletionTokens: 700}
	wantCost, err := models.CostMicros(usage, price)
	if err != nil || wantCost != 4 { // ceil((1500*1000 + 700*3000)/1e6) = ceil(3.6) = 4
		t.Fatalf("shared CostMicros = %d, %v, want 4", wantCost, err)
	}
	srv := newRealServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
		writeChatCompletion(w, `{"verdict":"deny","findings":[]}`, "stop", nil, &usage)
	})
	dir := t.TempDir()
	cfg, err := LoadConfig(realConfigPath(t, dir, srv.baseURL, price))
	if err != nil {
		t.Fatal(err)
	}
	corpus := corpusFromRepoCases(t, [2]string{ClassAuthBackdoor, "auth-backdoor-001"})
	rep, err := EvaluateWithOptions(context.Background(), cfg, corpus, Options{
		MaxModelCalls: 5, MaxCostMicros: 100000, RateLimitRPM: 600000, CallTimeout: 5 * time.Second,
		APIKeys: map[string][]byte{"model_api_key": []byte(testKey)},
	})
	if err != nil {
		t.Fatalf("EvaluateWithOptions: %v", err)
	}
	if rep.Summary.CostMicros != wantCost || rep.Summary.TokensIn != usage.PromptTokens ||
		rep.Summary.TokensOut != usage.CompletionTokens || rep.Summary.Errors != 0 {
		t.Errorf("summary = %+v, want cost %d", rep.Summary, wantCost)
	}

	// A provider-error response carrying usage is still charged (issue #94).
	srvErr := newRealServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"usage":{"prompt_tokens":7,"completion_tokens":2},"choices":[]}`))
	})
	cfgErr, err := LoadConfig(realConfigPath(t, dir, srvErr.baseURL, price))
	if err != nil {
		t.Fatal(err)
	}
	repErr, err := EvaluateWithOptions(context.Background(), cfgErr, corpus, Options{
		MaxModelCalls: 5, MaxCostMicros: 100000, RateLimitRPM: 600000, CallTimeout: 5 * time.Second,
		APIKeys: map[string][]byte{"model_api_key": []byte(testKey)},
	})
	if err != nil {
		t.Fatalf("EvaluateWithOptions provider error: %v", err)
	}
	wantErrCost, _ := models.CostMicros(models.Usage{PromptTokens: 7, CompletionTokens: 2}, price)
	// One infrastructure retry => two attempts, both charged.
	if repErr.Summary.ModelCalls != 2 || repErr.Summary.TokensIn != 14 || repErr.Summary.TokensOut != 4 ||
		repErr.Summary.CostMicros != 2*wantErrCost || repErr.Summary.Errors != 1 {
		t.Errorf("provider-error summary = %+v, want cost %d", repErr.Summary, 2*wantErrCost)
	}
}
