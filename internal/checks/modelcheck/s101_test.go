package modelcheck_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/modelcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/models"
)

func TestS_101_ModelCheckInvalidUsageErrorRecord(t *testing.T) {
	openAIBody := func(usagePart string) string {
		return `{"id":"chatcmpl-s101","object":"chat.completion","model":"fake-model",` +
			`"choices":[{"index":0,"message":{"role":"assistant","content":"{\"verdict\":\"pass\",\"findings\":[]}"},"finish_reason":"stop"}]` +
			usagePart + `}`
	}
	anthropicBody := func(usagePart string) string {
		return `{"id":"msg_s101","type":"message","role":"assistant","model":"fake-model",` +
			`"content":[{"type":"text","text":"{\"verdict\":\"pass\",\"findings\":[]}"}],` +
			`"stop_reason":"end_turn","stop_sequence":null` + usagePart + `}`
	}
	cases := []struct {
		name     string
		provider string
		body     string
		wantCode string
	}{
		{"openai negative usage", "openai", openAIBody(`,"usage":{"prompt_tokens":-1,"completion_tokens":1}`), "invalid_usage"},
		{"openai malformed usage", "openai", openAIBody(`,"usage":{"prompt_tokens":"1","completion_tokens":1}`), "invalid_usage"},
		{"openai missing usage", "openai", openAIBody(``), "usage_missing"},
		{"anthropic negative usage", "anthropic", anthropicBody(`,"usage":{"input_tokens":-1,"output_tokens":1}`), "invalid_usage"},
		{"anthropic malformed usage", "anthropic", anthropicBody(`,"usage":{"input_tokens":"1","output_tokens":1}`), "invalid_usage"},
		{"anthropic missing usage", "anthropic", anthropicBody(``), "usage_missing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int64
			hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(hs.Close)
			ks := models.KeySourceFunc(func(string, string) (models.Secret, error) {
				return models.NewSecret([]byte("test-worker-key")), nil
			})
			runner := modelcheck.NewRunner(modelcheck.Options{KeySource: ks})
			in := testInput(hs.URL+"/v1", "instructions")
			if tc.provider == "anthropic" {
				in.Model.Provider = engine.ProviderAnthropic
				in.Model.BaseURL = hs.URL
				in.Model.Model = "fake-model"
			}
			res, err := runner.RunModel(context.Background(), in)
			if err != nil {
				t.Fatalf("RunModel: %v", err)
			}
			if res.Outcome != engine.VerdictError || res.Error != tc.wantCode ||
				res.Attempts != 1 || res.CostMicros != 0 || res.TokensIn != 0 || res.TokensOut != 0 ||
				calls.Load() != 1 {
				t.Errorf("result = %+v calls=%d, want error %s attempts 1 zero usage/cost and no retry", res, calls.Load(), tc.wantCode)
			}
			rec := decodeRecord(t, res.Output)
			if rec.Outcome != "error" || rec.Error != tc.wantCode || rec.Verdict != nil || rec.Attempts != 1 {
				t.Errorf("output record = %+v", rec)
			}
			if !strings.Contains(string(res.Output), `"error":"`+tc.wantCode+`"`) {
				t.Errorf("output record missing error code %s: %s", tc.wantCode, res.Output)
			}
		})
	}
}
