package llmcheck

import (
	"strings"
	"testing"
)

func TestS_101_OutputRecordInvalidUsageError(t *testing.T) {
	if !ValidOutputErrorCode("invalid_usage") {
		t.Fatal("invalid_usage missing from valid output error codes")
	}
	rec := OutputRecord{
		V: 1, Schema: VerdictSchemaV1, Outcome: "error", Error: "invalid_usage",
		Provider: "openai-compatible", Model: "model-v1", CapabilityTier: 1, Attempts: 1,
	}
	raw, err := EncodeOutputRecord(rec)
	if err != nil {
		t.Fatalf("EncodeOutputRecord invalid_usage: %v", err)
	}
	back, err := DecodeOutputRecord(raw)
	if err != nil {
		t.Fatalf("DecodeOutputRecord invalid_usage: %v", err)
	}
	if back.Outcome != "error" || back.Error != "invalid_usage" || back.Verdict != nil ||
		back.Attempts != 1 || !strings.Contains(string(raw), `"error":"invalid_usage"`) {
		t.Errorf("decoded record = %+v raw=%s", back, raw)
	}
}
