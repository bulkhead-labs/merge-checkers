package engine_test

import (
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

func TestS_56_1_ReleaseRequestTTLPolicyClockAndHashPreservation(t *testing.T) {
	base := checks.M1Policy([]string{"alice"}, []string{"acme/app"})
	if err := engine.ValidatePolicy(base); err != nil {
		t.Fatalf("base policy invalid: %v", err)
	}
	if base.ReleaseRequestTTL() != engine.DefaultReleaseRequestTTLSeconds || base.ReleaseRequestTTL() != 3600 {
		t.Errorf("default TTL = %d, want 3600", base.ReleaseRequestTTL())
	}
	raw, err := jcs.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "request_ttl_seconds") {
		t.Errorf("zero request_ttl_seconds appears in policy bytes: %s", raw)
	}
	baseHash := engine.HashPolicy(base)
	if baseHash == "" {
		t.Fatal("base hash empty")
	}

	// Explicit zero is the same as omitted and keeps the hash byte-identical.
	zero := base
	zero.Release.RequestTTLSeconds = 0
	if got := engine.HashPolicy(zero); got != baseHash {
		t.Errorf("zero TTL hash = %s, want base %s", got, baseHash)
	}

	// Configured TTL is part of the policy and changes the hash; it is
	// validated 1..604800.
	custom := base
	custom.Release.RequestTTLSeconds = 60
	if err := engine.ValidatePolicy(custom); err != nil {
		t.Fatalf("custom TTL policy invalid: %v", err)
	}
	if custom.ReleaseRequestTTL() != 60 {
		t.Errorf("custom TTL = %d, want 60", custom.ReleaseRequestTTL())
	}
	rawCustom, err := jcs.Marshal(custom)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawCustom), `"request_ttl_seconds":60`) {
		t.Errorf("custom TTL missing from policy bytes: %s", rawCustom)
	}
	if engine.HashPolicy(custom) == baseHash {
		t.Error("custom TTL did not change the policy hash")
	}

	for _, good := range []int64{1, 604800} {
		p := base
		p.Release.RequestTTLSeconds = good
		if err := engine.ValidatePolicy(p); err != nil {
			t.Errorf("TTL %d should be valid: %v", good, err)
		}
	}
	for _, bad := range []int64{-1, 604801} {
		p := base
		p.Release.RequestTTLSeconds = bad
		if err := engine.ValidatePolicy(p); err == nil {
			t.Errorf("TTL %d should be invalid", bad)
		}
	}
}
