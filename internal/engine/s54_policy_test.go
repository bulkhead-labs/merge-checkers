package engine_test

import (
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

func intPtr(v int) *int { return &v }

func TestS_54_2_GovernancePolicyHashAndValidation(t *testing.T) {
	base := checks.M1Policy([]string{"alice"}, []string{"acme/app"})
	if err := engine.ValidatePolicy(base); err != nil {
		t.Fatalf("base policy invalid: %v", err)
	}
	raw, err := jcs.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "governance") {
		t.Errorf("omitted governance block appears in policy bytes: %s", raw)
	}
	baseHash := engine.HashPolicy(base)
	if baseHash == "" {
		t.Fatal("base hash empty")
	}
	if got := base.EnrollmentDelay(); got != engine.DefaultEnrollmentDelaySeconds && got != 86400 {
		t.Errorf("omitted delay = %d, want 24h default", got)
	}

	// Explicit zero delay is distinct from omitted and appears in the hash.
	zero := base
	zero.Governance = &engine.Governance{EnrollmentDelaySeconds: intPtr(0)}
	if err := engine.ValidatePolicy(zero); err != nil {
		t.Fatalf("explicit zero delay invalid: %v", err)
	}
	if zero.EnrollmentDelay() != 0 {
		t.Errorf("explicit zero delay = %d, want 0", zero.EnrollmentDelay())
	}
	if zeroHash := engine.HashPolicy(zero); zeroHash == "" || zeroHash == baseHash {
		t.Errorf("explicit zero delay hash = %q, want distinct from %q", zeroHash, baseHash)
	}
	zraw, _ := jcs.Marshal(zero)
	if !strings.Contains(string(zraw), `"enrollment_delay_seconds":0`) {
		t.Errorf("explicit zero delay missing from policy bytes: %s", zraw)
	}

	// Explicit non-zero delay, admins and quorum validate.
	a := "per_" + strings.Repeat("a", 32)
	b := "per_" + strings.Repeat("b", 32)
	g := &engine.Governance{
		Admins:                 []string{a, b},
		AdminQuorum:            intPtr(2),
		EnrollmentDelaySeconds: intPtr(3600),
		ChangeDelaySeconds:     intPtr(86400),
	}
	p := base
	p.Governance = g
	if err := engine.ValidatePolicy(p); err != nil {
		t.Fatalf("valid governance refused: %v", err)
	}
	if p.EnrollmentDelay() != 3600 {
		t.Errorf("delay = %d, want 3600", p.EnrollmentDelay())
	}

	badCases := []struct {
		name string
		g    *engine.Governance
	}{
		{"unsorted admins", &engine.Governance{Admins: []string{b, a}}},
		{"duplicate admins", &engine.Governance{Admins: []string{a, a}}},
		{"empty admin", &engine.Governance{Admins: []string{""}}},
		{"bad admin id", &engine.Governance{Admins: []string{"alice"}}},
		{"quorum zero admins", &engine.Governance{AdminQuorum: intPtr(1)}},
		{"quorum too high", &engine.Governance{Admins: []string{a}, AdminQuorum: intPtr(2)}},
		{"negative quorum", &engine.Governance{AdminQuorum: intPtr(-1)}},
		{"negative delay", &engine.Governance{EnrollmentDelaySeconds: intPtr(-1)}},
		{"delay over 30d", &engine.Governance{EnrollmentDelaySeconds: intPtr(int(engine.MaxDelaySeconds) + 1)}},
		{"change delay over 30d", &engine.Governance{ChangeDelaySeconds: intPtr(int(engine.MaxDelaySeconds) + 1)}},
		{"negative change delay", &engine.Governance{ChangeDelaySeconds: intPtr(-1)}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			p.Governance = tc.g
			if err := engine.ValidatePolicy(p); err == nil {
				t.Errorf("ValidatePolicy accepted %s", tc.name)
			}
		})
	}
}
