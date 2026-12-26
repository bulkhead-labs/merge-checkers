package engine_test

import (
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

func TestS_201_15_PersonAddRoundsSettingValidationAndHash(t *testing.T) {
	base := checks.M1Policy([]string{"alice"}, []string{"acme/app"})
	if err := engine.ValidatePolicy(base); err != nil {
		t.Fatalf("base policy invalid: %v", err)
	}
	if got := base.AddRounds(); got != 1 {
		t.Errorf("omitted AddRounds = %d, want 1", got)
	}
	raw, err := jcs.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "person_add_rounds") {
		t.Errorf("omitted person_add_rounds appears in policy bytes: %s", raw)
	}

	for _, verses := range []struct {
		name   string
		rounds *int
		want   int
		valid  bool
	}{
		{"omitted governance", nil, 1, true},
		{"nil rounds", nil, 1, true},
		{"one round", intPtr(1), 1, true},
		{"two rounds", intPtr(2), 2, true},
		{"zero", intPtr(0), 0, false},
		{"three", intPtr(3), 3, false},
		{"negative", intPtr(-1), -1, false},
	} {
		t.Run(verses.name, func(t *testing.T) {
			p := base
			if verses.rounds != nil {
				p.Governance = &engine.Governance{PersonAddRounds: verses.rounds}
			} else {
				p.Governance = &engine.Governance{}
			}
			err := engine.ValidatePolicy(p)
			if verses.valid && err != nil {
				t.Fatalf("ValidatePolicy(%s) = %v, want valid", verses.name, err)
			}
			if !verses.valid && err == nil {
				t.Fatalf("ValidatePolicy(%s) = nil, want error", verses.name)
			}
			if verses.valid {
				if got := p.AddRounds(); got != verses.want {
					t.Errorf("AddRounds(%s) = %d, want %d", verses.name, got, verses.want)
				}
				if engine.HashPolicy(p) == "" {
					t.Errorf("HashPolicy(%s) empty", verses.name)
				}
			}
		})
	}

	// Explicit 1 and 2 change the policy bytes/hash versus omission, while an
	// omitted field or an empty governance block with nil rounds keeps the
	// field out of the canonical bytes.
	one := base
	one.Governance = &engine.Governance{PersonAddRounds: intPtr(1)}
	two := base
	two.Governance = &engine.Governance{PersonAddRounds: intPtr(2)}
	nilRounds := base
	nilRounds.Governance = &engine.Governance{}
	if engine.HashPolicy(nilRounds) == "" || engine.HashPolicy(one) == "" || engine.HashPolicy(two) == "" {
		t.Fatal("valid policy hashed empty")
	}
	if engine.HashPolicy(nilRounds) == engine.HashPolicy(one) {
		t.Error("explicit person_add_rounds 1 did not change the policy hash")
	}
	if engine.HashPolicy(one) == engine.HashPolicy(two) {
		t.Error("person_add_rounds 1 and 2 hashed the same")
	}
}
