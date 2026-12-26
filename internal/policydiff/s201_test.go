package policydiff

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func TestS_201_15_PersonAddRoundsDiffDirections(t *testing.T) {
	omitted := validPolicy(t, clonePolicy(t, basePolicy()))
	omitted.Governance = nil

	one := clonePolicy(t, omitted)
	one.Governance = &engine.Governance{PersonAddRounds: intPtr(1)}
	one = validPolicy(t, one)

	two := clonePolicy(t, omitted)
	two.Governance = &engine.Governance{PersonAddRounds: intPtr(2)}
	two = validPolicy(t, two)

	checkDiffCases(t, []diffCase{
		{"omitted to 1 neutral", omitted, one, EffectNeutral, false, "governance.person_add_rounds", EffectNeutral},
		{"1 to omitted neutral", one, omitted, EffectNeutral, false, "governance.person_add_rounds", EffectNeutral},
		{"1 to 2 tightens", one, two, EffectTightening, false, "governance.person_add_rounds", EffectTightening},
		{"2 to 1 loosens", two, one, EffectLoosening, false, "governance.person_add_rounds", EffectLoosening},
		{"omitted to 2 tightens", omitted, two, EffectTightening, false, "governance.person_add_rounds", EffectTightening},
		{"2 to omitted loosens", two, omitted, EffectLoosening, false, "governance.person_add_rounds", EffectLoosening},
	})
}
