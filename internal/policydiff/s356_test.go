package policydiff

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func TestS356_19_ChangingTheNumberOfDenies(t *testing.T) {
	with := func(n int) engine.Policy {
		p := clonePolicy(t, basePolicy())
		p.Release.Approvers = []string{"alice", "bob", "carol"}
		p.Release.DeniesRequired = n
		return p
	}
	for name, tc := range map[string]struct {
		from, to int
		want     Effect
	}{
		"raise": {1, 2, EffectLoosening}, "raise from unset": {0, 2, EffectLoosening}, "lower": {3, 2, EffectTightening},
		"lower to unset": {2, 0, EffectTightening}, "unset to 1": {0, 1, EffectNeutral}, "1 to unset": {1, 0, EffectNeutral},
	} {
		changes := compareRelease(with(tc.from), with(tc.to))
		if len(changes) != 1 || changes[0].Path != "release.denies_required" || changes[0].Effect != tc.want {
			t.Errorf("%s: changes = %+v, want one %v change", name, changes, tc.want)
		}
	}
	if changes := compareRelease(with(2), with(2)); len(changes) != 0 {
		t.Errorf("unchanged number gives %+v", changes)
	}
}
