package policydiff

import (
	"sort"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// tri is the result of a conservative pass-set comparison: true means a set of
// verdicts can pass the compared policy but not the other; unknown means the
// fractional bound cannot decide, and callers treat unknown as loosening.
type tri uint8

const (
	triFalse tri = iota
	triTrue
	triUnknown
)

type weightItem struct {
	id   string
	wOld int64
	wNew int64
}

// classOutcome computes whether moving from policy base@c0 to next@c1 can add a
// passing verdict set (loosening), remove one (tightening), or neither.
//
// For weights and thresholds it compares the sets of verdict outcomes that can
// pass, not the fields one by one. For a class with old weights w0 (0 when a
// check is not required), new weights w1 (0 when not required), thresholds H/P
// and totals T, let K(c) be the most old weight that fits in c of new weight.
// The new policy lets a verdict set pass that the old one did not when:
//
//   - a base check was removed;
//   - K(min(H1-1, T1-P1)) >= H0 (old denials no longer hold); or
//   - K(T1-P1) > T0-P0 (fewer old approvals are enough).
//
// K is bounded by a fractional-knapsack upper bound in O(n log n) integer
// arithmetic; the upper bound only makes the classifier flag more changes as
// loosening, never miss one.
func classOutcome(base engine.Policy, c0 engine.ChangeClass, next engine.Policy, c1 engine.ChangeClass) Effect {
	removed := anyCheckMissing(base, next)
	if l := looserThan(base, c0, next, c1, removed); l != triFalse {
		return EffectLoosening
	}
	if l := looserThan(next, c1, base, c0, anyCheckMissing(next, base)); l != triFalse {
		// Unknown in this direction is still treated as loosening below;
		// only a definite extra passing set is a tightening.
		if l == triUnknown {
			return EffectLoosening
		}
		return EffectTightening
	}
	return EffectNeutral
}

// looserThan returns whether some verdict set passes under bClass in next but
// not under aClass in base. next/base are the two policies; aClass belongs to
// base and bClass to next.
func looserThan(base engine.Policy, baseClass engine.ChangeClass, next engine.Policy, nextClass engine.ChangeClass, removed bool) tri {
	if removed {
		return triTrue
	}
	wOld := make(map[string]int64)
	wNew := make(map[string]int64)
	ids := make(map[string]bool)
	for _, c := range base.Checks {
		ids[c.ID] = true
		if c.Mode == engine.ModeRequired {
			wOld[c.ID] = int64(engine.EffectiveWeight(c, baseClass))
		}
	}
	for _, c := range next.Checks {
		ids[c.ID] = true
		if c.Mode == engine.ModeRequired {
			wNew[c.ID] = int64(engine.EffectiveWeight(c, nextClass))
		}
	}
	allIDs := make([]string, 0, len(ids))
	for id := range ids {
		allIDs = append(allIDs, id)
	}
	sort.Strings(allIDs)

	var items []weightItem
	var freeOld, totalOld, totalNew int64
	for _, id := range allIDs {
		w0, w1 := wOld[id], wNew[id]
		totalOld += w0
		totalNew += w1
		if w1 == 0 {
			freeOld += w0
			continue
		}
		if w0 > 0 {
			items = append(items, weightItem{id: id, wOld: w0, wNew: w1})
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		// Descending wOld/wNew ratio, exact cross multiplication; tie by id.
		left := items[i].wOld * items[j].wNew
		right := items[j].wOld * items[i].wNew
		if left != right {
			return left > right
		}
		return items[i].id < items[j].id
	})

	thOld, okOld := base.Thresholds[baseClass]
	thNew, okNew := next.Thresholds[nextClass]
	if !okOld || !okNew {
		// An invalid policy with missing thresholds cannot be compared
		// safely; fail towards loosening.
		return triUnknown
	}
	holdOld, passOld := int64(thOld.Hold), int64(thOld.Pass)
	holdNew, passNew := int64(thNew.Hold), int64(thNew.Pass)
	capHold := holdNew - 1
	if capHold < 0 {
		capHold = 0
	}
	slackNew := totalNew - passNew
	if slackNew < 0 {
		slackNew = 0
	}
	capDeny := holdNew - 1
	if slackNew < capDeny {
		capDeny = slackNew
	}
	if capDeny < 0 {
		capDeny = 0
	}

	// Condition 1: K(min(H1-1, T1-P1)) >= H0.
	k1Low, k1Up := knapsackBounds(items, freeOld, capDeny)
	cond1Low := k1Low >= holdOld
	cond1Up := k1Up >= holdOld

	// Condition 2: K(T1-P1) > T0-P0.
	k2Low, k2Up := knapsackBounds(items, freeOld, slackNew)
	thresholdOld := totalOld - passOld
	cond2Low := k2Low > thresholdOld
	cond2Up := k2Up > thresholdOld

	if cond1Low || cond2Low {
		return triTrue
	}
	if !cond1Up && !cond2Up {
		return triFalse
	}
	return triUnknown
}

// knapsackBounds returns a feasible lower bound and a fractional-knapsack upper
// bound on the most old weight that fits in capacity of new weight. Items with
// zero new weight are already folded into freeOld.
func knapsackBounds(items []weightItem, freeOld, capacity int64) (low, high int64) {
	if capacity <= 0 {
		return freeOld, freeOld
	}
	rem := capacity
	var full int64
	for _, it := range items {
		if rem <= 0 {
			break
		}
		if it.wNew <= rem {
			full += it.wOld
			rem -= it.wNew
			continue
		}
		// Fractional remainder; ceil keeps the bound an upper bound, rounding
		// towards loosening.
		extra := (it.wOld*rem + it.wNew - 1) / it.wNew
		return freeOld + full, freeOld + full + extra
	}
	return freeOld + full, freeOld + full
}

func anyCheckMissing(a, b engine.Policy) bool {
	inB := make(map[string]bool, len(b.Checks))
	for _, c := range b.Checks {
		inB[c.ID] = true
	}
	for _, c := range a.Checks {
		if !inB[c.ID] {
			return true
		}
	}
	return false
}
