package policydiff

import (
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func newRand(seed uint64) *rand.Rand {
	return rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
}

func randChecks(r *rand.Rand, ids []string) []engine.Check {
	checks := make([]engine.Check, 0, len(ids))
	required := 0
	for _, id := range ids {
		mode := engine.ModeRequired
		if r.IntN(10) < 4 {
			mode = engine.ModeAdvisory
		}
		if mode == engine.ModeRequired {
			required++
		}
		c := engine.Check{ID: id, Mode: mode, Weight: 1 + r.IntN(4)}
		if r.IntN(4) == 0 {
			c.ClassWeights = map[engine.ChangeClass]int{}
			for _, class := range changeClasses() {
				if r.IntN(3) == 0 {
					c.ClassWeights[class] = 1 + r.IntN(4)
				}
			}
			if len(c.ClassWeights) == 0 {
				c.ClassWeights = nil
			}
		}
		checks = append(checks, c)
	}
	if required == 0 && len(checks) > 0 {
		checks[r.IntN(len(checks))].Mode = engine.ModeRequired
	}
	return checks
}

func randThresholds(r *rand.Rand, p engine.Policy) map[engine.ChangeClass]engine.Thresholds {
	out := map[engine.ChangeClass]engine.Thresholds{}
	for _, class := range changeClasses() {
		total := 0
		for _, c := range p.Checks {
			if c.Mode == engine.ModeRequired {
				total += engine.EffectiveWeight(c, class)
			}
		}
		if total == 0 {
			out[class] = engine.Thresholds{Hold: 1, Pass: 1}
			continue
		}
		out[class] = engine.Thresholds{
			Hold: 1 + r.IntN(total),
			Pass: 1 + r.IntN(total),
		}
	}
	return out
}

func randWeightPolicy(r *rand.Rand, base *engine.Policy) engine.Policy {
	pool := []string{"a", "b", "c", "d", "e"}
	var ids []string
	if base != nil {
		for _, c := range base.Checks {
			ids = append(ids, c.ID)
		}
	} else {
		for _, id := range pool {
			if r.IntN(2) == 0 {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			ids = append(ids, pool[r.IntN(len(pool))])
		}
	}
	checks := randChecks(r, ids)
	if base != nil {
		// Preserve modes so this branch focuses on weights and thresholds.
		for i := range checks {
			checks[i].Mode = base.Checks[i].Mode
		}
		required := 0
		for _, c := range checks {
			if c.Mode == engine.ModeRequired {
				required++
			}
		}
		if required == 0 {
			checks[0].Mode = engine.ModeRequired
		}
	}
	p := basePolicy()
	p.Checks = checks
	p.Models = nil
	p.Thresholds = randThresholds(r, p)
	if err := engine.ValidatePolicy(p); err != nil {
		panic("test generator produced invalid policy: " + err.Error())
	}
	return p
}

func randomVerdictKinds(r *rand.Rand, ids []string) map[string]engine.VerdictKind {
	kinds := map[string]engine.VerdictKind{}
	options := []engine.VerdictKind{engine.VerdictPass, engine.VerdictDeny, engine.VerdictGrey, engine.VerdictError}
	for _, id := range ids {
		kinds[id] = options[r.IntN(len(options))]
	}
	return kinds
}

func policyPassesWithKinds(p engine.Policy, kinds map[string]engine.VerdictKind) bool {
	s := subjectForClass(p, engine.ClassOrdinary)
	vs := verdictsForClass(p, engine.ClassOrdinary, kinds)
	return engine.Decide(p, vs, nil, s).Passes()
}

// S_195_2 checks the weights/thresholds/modes classifier against the real
// engine.Decide: whenever a verdict assignment passes under next but not under
// base, Compare must label the change loosening. Over-flagging the other way
// is allowed and documented.
func TestS_195_2_RandomWeightsAgainstDecide(t *testing.T) {
	r := newRand(195_2_1)
	pool := []string{"a", "b", "c", "d", "e"}
	iterations, worlds := 1200, 6
	checked, loosened := 0, 0
	for iter := 0; iter < iterations; iter++ {
		base := randWeightPolicy(r, nil)
		var next engine.Policy
		if r.IntN(2) == 0 {
			next = randWeightPolicy(r, &base)
		} else {
			next = randWeightPolicy(r, nil)
		}
		idsSet := map[string]bool{}
		for _, c := range base.Checks {
			idsSet[c.ID] = true
		}
		for _, c := range next.Checks {
			idsSet[c.ID] = true
		}
		ids := make([]string, 0, len(idsSet))
		for _, id := range pool {
			if idsSet[id] {
				ids = append(ids, id)
			}
		}
		diff := Compare(base, next)
		checked++
		for w := 0; w < worlds; w++ {
			kinds := randomVerdictKinds(r, ids)
			oldPass := policyPassesWithKinds(base, kinds)
			newPass := policyPassesWithKinds(next, kinds)
			if newPass && !oldPass {
				loosened++
				if diff.Effect != EffectLoosening {
					t.Fatalf("iteration %d: engine.Decide passes under next but not base, Compare = %s; base=%+v next=%+v kinds=%v diff=%+v",
						iter, diff.Effect, base, next, kinds, diff.Changes)
				}
			}
		}
	}
	if checked != iterations {
		t.Fatalf("ran %d pairs, want %d", checked, iterations)
	}
	t.Logf("checked %d policy pairs, %d missed-loosening opportunities caught; over-flagging allowed", checked, loosened)
}

func randSignerPolicy(r *rand.Rand, universe []string) engine.Policy {
	p := basePolicy()
	p.Checks = []engine.Check{{ID: "review", Mode: engine.ModeRequired, Weight: 1}}
	p.Thresholds = defaultThresholds(1, 1)
	p.Models = nil
	p.Release = engine.ReleaseRule{}
	approvers := []string{}
	for _, person := range universe {
		if r.IntN(2) == 0 {
			approvers = append(approvers, person)
		}
	}
	if len(approvers) == 0 {
		approvers = append(approvers, universe[r.IntN(len(universe))])
	}
	p.Release.Approvers = approvers
	p.Release.Required = 1 + r.IntN(len(approvers))
	if err := engine.ValidatePolicy(p); err != nil {
		panic("test generator produced invalid signer policy: " + err.Error())
	}
	return p
}

// S_195_2 checks signer set changes (release approvers and required) against
// engine.Decide releases.
func TestS_195_2_RandomSignerSetsAgainstDecide(t *testing.T) {
	r := newRand(195_2_2)
	universe := []string{"alice", "bob", "carol", "dave"}
	githubIDs := map[string]int64{}
	for i, person := range universe {
		githubIDs[person] = int64(100 + i)
	}
	subsets := make([][]string, 0, 1<<len(universe))
	for mask := 0; mask < 1<<len(universe); mask++ {
		var people []string
		for i, person := range universe {
			if mask&(1<<i) != 0 {
				people = append(people, person)
			}
		}
		subsets = append(subsets, people)
	}

	iterations := 250
	for iter := 0; iter < iterations; iter++ {
		base := randSignerPolicy(r, universe)
		next := randSignerPolicy(r, universe)
		existsLoosen, existsTighten := false, false
		for _, good := range subsets {
			oldPass := passRelease(base, good, githubIDs)
			newPass := passRelease(next, good, githubIDs)
			if newPass && !oldPass {
				existsLoosen = true
			}
			if oldPass && !newPass {
				existsTighten = true
			}
		}
		diff := Compare(base, next)
		switch {
		case existsLoosen:
			if diff.Effect != EffectLoosening {
				t.Fatalf("iteration %d: release passes under next but not base, Compare = %s; base=%+v next=%+v changes=%+v",
					iter, diff.Effect, base.Release, next.Release, diff.Changes)
			}
		case existsTighten:
			if diff.Effect != EffectTightening {
				t.Fatalf("iteration %d: release only tightens, Compare = %s; base=%+v next=%+v changes=%+v",
					iter, diff.Effect, base.Release, next.Release, diff.Changes)
			}
		default:
			if diff.Effect != EffectNeutral {
				t.Fatalf("iteration %d: release outcomes equal, Compare = %s; base=%+v next=%+v changes=%+v",
					iter, diff.Effect, base.Release, next.Release, diff.Changes)
			}
		}
	}
}

var classPrefixPool = []string{"a", "a/b", "c", "d/e", "f"}

func randClassPaths(r *rand.Rand) map[engine.ChangeClass][]string {
	out := map[engine.ChangeClass][]string{}
	for _, prefix := range classPrefixPool {
		switch r.IntN(3) {
		case 1:
			out[engine.ClassSensitive] = append(out[engine.ClassSensitive], prefix)
		case 2:
			out[engine.ClassPrivileged] = append(out[engine.ClassPrivileged], prefix)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func randClassPolicy(r *rand.Rand) engine.Policy {
	p := basePolicy()
	checks := make([]engine.Check, 0, 2)
	for _, id := range []string{"a", "b"} {
		c := engine.Check{ID: id, Mode: engine.ModeRequired, Weight: 1 + r.IntN(3)}
		if r.IntN(2) == 0 {
			c.ClassWeights = map[engine.ChangeClass]int{}
			for _, class := range changeClasses() {
				if r.IntN(2) == 0 {
					c.ClassWeights[class] = 1 + r.IntN(3)
				}
			}
			if len(c.ClassWeights) == 0 {
				c.ClassWeights = nil
			}
		}
		checks = append(checks, c)
	}
	p.Checks = checks
	p.Models = nil
	p.Thresholds = randThresholds(r, p)
	p.ClassPaths = randClassPaths(r)
	if err := engine.ValidatePolicy(p); err != nil {
		panic("test generator produced invalid class policy: " + err.Error())
	}
	return p
}

func snapshotForPath(path string) facts.PRSnapshot {
	return facts.PRSnapshot{
		Repo: "app", PR: 1, Complete: true, Initiators: []int64{},
		Entries: []facts.SnapshotEntry{{Status: "modified", Path: path}},
	}
}

func randomTargetPath(r *rand.Rand) string {
	prefix := classPrefixPool[r.IntN(len(classPrefixPool))]
	if r.IntN(2) == 0 {
		return prefix
	}
	return prefix + "/file.txt"
}

// S_195_2 checks class path moves against changeclass.Classify plus
// engine.Decide: when a path's effective class changes and a verdict set
// passes under the new class/policy but not the old, Compare must loosen.
func TestS_195_2_RandomClassPathsAgainstDecide(t *testing.T) {
	r := newRand(195_2_3)
	verdictOptions := []engine.VerdictKind{engine.VerdictPass, engine.VerdictDeny, engine.VerdictGrey, engine.VerdictError}
	var combos []map[string]engine.VerdictKind
	for _, ka := range verdictOptions {
		for _, kb := range verdictOptions {
			combos = append(combos, map[string]engine.VerdictKind{"a": ka, "b": kb})
		}
	}
	iterations := 300
	caught := 0
	for iter := 0; iter < iterations; iter++ {
		base := randClassPolicy(r)
		next := randClassPolicy(r)
		path := randomTargetPath(r)
		c0 := changeclass.Classify(base, snapshotForPath(path))
		c1 := changeclass.Classify(next, snapshotForPath(path))
		existsLoosen, existsTighten := false, false
		for _, kinds := range combos {
			oldPass := engine.Decide(base, verdictsForClass(base, c0, kinds), nil, subjectForClass(base, c0)).Passes()
			newPass := engine.Decide(next, verdictsForClass(next, c1, kinds), nil, subjectForClass(next, c1)).Passes()
			if newPass && !oldPass {
				existsLoosen = true
			}
			if oldPass && !newPass {
				existsTighten = true
			}
		}
		diff := Compare(base, next)
		if existsLoosen {
			caught++
			if diff.Effect != EffectLoosening {
				t.Fatalf("iteration %d path %q class %s->%s: Decide passes under next but not base, Compare = %s; base=%+v next=%+v changes=%+v",
					iter, path, c0, c1, diff.Effect, base, next, diff.Changes)
			}
		} else if existsTighten && diff.Effect == EffectNeutral {
			t.Fatalf("iteration %d path %q class %s->%s: only tightening outcome changes but Compare = neutral; changes=%+v",
				iter, path, c0, c1, diff.Changes)
		}
	}
	t.Logf("checked %d class path pairs, %d looseness cases", iterations, caught)
}

func ExampleCompare() {
	base := engine.DefaultPolicy([]engine.Check{{ID: "review", Mode: engine.ModeRequired}})
	base.Release.Approvers = []string{"alice"}
	base.Repos = []string{"acme/app"}
	next := base
	next.Release.AllowInitiators = true
	diff := Compare(base, next)
	fmt.Println(diff.Effect, diff.Changes[0].Path, diff.Changes[0].Effect)
	// Output: loosening release.allow_initiators loosening
}
