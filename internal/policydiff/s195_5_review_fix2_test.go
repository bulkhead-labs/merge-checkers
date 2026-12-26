package policydiff

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func classPathPolicy(t *testing.T, cp map[engine.ChangeClass][]string) engine.Policy {
	t.Helper()
	p := basePolicy()
	p.ClassPaths = cp
	p.Thresholds = defaultThresholds(1, 1)
	return validPolicy(t, p)
}

// N9: removing a stored path the matcher rejects can drop every PR from
// privileged to ordinary; it must be loosening, not neutral.
func TestS_195_5_InvalidStoredClassPathLoosens(t *testing.T) {
	base := classPathPolicy(t, map[engine.ChangeClass][]string{
		engine.ClassSensitive:  {"src/x."},
		engine.ClassPrivileged: {"src"},
	})
	next := classPathPolicy(t, map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {"src"},
	})
	readme := snapshotForPaths("readme.md")
	if got := changeclass.Classify(base, readme); got != engine.ClassPrivileged {
		t.Fatalf("changeclass for base = %s, want privileged", got)
	}
	if got := changeclass.Classify(next, readme); got != engine.ClassOrdinary {
		t.Fatalf("changeclass for next = %s, want ordinary", got)
	}
	diff := Compare(base, next)
	if diff.Effect != EffectLoosening {
		t.Fatalf("Compare = %s, want loosening; changes=%+v", diff.Effect, diff.Changes)
	}
	if _, ok := findChange(diff, "class_paths", EffectLoosening); !ok {
		t.Fatalf("missing class_paths loosening in %+v", diff.Changes)
	}
}

func TestS_195_5_ParentOfListedPathMatches(t *testing.T) {
	for _, tc := range []struct {
		name   string
		path   string
		prefix string
		want   bool
	}{
		{"listed prefix matches descendant", "a/b", "a", true},
		{"listed prefix matches ancestor", "a", "a/b", true},
		{"equal matches", "a/b", "a/b", true},
		{"sibling segment does not match", "a/bc", "a/b", false},
		{"partial name does not match", "ab", "a", false},
	} {
		if got := matchPathPrefix(tc.path, tc.prefix); got != tc.want {
			t.Errorf("matchPathPrefix(%q, %q) = %t, want %t", tc.path, tc.prefix, got, tc.want)
		}
	}

	base := classPathPolicy(t, map[engine.ChangeClass][]string{
		engine.ClassSensitive: {"a/b"},
	})
	next := classPathPolicy(t, nil)
	if got := effectiveClassPath(base, "a"); got != engine.ClassSensitive {
		t.Fatalf("effectiveClassPath(base, parent) = %s, want sensitive", got)
	}
	parentPR := snapshotForPaths("a")
	if got := changeclass.Classify(base, parentPR); got != engine.ClassSensitive {
		t.Fatalf("changeclass for parent-touching PR = %s, want sensitive", got)
	}
	if got := changeclass.Classify(next, parentPR); got != engine.ClassOrdinary {
		t.Fatalf("changeclass for next parent-touching PR = %s, want ordinary", got)
	}
	diff := Compare(base, next)
	if diff.Effect != EffectLoosening {
		t.Fatalf("parent-touching PR loosens but Compare = %s; changes=%+v", diff.Effect, diff.Changes)
	}
	if _, ok := findChange(diff, "class_paths", EffectLoosening); !ok {
		t.Fatalf("missing class_paths loosening in %+v", diff.Changes)
	}
	reverse := Compare(next, base)
	if reverse.Effect != EffectTightening {
		t.Fatalf("reverse Compare = %s, want tightening; changes=%+v", reverse.Effect, reverse.Changes)
	}
}

// A generic descendant of an intermediate trie node can loosen even when the
// listed prefixes themselves only tighten.
func TestS_195_5_GenericDescendantTransition(t *testing.T) {
	base := classPathPolicy(t, map[engine.ChangeClass][]string{
		engine.ClassSensitive: {"a"},
	})
	next := classPathPolicy(t, map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {"a/b"},
	})
	// A PR touching a/c is sensitive under base and ordinary under next.
	pr := snapshotForPaths("a/c")
	if got := changeclass.Classify(base, pr); got != engine.ClassSensitive {
		t.Fatalf("changeclass base a/c = %s, want sensitive", got)
	}
	if got := changeclass.Classify(next, pr); got != engine.ClassOrdinary {
		t.Fatalf("changeclass next a/c = %s, want ordinary", got)
	}
	diff := Compare(base, next)
	if diff.Effect != EffectLoosening {
		t.Fatalf("Compare = %s, want loosening; changes=%+v", diff.Effect, diff.Changes)
	}
	if _, ok := findChange(diff, "class_paths", EffectLoosening); !ok {
		t.Fatalf("missing class_paths loosening in %+v", diff.Changes)
	}
}

func deepClassPath(first string, segments int) string {
	if segments <= 1 {
		return first
	}
	return first + "/" + strings.Repeat("s/", segments-2) + "s"
}

func measureCompare(t *testing.T, base, next engine.Policy, maxAlloc uint64, maxTime time.Duration) Diff {
	t.Helper()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	diff := Compare(base, next)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("Compare: %v, TotalAlloc %d bytes, %d changes", elapsed, alloc, len(diff.Changes))
	if elapsed > maxTime {
		t.Fatalf("Compare took %v, want <= %v", elapsed, maxTime)
	}
	if alloc > maxAlloc {
		t.Fatalf("Compare allocated %d bytes, want <= %d", alloc, maxAlloc)
	}
	return diff
}

// B5: deep and many class paths must stay linear in input bytes.
func TestS_195_5_DeepAndManyClassPathsBounded(t *testing.T) {
	t.Run("one very deep path", func(t *testing.T) {
		path := deepClassPath("p", 8000)
		if len(path) > 64*1024 {
			t.Fatalf("test path exceeds 64 KiB: %d", len(path))
		}
		base := classPathPolicy(t, map[engine.ChangeClass][]string{
			engine.ClassSensitive: {path},
		})
		next := classPathPolicy(t, map[engine.ChangeClass][]string{
			engine.ClassPrivileged: {path},
		})
		diff := measureCompare(t, base, next, 24<<20, 5*time.Second)
		if len(diff.Changes) == 0 {
			t.Fatal("deep path move produced no changes")
		}
	})

	t.Run("many deep paths", func(t *testing.T) {
		var sens, priv []string
		for i := 0; i < 16; i++ {
			path := deepClassPath(fmt.Sprintf("p%02d", i), 400)
			if i < 8 {
				sens = append(sens, path)
			} else {
				priv = append(priv, path)
			}
		}
		base := classPathPolicy(t, map[engine.ChangeClass][]string{
			engine.ClassSensitive: sens,
		})
		next := classPathPolicy(t, map[engine.ChangeClass][]string{
			engine.ClassSensitive:  sens,
			engine.ClassPrivileged: priv,
		})
		diff := measureCompare(t, base, next, 16<<20, 5*time.Second)
		if diff.Effect != EffectTightening {
			t.Fatalf("adding privileged deep paths = %s, want tightening; changes=%+v", diff.Effect, diff.Changes)
		}
	})

	t.Run("256 paths", func(t *testing.T) {
		var sens, priv []string
		for i := 0; i < 256; i++ {
			path := deepClassPath(fmt.Sprintf("p%03d", i), 8)
			sens = append(sens, path)
			priv = append(priv, path)
		}
		base := classPathPolicy(t, map[engine.ChangeClass][]string{
			engine.ClassSensitive: sens,
		})
		next := classPathPolicy(t, map[engine.ChangeClass][]string{
			engine.ClassPrivileged: priv,
		})
		diff := measureCompare(t, base, next, 8<<20, 5*time.Second)
		if diff.Effect != EffectTightening {
			t.Fatalf("moving 256 paths to privileged = %s, want tightening; changes=%+v", diff.Effect, diff.Changes)
		}
	})
}
