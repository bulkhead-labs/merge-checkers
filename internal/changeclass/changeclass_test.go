package changeclass

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func testPolicy() engine.Policy {
	p := engine.DefaultPolicy([]engine.Check{{ID: "review", Mode: engine.ModeRequired}})
	p.Release.Approvers = []string{"alice"}
	p.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassSensitive:  {"auth", "payments"},
		engine.ClassPrivileged: {".github/workflows", "deploy"},
	}
	return p
}

func snap(entries ...facts.SnapshotEntry) facts.PRSnapshot {
	return facts.PRSnapshot{
		Repo:       "app",
		PR:         1,
		Head:       "0123456789abcdef0123456789abcdef01234567",
		Base:       "fedcba9876543210fedcba9876543210fedcba98",
		Entries:    entries,
		Links:      []facts.SnapshotLink{},
		Complete:   true,
		Initiators: []int64{101},
	}
}

func TestS_14_2_ChangeClassRules(t *testing.T) {
	p := testPolicy()
	cases := []struct {
		name string
		p    engine.Policy
		s    facts.PRSnapshot
		want engine.ChangeClass
	}{
		{"ordinary", p, snap(facts.SnapshotEntry{Status: "modified", Path: "docs/readme.md"}), engine.ClassOrdinary},
		{"privileged new path", p, snap(facts.SnapshotEntry{Status: "modified", Path: ".github/workflows/ci.yml"}), engine.ClassPrivileged},
		{"privileged old path of rename", p, snap(facts.SnapshotEntry{Status: "renamed", Path: "docs/ci.yml", PreviousPath: "deploy/prod.yaml"}), engine.ClassPrivileged},
		{"sensitive new path", p, snap(facts.SnapshotEntry{Status: "modified", Path: "auth/login.go"}), engine.ClassSensitive},
		{"sensitive old path", p, snap(facts.SnapshotEntry{Status: "removed", Path: "payments/charge.go"}), engine.ClassSensitive},
		{"privileged beats sensitive", p, snap(
			facts.SnapshotEntry{Status: "modified", Path: "auth/login.go"},
			facts.SnapshotEntry{Status: "added", Path: "deploy/prod.yaml"},
		), engine.ClassPrivileged},
		{"percent encoded privileged", p, snap(facts.SnapshotEntry{Status: "modified", Path: ".github/%77orkflows/ci.yml"}), engine.ClassPrivileged},
		{"incomplete is privileged", p, facts.PRSnapshot{Repo: "app", PR: 1, Complete: false}, engine.ClassPrivileged},
		{"irregular path errors fail closed to privileged", p, snap(facts.SnapshotEntry{Status: "modified", Path: "auth/../README.md"}), engine.ClassPrivileged},
		{"irregular in privileged still privileged", p, snap(facts.SnapshotEntry{Status: "modified", Path: ".github/workflows/../evil"}), engine.ClassPrivileged},
		{"no class paths ordinary", func() engine.Policy { q := p; q.ClassPaths = nil; return q }(), snap(facts.SnapshotEntry{Status: "modified", Path: ".github/workflows/ci.yml"}), engine.ClassOrdinary},
		{"invalid privileged prefix is privileged", func() engine.Policy {
			q := p
			q.ClassPaths = map[engine.ChangeClass][]string{engine.ClassPrivileged: {"/absolute"}}
			return q
		}(), snap(facts.SnapshotEntry{Status: "modified", Path: "docs/readme.md"}), engine.ClassPrivileged},
		{"invalid sensitive prefix is privileged", func() engine.Policy {
			q := p
			q.ClassPaths = map[engine.ChangeClass][]string{engine.ClassSensitive: {"a//b"}}
			return q
		}(), snap(facts.SnapshotEntry{Status: "modified", Path: "docs/readme.md"}), engine.ClassPrivileged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Classify(tc.p, tc.s); got != tc.want {
				t.Errorf("Classify = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestS_14_2_ChangeClassFollowsSymlinks(t *testing.T) {
	p := testPolicy()
	// A symlink under a privileged path protects its target outside the tree.
	s := snap(facts.SnapshotEntry{Status: "modified", Path: "scripts/x.yml"})
	s.Links = []facts.SnapshotLink{{
		Side:   "head",
		Path:   ".github/workflows/x.yml",
		Target: "../../scripts/x.yml",
	}}
	if got := Classify(p, s); got != engine.ClassPrivileged {
		t.Errorf("Classify through symlink under privileged path = %s, want privileged", got)
	}
	// A symlink under a sensitive path protects its target as sensitive.
	s = snap(facts.SnapshotEntry{Status: "modified", Path: "scripts/auth.go"})
	s.Links = []facts.SnapshotLink{{
		Side:   "head",
		Path:   "auth/link.go",
		Target: "../scripts/auth.go",
	}}
	if got := Classify(p, s); got != engine.ClassSensitive {
		t.Errorf("Classify through symlink under sensitive path = %s, want sensitive", got)
	}
}
