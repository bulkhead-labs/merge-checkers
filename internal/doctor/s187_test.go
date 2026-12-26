package doctor_test

import (
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
)

func TestS18710_DoctorReportsOldPlainCheckAndMultiBranchRuleset(t *testing.T) {
	t.Run("old plain merge-checkers still required", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		body := map[string]any{
			"name": "merge-checkers", "target": "branch", "enforcement": "active",
			"bypass_actors": []any{},
			"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"refs/heads/main"}}},
			"rules": []any{
				map[string]any{"type": "deletion"},
				map[string]any{"type": "non_fast_forward"},
				map[string]any{"type": "required_status_checks", "parameters": map[string]any{
					"required_status_checks":               []any{map[string]any{"context": "merge-checkers", "integration_id": e.app.ID}},
					"strict_required_status_checks_policy": false,
				}},
			},
		}
		e.createRepoRuleset(t, body)
		rep, _, _ := runDoc(t, e.client, e.tokens, e.repo, []string{"main"}, e.app.ID)
		if f := reportFinding(t, rep, "MC-D-013"); f.Status != doctor.StatusFinding || !strings.Contains(f.Evidence, "legacy plain") {
			t.Errorf("MC-D-013 = %+v, want finding for old plain check", f)
		}
		if f := reportFinding(t, rep, "MC-D-002"); f.Status != doctor.StatusFinding || !strings.Contains(f.Evidence, "merge-checkers/main") {
			t.Errorf("MC-D-002 = %+v, want finding for missing merge-checkers/main", f)
		}
		if f := reportFinding(t, rep, "MC-D-014"); f.Status != doctor.StatusOK {
			t.Errorf("MC-D-014 = %+v, want ok for exact single-branch plain ruleset", f)
		}
	})

	t.Run("ruleset covering multiple branches requiring one branch check", func(t *testing.T) {
		e := newDoctorTestEnv(t, "team", true)
		// dev and main both exist.
		e.env.Push(t, "alice", "acme", "app", "dev", map[string]any{"dev.txt": "dev\n"}, "dev")
		body := map[string]any{
			"name": "release-gate", "target": "branch", "enforcement": "active",
			"bypass_actors": []any{},
			"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"refs/heads/*"}}},
			"rules": []any{
				map[string]any{"type": "deletion"},
				map[string]any{"type": "non_fast_forward"},
				map[string]any{"type": "required_status_checks", "parameters": map[string]any{
					"required_status_checks":               []any{map[string]any{"context": "merge-checkers/main", "integration_id": e.app.ID}},
					"strict_required_status_checks_policy": false,
				}},
			},
		}
		e.createRepoRuleset(t, body)
		rep, _, _ := runDoc(t, e.client, e.tokens, e.repo, []string{"main", "dev"}, e.app.ID)
		saw := 0
		for _, f := range rep.Findings {
			if f.ID == "MC-D-014" && f.Status == doctor.StatusFinding {
				saw++
				if !strings.Contains(f.Evidence, "release-gate") || !strings.Contains(f.Evidence, "merge-checkers/main") {
					t.Errorf("MC-D-014 evidence = %q", f.Evidence)
				}
			}
		}
		if saw != 2 {
			t.Errorf("MC-D-014 findings = %d, want 2 (main and dev): %+v", saw, rep.Findings)
		}
		// dev's own check is missing and reported.
		var sawDevMissing bool
		for _, f := range rep.Findings {
			if f.ID == "MC-D-002" && f.Target == "acme/app@dev" && f.Status == doctor.StatusFinding && strings.Contains(f.Evidence, "merge-checkers/dev") {
				sawDevMissing = true
			}
		}
		if !sawDevMissing {
			t.Errorf("MC-D-002 missing for dev: %+v", rep.Findings)
		}
	})
}
