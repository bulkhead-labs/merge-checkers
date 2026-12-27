package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func s187LegacyBody(appID int64, refs []string) map[string]any {
	return map[string]any{
		"name": "merge-checkers", "target": "branch", "enforcement": "active",
		"bypass_actors": []any{},
		"conditions":    map[string]any{"ref_name": map[string]any{"include": refs, "exclude": []string{}}},
		"rules": []any{
			map[string]any{"type": "deletion"},
			map[string]any{"type": "non_fast_forward"},
			map[string]any{"type": "required_status_checks", "parameters": map[string]any{
				"required_status_checks":               []any{map[string]any{"context": "merge-checkers", "integration_id": appID}},
				"strict_required_status_checks_policy": false,
				"do_not_enforce_on_create":             false,
			}},
		},
	}
}

func TestS18712_EnforceLegacyUpgradeLifecycleRepoScope(t *testing.T) {
	t.Run("full upgrade leaves the next run clean and idempotent", func(t *testing.T) {
		env, app, rec, token := s127SetupCLI(t, "team", true)
		body, _ := json.Marshal(s187LegacyBody(app.ID, []string{"~DEFAULT_BRANCH"}))
		status, resp := s129HTTP(t, env, "POST", "/repos/acme/app/rulesets", token, body)
		if status != http.StatusCreated {
			t.Fatalf("seed legacy repo ruleset = %d %s", status, resp)
		}
		var created struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(resp, &created); err != nil || created.ID <= 0 {
			t.Fatalf("seed id: %v %s", err, resp)
		}
		legacyPath := "/repos/acme/app/rulesets/" + strconv.FormatInt(created.ID, 10)

		code, out, errOut := s129Run(t, "--org", "acme", "--ruleset-scope", "repo", "acme/app")
		if code != 1 || errOut != "" {
			t.Fatalf("run 1 = code %d stderr %q stdout %s", code, errOut, out)
		}
		cmds := s129ParseCommands(t, out)
		if len(cmds) != 2 || cmds[0].Method != "POST" || cmds[0].Path != "/repos/acme/app/rulesets" ||
			cmds[1].Method != "PUT" || cmds[1].Path != legacyPath {
			t.Fatalf("run 1 commands = %+v\n%s", cmds, out)
		}
		if !strings.Contains(cmds[0].Body, `"name":"merge-checkers/main"`) ||
			strings.Contains(cmds[1].Body, `"context":"merge-checkers"`) {
			t.Errorf("run 1 bodies wrong: POST=%s PUT=%s", cmds[0].Body, cmds[1].Body)
		}
		if strings.Contains(out, "[MC-E-003]") {
			t.Errorf("run 1 unexpectedly reported MC-E-003:\n%s", out)
		}
		// Apply the printed POST then PUT, as instructed.
		s129Apply(t, env, token, cmds[0])
		s129Apply(t, env, token, cmds[1])
		status, resp = s129HTTP(t, env, "GET", legacyPath, token, nil)
		if status != http.StatusOK || strings.Contains(string(resp), `"context":"merge-checkers"`) {
			t.Fatalf("legacy after upgrade = %d %s", status, resp)
		}

		// Run 2: clean exit 0, no MC-E-003, up to date.
		for run := 2; run <= 3; run++ {
			code, out, errOut = s129Run(t, "--org", "acme", "--ruleset-scope", "repo", "acme/app")
			if code != 0 || errOut != "" {
				t.Fatalf("run %d = code %d stderr %q stdout %s", run, code, errOut, out)
			}
			if cmds := s129ParseCommands(t, out); len(cmds) != 0 {
				t.Errorf("run %d emitted commands: %+v", run, cmds)
			}
			for _, want := range []string{"commands:\n- none", "open findings:\n- none", "up to date"} {
				if !strings.Contains(out, want) {
					t.Errorf("run %d missing %q:\n%s", run, want, out)
				}
			}
			if strings.Contains(out, "[MC-E-003]") || strings.Contains(out, "[MC-D-012]") {
				t.Errorf("run %d reported a false finding:\n%s", run, out)
			}
		}
		s127AssertNoTokenLeak(t, rec, out, errOut)
	})

	t.Run("partial upgrade stays open with an accurate uncovered finding", func(t *testing.T) {
		env, app, rec, token := s127SetupCLI(t, "team", true)
		body, _ := json.Marshal(s187LegacyBody(app.ID, []string{"refs/heads/main", "refs/heads/release/*"}))
		status, resp := s129HTTP(t, env, "POST", "/repos/acme/app/rulesets", token, body)
		if status != http.StatusCreated {
			t.Fatalf("seed partial legacy = %d %s", status, resp)
		}
		code, out, errOut := s129Run(t, "--org", "acme", "--ruleset-scope", "repo", "acme/app")
		if code != 1 || errOut != "" {
			t.Fatalf("partial run 1 = code %d stderr %q stdout %s", code, errOut, out)
		}
		cmds := s129ParseCommands(t, out)
		if len(cmds) != 1 || cmds[0].Method != "POST" || cmds[0].Path != "/repos/acme/app/rulesets" {
			t.Fatalf("partial run 1 commands = %+v, want only per-branch POST\n%s", cmds, out)
		}
		if strings.Contains(out, "gh api --method PUT") {
			t.Errorf("partial run 1 printed a legacy PUT:\n%s", out)
		}
		if !strings.Contains(out, "[MC-E-003]") || !strings.Contains(out, "refs/heads/release/*") {
			t.Errorf("partial run 1 missing accurate MC-E-003:\n%s", out)
		}
		s129Apply(t, env, token, cmds[0])

		code, out, errOut = s129Run(t, "--org", "acme", "--ruleset-scope", "repo", "acme/app")
		if code != 1 || errOut != "" {
			t.Fatalf("partial run 2 = code %d stderr %q stdout %s", code, errOut, out)
		}
		if cmds := s129ParseCommands(t, out); len(cmds) != 0 {
			t.Errorf("partial run 2 emitted commands: %+v", cmds)
		}
		if !strings.Contains(out, "[MC-E-003]") || !strings.Contains(out, "refs/heads/release/*") ||
			strings.Contains(out, "protects:  |") || strings.Contains(out, "protects: \n") {
			t.Errorf("partial run 2 finding is not accurate:\n%s", out)
		}
		s127AssertNoTokenLeak(t, rec, out, errOut)
	})
}
