package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestS_160_1_MainDoctorCLIAgentFormat(t *testing.T) {
	env, app, rec, token := s127SetupCLI(t, "team", true)
	s127CreateRepoRuleset(t, env, token, app.ID, true, []any{})

	runDoctorCLI := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}

	t.Run("healthy agent report exit 0 deterministic and markdown/json unchanged", func(t *testing.T) {
		code, agentOut, errOut := runDoctorCLI("doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main", "--format", "agent")
		if code != 0 || errOut != "" {
			t.Fatalf("agent doctor = code %d stderr %q stdout %s", code, errOut, agentOut)
		}
		for _, want := range []string{
			"Merge Checkers doctor report for agents (read-only mc-doctor-report-v1)",
			"Act only on findings with person_only: false, using the fix shown for that finding.",
			"Do not act on findings with person_only: true (for example bypass lists and the org's plan); hand those to a person.",
			"Never claim a fix without re-running mc doctor.",
			"Never use secrets or tokens.",
			"Summary: 8 ok, 0 finding, 0 unknown",
			"id: MC-D-001\ntarget: acme/app@main\nstatus: ok\nseverity: high\nperson_only: false\n",
			"id: MC-D-010\ntarget: acme/app\nstatus: ok\nseverity: high\nperson_only: false\n",
		} {
			if !strings.Contains(agentOut, want) {
				t.Errorf("agent report missing %q:\n%s", want, agentOut)
			}
		}
		if strings.Contains(agentOut, "<") || strings.Contains(agentOut, ">") || strings.Contains(agentOut, "](") {
			t.Errorf("agent report contains raw markup:\n%s", agentOut)
		}

		// Deterministic bytes for identical input.
		code2, agentOut2, errOut2 := runDoctorCLI("doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main", "--format", "agent")
		if code2 != 0 || errOut2 != "" || agentOut2 != agentOut {
			t.Errorf("agent report differs across runs: code=%d stderr=%q\n%s\n%s", code2, errOut2, agentOut, agentOut2)
		}

		// Markdown default and explicit Markdown are unchanged.
		code, mdDefault, errOut := runDoctorCLI("doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main")
		if code != 0 || errOut != "" {
			t.Fatalf("default markdown = code %d stderr %q", code, errOut)
		}
		code, mdExplicit, errOut := runDoctorCLI("doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main", "--format", "markdown")
		if code != 0 || errOut != "" || mdExplicit != mdDefault {
			t.Errorf("explicit markdown differs from default: code=%d stderr=%q\n%s\n%s", code, errOut, mdDefault, mdExplicit)
		}
		if !strings.HasPrefix(mdDefault, "# Merge Checkers doctor report") || !strings.Contains(mdDefault, "## MC-D-001 acme/app@main — ok") {
			t.Errorf("markdown report changed:\n%s", mdDefault)
		}
		if strings.Contains(mdDefault, "read-only mc-doctor-report-v1") {
			t.Errorf("markdown gained agent preamble:\n%s", mdDefault)
		}

		// JSON is unchanged.
		code, jsonOut, errOut := runDoctorCLI("doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main", "--format", "json")
		if code != 0 || errOut != "" {
			t.Fatalf("json doctor = code %d stderr %q", code, errOut)
		}
		var rep struct {
			Schema   string `json:"schema"`
			Findings []struct {
				ID         string `json:"id"`
				Status     string `json:"status"`
				PersonOnly bool   `json:"person_only"`
			} `json:"findings"`
		}
		if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
			t.Fatalf("json doctor output: %v\n%s", err, jsonOut)
		}
		if rep.Schema != "mc-doctor-report-v1" || len(rep.Findings) != 8 {
			t.Errorf("json report = %+v", rep)
		}
		if strings.Contains(jsonOut, "read-only mc-doctor-report-v1") {
			t.Errorf("json gained agent preamble:\n%s", jsonOut)
		}
		if agentOut == mdDefault || agentOut == jsonOut || mdDefault == jsonOut {
			t.Error("agent, markdown and json formats should be distinct")
		}
		s127AssertNoTokenLeak(t, rec, agentOut, agentOut2, mdDefault, mdExplicit, jsonOut, errOut)
	})

	t.Run("findings distinguish fixable and person-only with exit 1", func(t *testing.T) {
		// Unpinned required check (fixable) plus a bypass actor (person-only).
		s127UpdateRepoRuleset(t, env, token, app.ID, 1, false, []any{map[string]any{"actor_type": "OrganizationAdmin", "bypass_mode": "always"}})
		code, out, errOut := runDoctorCLI("doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main", "--format", "agent")
		if code != 1 || errOut != "" {
			t.Fatalf("finding agent doctor = code %d stderr %q stdout %s", code, errOut, out)
		}
		if !strings.Contains(out, "Summary: 6 ok, 2 finding, 0 unknown") {
			t.Errorf("agent summary = %s", out)
		}
		for _, want := range []string{
			"id: MC-D-003\ntarget: acme/app@main\nstatus: finding\nseverity: high\nperson_only: false\n",
			"fix: run mc enforce to generate the ruleset command pinned to the App integration id",
			"id: MC-D-004\ntarget: acme/app@main\nstatus: finding\nseverity: high\nperson_only: true\n",
			"fix: remove bypass actors and admin bypass in GitHub (person-only; agents never change bypass lists)",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("agent finding report missing %q:\n%s", want, out)
			}
		}
		s127AssertNoTokenLeak(t, rec, out, errOut)

		// Free private repo: MC-D-011 is person-only, still exit 1.
		if err := env.Fake.SetOrgPlan("acme", "free"); err != nil {
			t.Fatal(err)
		}
		code, out, errOut = runDoctorCLI("doctor", "--org", "acme", "--repo", "acme/app", "--branch", "main", "--format", "agent")
		if code != 1 || errOut != "" {
			t.Fatalf("free agent doctor = code %d stderr %q stdout %s", code, errOut, out)
		}
		if !strings.Contains(out, "id: MC-D-011\ntarget: acme/app\nstatus: finding\nseverity: high\nperson_only: true\n") ||
			!strings.Contains(out, "Upgrade to Team") {
			t.Errorf("free private agent report missing person-only MC-D-011:\n%s", out)
		}
		s127AssertNoTokenLeak(t, rec, out, errOut)
		if err := env.Fake.SetOrgPlan("acme", "team"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("unknown findings are shown with exit 1", func(t *testing.T) {
		code, out, errOut := runDoctorCLI("doctor", "--org", "acme", "--format", "agent")
		if code != 1 || errOut != "" {
			t.Fatalf("org-only agent doctor = code %d stderr %q stdout %s", code, errOut, out)
		}
		for _, want := range []string{
			"Merge Checkers doctor report for agents (read-only mc-doctor-report-v1)",
			"Summary: 0 ok, 0 finding, 1 unknown",
			"id: MC-D-012\ntarget: acme\nstatus: unknown\nseverity: low\nperson_only: false\n",
			"fix: pass --repo OWNER/REPO for the repository to diagnose",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("unknown agent report missing %q:\n%s", want, out)
			}
		}
		s127AssertNoTokenLeak(t, rec, out, errOut)
	})

	t.Run("usage and runtime exit codes unchanged", func(t *testing.T) {
		usageCases := [][]string{
			{"doctor", "--org", "acme", "--repo", "acme/app", "--format", "xml"},
			{"doctor", "--org", "acme", "--repo", "acme/app", "--format", "agent", "--format", "json"},
			{"doctor", "--org", "acme", "--repo", "acme/app", "--format", "agent", "--bogus"},
			{"doctor", "--repo", "acme/app", "--format", "agent"},
			{"doctor", "--org", "../bad", "--format", "agent"},
			{"doctor", "--org", "acme", "--format", "agent", "extra"},
		}
		for _, args := range usageCases {
			code, out, errOut := runDoctorCLI(args...)
			if code != 2 || out != "" || errOut == "" {
				t.Errorf("usage %v = code %d stdout %q stderr %q", args, code, out, errOut)
			}
			s127AssertNoTokenLeak(t, rec, out, errOut)
		}
		code, out, errOut := runDoctorCLI("doctor", "--org", "acme", "--repo", "acme/app", "--format", "xml")
		if code != 2 || !strings.Contains(errOut, "--format must be markdown, json or agent") || !strings.Contains(errOut, "--format markdown|json|agent") {
			t.Errorf("bad format output = code %d stdout %q stderr %q", code, out, errOut)
		}

		// Missing runtime settings remain exit 1 with empty stdout.
		t.Setenv("MC_GITHUB_API_URL", "")
		code, out, errOut = runDoctorCLI("doctor", "--org", "acme", "--repo", "acme/app", "--format", "agent")
		if code != 1 || out != "" || !strings.Contains(errOut, "MC_GITHUB_API_URL") {
			t.Errorf("missing API URL = code %d stdout %q stderr %q", code, out, errOut)
		}
		t.Setenv("MC_GITHUB_API_URL", env.APIURL)
		t.Setenv("MC_SIGNER_URL", "")
		code, out, errOut = runDoctorCLI("doctor", "--org", "acme", "--repo", "acme/app", "--format", "agent")
		if code != 1 || out != "" || !strings.Contains(errOut, "MC_SIGNER_URL") {
			t.Errorf("missing signer URL = code %d stdout %q stderr %q", code, out, errOut)
		}
		s127AssertNoTokenLeak(t, rec, out, errOut)
	})
}
