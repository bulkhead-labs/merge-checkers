package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
)

type s129Command struct {
	Target string
	Method string
	Path   string
	Body   string
}

func s129ParseCommands(t *testing.T, out string) []s129Command {
	t.Helper()
	lines := strings.Split(out, "\n")
	var cmds []s129Command
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if !strings.HasPrefix(line, "gh api --method ") {
			continue
		}
		rest := strings.TrimPrefix(line, "gh api --method ")
		parts := strings.SplitN(rest, " ", 2)
		if len(parts) != 2 {
			t.Fatalf("bad command line: %q", line)
		}
		method := parts[0]
		if method != "POST" && method != "PUT" {
			t.Errorf("command method = %q, want POST or PUT", method)
		}
		rest = strings.TrimSpace(parts[1])
		if !strings.HasPrefix(rest, "'") {
			t.Fatalf("command path not quoted: %q", rest)
		}
		end := strings.Index(rest[1:], "'")
		if end < 0 {
			t.Fatalf("command path quote unterminated: %q", rest)
		}
		path := rest[1 : 1+end]
		tail := rest[2+end:]
		if tail != " --input - <<'JSON'" {
			t.Errorf("command tail = %q, want --input - heredoc JSON", tail)
		}
		// Target comment is the previous line ("# acme/app").
		target := ""
		if i > 0 && strings.HasPrefix(lines[i-1], "# ") {
			target = strings.TrimPrefix(lines[i-1], "# ")
		}
		var body strings.Builder
		found := false
		for j := i + 1; j < len(lines); j++ {
			if lines[j] == "JSON" {
				i = j
				found = true
				break
			}
			if body.Len() > 0 {
				body.WriteByte('\n')
			}
			body.WriteString(lines[j])
		}
		if !found {
			t.Fatalf("command heredoc JSON not terminated: %q", line)
		}
		if !json.Valid([]byte(body.String())) {
			t.Errorf("command JSON is invalid: %s", body.String())
		}
		cmds = append(cmds, s129Command{Target: target, Method: method, Path: path, Body: body.String()})
	}
	return cmds
}

func s129HTTP(t *testing.T, env *ghfaketest.Env, method, path, token string, body []byte) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, env.APIURL+strings.TrimPrefix(path, "/"), rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func s129Apply(t *testing.T, env *ghfaketest.Env, token string, cmd s129Command) map[string]any {
	t.Helper()
	wantStatus := http.StatusOK
	if cmd.Method == "POST" {
		wantStatus = http.StatusCreated
	}
	status, data := s129HTTP(t, env, cmd.Method, cmd.Path, token, []byte(cmd.Body))
	if status != wantStatus {
		t.Fatalf("apply %s %s = %d %s", cmd.Method, cmd.Path, status, data)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("apply response JSON: %v %s", err, data)
	}
	return out
}

func s129Run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(append([]string{"enforce"}, args...), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func s129WriteHint(t *testing.T, hint map[string]any) string {
	t.Helper()
	data, err := json.Marshal(hint)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "github-app.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestS_127_3_MainEnforceCLIExactCommandsAndRefusal(t *testing.T) {
	env, app, rec, _ := s127SetupCLI(t, "team", true)

	// Team org -> one pinned org ruleset POST, exact body, exit 1 (open).
	code, out, errOut := s129Run(t, "--org", "acme", "acme/app")
	if code != 1 || errOut != "" {
		t.Fatalf("org enforce = code %d stderr %q stdout %s", code, errOut, out)
	}
	wantBody := fmt.Sprintf(`{"name":"merge-checkers","target":"branch","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]},"repository_name":{"include":["app"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"merge-checkers","integration_id":%d}],"strict_required_status_checks_policy":false}}]}`, app.ID)
	wantCmd := "gh api --method POST '/orgs/acme/rulesets' --input - <<'JSON'\n" + wantBody + "\nJSON"
	if !strings.Contains(out, wantCmd) {
		t.Errorf("org command mismatch:\n%s", out)
	}
	cmds := s129ParseCommands(t, out)
	if len(cmds) != 1 || cmds[0].Method != "POST" || cmds[0].Path != "/orgs/acme/rulesets" || cmds[0].Target != "acme" || cmds[0].Body != wantBody {
		t.Errorf("parsed org commands = %+v", cmds)
	}
	s127AssertNoTokenLeak(t, rec, out, errOut)
	rec.mu.Lock()
	for _, req := range rec.reqs {
		if req != "acme/app" {
			t.Errorf("signer minted token for unexpected repo %q", req)
		}
	}
	rec.mu.Unlock()

	// --ruleset-scope repo override -> exact repo ruleset POST.
	code, out, errOut = s129Run(t, "--org", "acme", "--ruleset-scope", "repo", "acme/app")
	if code != 1 || errOut != "" {
		t.Fatalf("repo override = code %d stderr %q stdout %s", code, errOut, out)
	}
	repoBody := fmt.Sprintf(`{"name":"merge-checkers","target":"branch","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"merge-checkers","integration_id":%d}],"strict_required_status_checks_policy":false}}]}`, app.ID)
	repoCmd := "gh api --method POST '/repos/acme/app/rulesets' --input - <<'JSON'\n" + repoBody + "\nJSON"
	if !strings.Contains(out, repoCmd) {
		t.Errorf("repo command mismatch:\n%s", out)
	}
	s127AssertNoTokenLeak(t, rec, out, errOut)

	// Explicit discovered --branch is added and validated.
	code, out, errOut = s129Run(t, "--org", "acme", "--ruleset-scope", "repo", "--branch", "release/v1", "acme/app")
	if code != 1 || errOut != "" || !strings.Contains(out, `"include":["refs/heads/main","refs/heads/release/v1"]`) {
		t.Errorf("branch override = code %d stderr %q stdout %s", code, errOut, out)
	}

	// Private Free repo: no command, person-only upgrade finding, exit 1.
	if err := env.Fake.SetOrgPlan("acme", "free"); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = s129Run(t, "--org", "acme", "acme/app")
	if code != 1 || errOut != "" {
		t.Fatalf("free private = code %d stderr %q stdout %s", code, errOut, out)
	}
	if strings.Contains(out, "gh api") || len(s129ParseCommands(t, out)) != 0 {
		t.Errorf("free private emitted a command:\n%s", out)
	}
	for _, want := range []string{"[MC-D-011]", "person_only=true", "Upgrade to Team", "cannot be gated"} {
		if !strings.Contains(out, want) {
			t.Errorf("free private output missing %q:\n%s", want, out)
		}
	}
	s127AssertNoTokenLeak(t, rec, out, errOut)

	// Free public repo: per-repo ruleset command is allowed.
	env.CreateRepo(t, "acme", "pub", false)
	env.Push(t, "alice", "acme", "pub", "main", map[string]any{"README.md": "pub\n"}, "base")
	code, out, errOut = s129Run(t, "--org", "acme", "acme/pub")
	if code != 1 || errOut != "" {
		t.Fatalf("free public = code %d stderr %q stdout %s", code, errOut, out)
	}
	if !strings.Contains(out, "gh api --method POST '/repos/acme/pub/rulesets'") || strings.Contains(out, "repository_name") {
		t.Errorf("free public command wrong:\n%s", out)
	}

	// Usage errors exit 2 with empty stdout.
	usageCases := [][]string{
		{},
		{"--org", "acme"},
		{"--org", "acme", "acme/app", "extra"},
		{"--org", "acme", "--org", "acme", "acme/app"},
		{"--org", "..", "acme/app"},
		{"--org", "acme", "../app"},
		{"--org", "acme", "other/app"},
		{"--org", "acme", "--ruleset-scope", "team", "acme/app"},
		{"--org", "acme", "--branch", "bad..branch", "acme/app"},
		{"--org", "acme", "--branch", "main", "--branch", "main", "acme/app"},
		{"--org", "acme", "--bogus", "acme/app"},
	}
	for _, args := range usageCases {
		var stdout, stderr bytes.Buffer
		c := run(append([]string{"enforce"}, args...), &stdout, &stderr)
		if c != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "usage: mc enforce") {
			t.Errorf("usage %v = code %d stdout %q stderr %q", args, c, stdout.String(), stderr.String())
		}
		s127AssertNoTokenLeak(t, rec, stdout.String(), stderr.String())
	}

	// --help exits 0 on stdout with no stderr.
	var helpOut, helpErr bytes.Buffer
	if c := run([]string{"enforce", "--help"}, &helpOut, &helpErr); c != 0 || helpErr.Len() != 0 || !strings.Contains(helpOut.String(), "usage: mc enforce") {
		t.Errorf("--help = code %d stdout %q stderr %q", c, helpOut.String(), helpErr.String())
	}

	// all requires the non-secret init hint because the doctor token is repo-scoped.
	code, out, errOut = s129Run(t, "--org", "acme", "all")
	if code != 1 || out != "" || !strings.Contains(errOut, "--hint") {
		t.Errorf("all without hint = code %d stdout %q stderr %q", code, out, errOut)
	}

	// init hint supplies repos and can supply the App id when the env is unset.
	if err := env.Fake.SetOrgPlan("acme", "team"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MC_GITHUB_APP_ID", "")
	hint := s129WriteHint(t, map[string]any{
		"app_id": app.ID, "slug": "mc-test", "plan": "team", "ruleset_scope": "org",
		"repos": []string{"acme/app", "acme/pub"},
	})
	code, out, errOut = s129Run(t, "--org", "acme", "--hint", hint, "all")
	if code != 1 || errOut != "" {
		t.Fatalf("hint all = code %d stderr %q stdout %s", code, errOut, out)
	}
	if !strings.Contains(out, fmt.Sprintf(`"integration_id":%d`, app.ID)) || !strings.Contains(out, `"repository_name":{"include":["app","pub"],"exclude":[]}`) {
		t.Errorf("hint all output:\n%s", out)
	}
	s127AssertNoTokenLeak(t, rec, out, errOut)

	// Invalid hint JSON/fields are rejected, not echoed.
	badHint := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badHint, []byte(`{"app_id":1,"unknown":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var badOut, badErr bytes.Buffer
	if c := run([]string{"enforce", "--org", "acme", "--hint", badHint, "acme/app"}, &badOut, &badErr); c != 1 || badOut.Len() != 0 || !strings.Contains(badErr.String(), "invalid --hint") {
		t.Errorf("bad hint = code %d stdout %q stderr %q", c, badOut.String(), badErr.String())
	}

	// Missing mandatory env/config exits 1 with no stdout.
	t.Setenv("MC_GITHUB_APP_ID", strconv.FormatInt(app.ID, 10))
	t.Setenv("MC_GITHUB_API_URL", "")
	var missOut, missErr bytes.Buffer
	if c := run([]string{"enforce", "--org", "acme", "acme/app"}, &missOut, &missErr); c != 1 || missOut.Len() != 0 || !strings.Contains(missErr.String(), "MC_GITHUB_API_URL") {
		t.Errorf("missing API URL = code %d stdout %q stderr %q", c, missOut.String(), missErr.String())
	}
	t.Setenv("MC_GITHUB_API_URL", env.APIURL)
	t.Setenv("MC_GITHUB_APP_ID", "")
	var idOut, idErr bytes.Buffer
	if c := run([]string{"enforce", "--org", "acme", "acme/app"}, &idOut, &idErr); c != 1 || idOut.Len() != 0 || !strings.Contains(idErr.String(), "MC_GITHUB_APP_ID") {
		t.Errorf("missing App id = code %d stdout %q stderr %q", c, idOut.String(), idErr.String())
	}
	s127AssertNoTokenLeak(t, rec, missOut.String(), missErr.String(), idOut.String(), idErr.String())
}

func TestS_127_4_MainEnforceApplyToGhfake(t *testing.T) {
	t.Run("org ruleset preserves unrelated rules, enforces, reruns idempotent, reopens when deleted", func(t *testing.T) {
		env, app, rec, token := s127SetupCLI(t, "team", true)

		// Seed an existing org gate ruleset with unrelated rules, an extra check,
		// ~DEFAULT_BRANCH, and a bypass actor.
		existingBody := map[string]any{
			"name": "merge-checkers", "target": "branch", "enforcement": "active",
			"bypass_actors": []any{map[string]any{"actor_type": "OrganizationAdmin", "bypass_mode": "always"}},
			"conditions": map[string]any{
				"ref_name":        map[string]any{"include": []string{"~DEFAULT_BRANCH"}},
				"repository_name": map[string]any{"include": []string{"app"}},
			},
			"rules": []any{
				map[string]any{"type": "pull_request", "parameters": map[string]any{
					"allowed_merge_methods":             []string{"squash"},
					"dismiss_stale_reviews_on_push":     false,
					"require_code_owner_review":         false,
					"require_last_push_approval":        false,
					"required_approving_review_count":   0,
					"required_review_thread_resolution": false,
				}},
				map[string]any{"type": "required_status_checks", "parameters": map[string]any{
					"required_status_checks":               []any{map[string]any{"context": "other"}},
					"strict_required_status_checks_policy": true,
				}},
			},
		}
		data, _ := json.Marshal(existingBody)
		status, resp := s129HTTP(t, env, "POST", "/orgs/acme/rulesets", token, data)
		if status != http.StatusCreated {
			t.Fatalf("seed org ruleset = %d %s", status, resp)
		}
		var created struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(resp, &created); err != nil || created.ID <= 0 {
			t.Fatalf("seed ruleset id: %v %s", err, resp)
		}

		code, out, errOut := s129Run(t, "--org", "acme", "acme/app")
		if code != 1 || errOut != "" {
			t.Fatalf("update enforce = code %d stderr %q stdout %s", code, errOut, out)
		}
		cmds := s129ParseCommands(t, out)
		if len(cmds) != 1 || cmds[0].Method != "PUT" || cmds[0].Path != "/orgs/acme/rulesets/"+strconv.FormatInt(created.ID, 10) {
			t.Fatalf("parsed update commands = %+v\n%s", cmds, out)
		}
		if !strings.Contains(cmds[0].Body, `"bypass_actors":[]`) {
			t.Errorf("PUT body bypass not empty: %s", cmds[0].Body)
		}
		if !strings.Contains(cmds[0].Body, `"allowed_merge_methods":["squash"]`) {
			t.Errorf("PUT body lost unrelated pull_request rule: %s", cmds[0].Body)
		}
		s129Apply(t, env, token, cmds[0])

		// Verify the applied org ruleset has pinned merge-checkers, extra check,
		// empty bypass, deletion/non_fast_forward and the unrelated rule.
		status, resp = s129HTTP(t, env, "GET", "/orgs/acme/rulesets/"+strconv.FormatInt(created.ID, 10), token, nil)
		if status != http.StatusOK {
			t.Fatalf("get org ruleset = %d %s", status, resp)
		}
		var got struct {
			Name         string `json:"name"`
			Target       string `json:"target"`
			Enforcement  string `json:"enforcement"`
			BypassActors []any  `json:"bypass_actors"`
			Conditions   struct {
				RefName struct {
					Include []string `json:"include"`
				} `json:"ref_name"`
				RepositoryName struct {
					Include []string `json:"include"`
				} `json:"repository_name"`
			} `json:"conditions"`
			Rules []json.RawMessage `json:"rules"`
		}
		if err := json.Unmarshal(resp, &got); err != nil {
			t.Fatal(err)
		}
		if got.Name != "merge-checkers" || got.Target != "branch" || got.Enforcement != "active" || len(got.BypassActors) != 0 {
			t.Errorf("applied header = %+v", got)
		}
		if len(got.Conditions.RefName.Include) != 1 || got.Conditions.RefName.Include[0] != "refs/heads/main" {
			t.Errorf("ref include = %v", got.Conditions.RefName.Include)
		}
		if len(got.Conditions.RepositoryName.Include) != 1 || got.Conditions.RepositoryName.Include[0] != "app" {
			t.Errorf("repo include = %v", got.Conditions.RepositoryName.Include)
		}
		ruleTypes := []string{}
		sawPinned, sawOther, sawPull := false, false, false
		for _, raw := range got.Rules {
			var r struct {
				Type       string `json:"type"`
				Parameters struct {
					Checks []struct {
						Context       string `json:"context"`
						IntegrationID *int64 `json:"integration_id"`
					} `json:"required_status_checks"`
				} `json:"parameters"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			ruleTypes = append(ruleTypes, r.Type)
			switch r.Type {
			case "required_status_checks":
				for _, c := range r.Parameters.Checks {
					if c.Context == "merge-checkers" && c.IntegrationID != nil && *c.IntegrationID == app.ID {
						sawPinned = true
					}
					if c.Context == "other" {
						sawOther = true
					}
				}
			case "pull_request":
				sawPull = true
			}
		}
		if strings.Join(ruleTypes, ",") != "deletion,non_fast_forward,required_status_checks,pull_request" {
			t.Errorf("rule types = %v", ruleTypes)
		}
		if !sawPinned || !sawOther || !sawPull {
			t.Errorf("pinned=%t other=%t pull=%t", sawPinned, sawOther, sawPull)
		}

		// Empty bypass applies to the org owner too: deleting main is refused.
		del := env.DeleteBranch(t, "alice", "acme", "app", "main")
		if !del.Rejected || !strings.Contains(del.Reason, "Cannot delete this branch") {
			t.Errorf("delete main after enforce = %+v, want refused", del)
		}

		// Rerun is idempotent: exit 0, no commands, no open findings, read-token note.
		code, out, errOut = s129Run(t, "--org", "acme", "acme/app")
		if code != 0 || errOut != "" {
			t.Fatalf("idempotent rerun = code %d stderr %q stdout %s", code, errOut, out)
		}
		if len(s129ParseCommands(t, out)) != 0 || !strings.Contains(out, "commands:\n- none") || !strings.Contains(out, "open findings:\n- none") {
			t.Errorf("idempotent rerun output:\n%s", out)
		}
		if !strings.Contains(out, "bypass_actors are not readable") || !strings.Contains(out, "person-only") {
			t.Errorf("idempotent rerun missing person-only bypass note:\n%s", out)
		}
		s127AssertNoTokenLeak(t, rec, out, errOut)

		// Deleting the ruleset reopens the POST command.
		status, resp = s129HTTP(t, env, "DELETE", "/orgs/acme/rulesets/"+strconv.FormatInt(created.ID, 10), token, nil)
		if status != http.StatusNoContent {
			t.Fatalf("delete ruleset = %d %s", status, resp)
		}
		code, out, errOut = s129Run(t, "--org", "acme", "acme/app")
		if code != 1 || errOut != "" {
			t.Fatalf("reopen enforce = code %d stderr %q stdout %s", code, errOut, out)
		}
		reopen := s129ParseCommands(t, out)
		if len(reopen) != 1 || reopen[0].Method != "POST" || reopen[0].Path != "/orgs/acme/rulesets" {
			t.Errorf("reopened commands = %+v", reopen)
		}
		s127AssertNoTokenLeak(t, rec, out, errOut)
	})

	t.Run("Free public repo scope applies and reruns idempotent; unrelated repo rules preserved", func(t *testing.T) {
		env, app, rec, token := s127SetupCLI(t, "free", false)
		env.CreateRepo(t, "acme", "pub", false)
		env.Push(t, "alice", "acme", "pub", "main", map[string]any{"README.md": "pub\n"}, "base")

		code, out, errOut := s129Run(t, "--org", "acme", "acme/pub")
		if code != 1 || errOut != "" {
			t.Fatalf("free public enforce = code %d stderr %q stdout %s", code, errOut, out)
		}
		cmds := s129ParseCommands(t, out)
		if len(cmds) != 1 || cmds[0].Method != "POST" || cmds[0].Path != "/repos/acme/pub/rulesets" {
			t.Fatalf("free public commands = %+v", cmds)
		}
		created := s129Apply(t, env, token, cmds[0])
		id := int64(created["id"].(float64))
		if id <= 0 {
			t.Fatalf("created ruleset id = %v", created["id"])
		}
		// Verify repo ruleset has empty bypass visible to read token.
		status, resp := s129HTTP(t, env, "GET", fmt.Sprintf("/repos/acme/pub/rulesets/%d", id), token, nil)
		if status != http.StatusOK {
			t.Fatalf("get repo ruleset = %d %s", status, resp)
		}
		var got struct {
			BypassActors []any `json:"bypass_actors"`
			Rules        []struct {
				Type       string `json:"type"`
				Parameters struct {
					Checks []struct {
						Context       string `json:"context"`
						IntegrationID *int64 `json:"integration_id"`
					} `json:"required_status_checks"`
				} `json:"parameters"`
			} `json:"rules"`
		}
		if err := json.Unmarshal(resp, &got); err != nil {
			t.Fatal(err)
		}
		if len(got.BypassActors) != 0 {
			t.Errorf("bypass actors = %v", got.BypassActors)
		}
		sawPinned := false
		for _, r := range got.Rules {
			if r.Type == "required_status_checks" {
				for _, c := range r.Parameters.Checks {
					if c.Context == "merge-checkers" && c.IntegrationID != nil && *c.IntegrationID == app.ID {
						sawPinned = true
					}
				}
			}
		}
		if !sawPinned {
			t.Errorf("rule not pinned to app %d: %s", app.ID, resp)
		}

		// Rerun idempotent exit 0.
		code, out, errOut = s129Run(t, "--org", "acme", "acme/pub")
		if code != 0 || errOut != "" || len(s129ParseCommands(t, out)) != 0 {
			t.Fatalf("repo rerun = code %d stderr %q stdout %s", code, errOut, out)
		}

		// Drift the repo ruleset: unpin, add a bypass, add an unrelated rule.
		status, resp = s129HTTP(t, env, "GET", fmt.Sprintf("/repos/acme/pub/rulesets/%d", id), token, nil)
		if status != http.StatusOK {
			t.Fatalf("get before drift = %d %s", status, resp)
		}
		drifted := map[string]any{
			"name": "merge-checkers", "target": "branch", "enforcement": "active",
			"bypass_actors": []any{map[string]any{"actor_type": "OrganizationAdmin", "bypass_mode": "always"}},
			"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"refs/heads/main"}}},
			"rules": []any{
				map[string]any{"type": "deletion"},
				map[string]any{"type": "pull_request", "parameters": map[string]any{
					"dismiss_stale_reviews_on_push":     false,
					"require_code_owner_review":         false,
					"require_last_push_approval":        false,
					"required_approving_review_count":   0,
					"required_review_thread_resolution": false,
				}},
				map[string]any{"type": "required_status_checks", "parameters": map[string]any{
					"required_status_checks":               []any{map[string]any{"context": "merge-checkers"}},
					"strict_required_status_checks_policy": false,
				}},
			},
		}
		data, _ := json.Marshal(drifted)
		status, resp = s129HTTP(t, env, "PUT", fmt.Sprintf("/repos/acme/pub/rulesets/%d", id), token, data)
		if status != http.StatusOK {
			t.Fatalf("drift put = %d %s", status, resp)
		}
		code, out, errOut = s129Run(t, "--org", "acme", "acme/pub")
		if code != 1 || errOut != "" {
			t.Fatalf("drift enforce = code %d stderr %q stdout %s", code, errOut, out)
		}
		fix := s129ParseCommands(t, out)
		if len(fix) != 1 || fix[0].Method != "PUT" || fix[0].Path != fmt.Sprintf("/repos/acme/pub/rulesets/%d", id) {
			t.Fatalf("drift fix = %+v\n%s", fix, out)
		}
		if !strings.Contains(fix[0].Body, `"bypass_actors":[]`) || !strings.Contains(fix[0].Body, `"type":"pull_request"`) || !strings.Contains(fix[0].Body, `"type":"non_fast_forward"`) || !strings.Contains(fix[0].Body, fmt.Sprintf(`"integration_id":%d`, app.ID)) {
			t.Errorf("drift fix body missing preservation/pinning: %s", fix[0].Body)
		}
		if !strings.Contains(out, "required check merge-checkers is not pinned") || !strings.Contains(out, "bypass_actors has 1 actor") {
			t.Errorf("drift finding details missing:\n%s", out)
		}
		s129Apply(t, env, token, fix[0])
		code, out, errOut = s129Run(t, "--org", "acme", "acme/pub")
		if code != 0 || errOut != "" || len(s129ParseCommands(t, out)) != 0 {
			t.Fatalf("post-fix rerun = code %d stderr %q stdout %s", code, errOut, out)
		}
		s127AssertNoTokenLeak(t, rec, out, errOut)
	})

	t.Run("private Free repo refuses with person-only finding and writes nothing", func(t *testing.T) {
		env, _, rec, token := s127SetupCLI(t, "free", true)
		code, out, errOut := s129Run(t, "--org", "acme", "acme/app")
		if code != 1 || errOut != "" {
			t.Fatalf("free private enforce = code %d stderr %q stdout %s", code, errOut, out)
		}
		if len(s129ParseCommands(t, out)) != 0 || strings.Contains(out, "gh api") {
			t.Errorf("free private emitted command:\n%s", out)
		}
		for _, want := range []string{
			"[MC-D-011]", "person_only=true", "Upgrade to Team",
			"private repository on the Free plan cannot be gated",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("free private missing %q:\n%s", want, out)
			}
		}
		// Nothing was written.
		status, _ := s129HTTP(t, env, "GET", "/orgs/acme/rulesets", token, nil)
		if status == http.StatusOK {
			// Org rulesets are unavailable on free; a 200 would mean the call was not plan-refused.
			t.Errorf("unexpected org ruleset list on free plan")
		}
		s127AssertNoTokenLeak(t, rec, out, errOut)
	})

	t.Run("all with init hint covers new repos, keeps existing targets, and never writes", func(t *testing.T) {
		env, app, rec, token := s127SetupCLI(t, "team", true)
		t.Setenv("MC_GITHUB_APP_ID", "") // App id comes from the init hint.
		env.CreateRepo(t, "acme", "other", true)
		env.Push(t, "alice", "acme", "other", "main", map[string]any{"README.md": "other\n"}, "base")
		hint := s129WriteHint(t, map[string]any{
			"app_id": app.ID, "slug": "mc-test", "plan": "team", "ruleset_scope": "org",
			"repos": []string{"acme/app"},
		})

		code, out, errOut := s129Run(t, "--org", "acme", "--hint", hint, "all")
		if code != 1 || errOut != "" {
			t.Fatalf("all initial = code %d stderr %q stdout %s", code, errOut, out)
		}
		cmds := s129ParseCommands(t, out)
		if len(cmds) != 1 || cmds[0].Method != "POST" || !strings.Contains(cmds[0].Body, `"repository_name":{"include":["app"],"exclude":[]}`) {
			t.Fatalf("all initial commands = %+v", cmds)
		}
		// mc enforce itself never writes GitHub: the org still has no rulesets.
		status, resp := s129HTTP(t, env, "GET", "/orgs/acme/rulesets", token, nil)
		if status != http.StatusOK || strings.Contains(string(resp), `"name":"merge-checkers"`) {
			t.Fatalf("enforce wrote GitHub itself: %d %s", status, resp)
		}
		created := s129Apply(t, env, token, cmds[0])
		id := int64(created["id"].(float64))

		code, out, errOut = s129Run(t, "--org", "acme", "--hint", hint, "all")
		if code != 0 || errOut != "" || len(s129ParseCommands(t, out)) != 0 {
			t.Fatalf("all idempotent = code %d stderr %q stdout %s", code, errOut, out)
		}

		// A new repo appears in the refreshed init hint; org conditions add it.
		hint2 := s129WriteHint(t, map[string]any{
			"app_id": app.ID, "slug": "mc-test", "plan": "team", "ruleset_scope": "org",
			"repos": []string{"acme/app", "acme/other"},
		})
		code, out, errOut = s129Run(t, "--org", "acme", "--hint", hint2, "all")
		if code != 1 || errOut != "" {
			t.Fatalf("all new repo = code %d stderr %q stdout %s", code, errOut, out)
		}
		cmds = s129ParseCommands(t, out)
		if len(cmds) != 1 || cmds[0].Method != "PUT" || cmds[0].Path != "/orgs/acme/rulesets/"+strconv.FormatInt(id, 10) {
			t.Fatalf("all new repo commands = %+v", cmds)
		}
		if !strings.Contains(cmds[0].Body, `"repository_name":{"include":["app","other"],"exclude":[]}`) {
			t.Errorf("updated org conditions missing new repo: %s", cmds[0].Body)
		}
		s129Apply(t, env, token, cmds[0])
		// Effective branch rules for the new repo see the org ruleset.
		status, resp = s129HTTP(t, env, "GET", "/repos/acme/other/rules/branches/main", token, nil)
		if status != http.StatusOK || !strings.Contains(string(resp), `"ruleset_source_type":"Organization"`) || !strings.Contains(string(resp), `"context":"merge-checkers"`) {
			t.Errorf("new repo branch rules = %d %s", status, resp)
		}
		// Rerun all is idempotent.
		code, out, errOut = s129Run(t, "--org", "acme", "--hint", hint2, "all")
		if code != 0 || errOut != "" || len(s129ParseCommands(t, out)) != 0 {
			t.Fatalf("all after update = code %d stderr %q stdout %s", code, errOut, out)
		}
		// A single-repo invocation must not narrow an existing org ruleset's targets.
		code, out, errOut = s129Run(t, "--org", "acme", "--hint", hint2, "acme/app")
		if code != 0 || errOut != "" || len(s129ParseCommands(t, out)) != 0 {
			t.Errorf("single target after all = code %d stderr %q stdout %s", code, errOut, out)
		}
		s127AssertNoTokenLeak(t, rec, out, errOut)
	})
}
