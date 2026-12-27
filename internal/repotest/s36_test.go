package repotest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestS_36_1_TokenAdminBoundaryAndNoTokenInSpec(t *testing.T) {
	const module = "github.com/bulkhead-labs/merge-checkers/"
	const tokenadminPkg = module + "internal/tokenadmin"
	const apitestPkg = module + "internal/api/apitest"

	allowed := map[string]bool{
		module + "cmd/mc":               true,
		module + "internal/api/apitest": true,
	}
	raw := goList(t, "list", "-json", "./...")
	dec := json.NewDecoder(strings.NewReader(raw))
	usedByCmd := false
	usedByApitest := false
	for dec.More() {
		var p listedPackage
		if err := dec.Decode(&p); err != nil {
			t.Fatalf("decode go list: %v", err)
		}
		for _, imp := range p.Imports {
			if imp != tokenadminPkg {
				continue
			}
			if !allowed[p.ImportPath] {
				t.Errorf("%s imports internal/tokenadmin; only cmd/mc and internal/api/apitest may", p.ImportPath)
			}
			if p.ImportPath == module+"cmd/mc" {
				usedByCmd = true
			}
			if p.ImportPath == apitestPkg {
				usedByApitest = true
			}
		}
	}
	if !usedByCmd {
		t.Error("cmd/mc does not import internal/tokenadmin")
	}
	if !usedByApitest {
		t.Error("internal/api/apitest does not import internal/tokenadmin")
	}
	deps := strings.Fields(goList(t, "list", "-deps", "-f", "{{.ImportPath}}", "./cmd/mc"))
	hasTokenadmin := false
	for _, dep := range deps {
		if dep == apitestPkg {
			t.Errorf("./cmd/mc links apitest")
		}
		if dep == tokenadminPkg {
			hasTokenadmin = true
		}
	}
	if !hasTokenadmin {
		t.Error("./cmd/mc does not link internal/tokenadmin")
	}

	var doc map[string]any
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "api/openapi.yaml")), &doc); err != nil {
		t.Fatalf("parse openapi.yaml: %v", err)
	}
	paths, _ := doc["paths"].(map[string]any)
	for path, rawItem := range paths {
		if strings.Contains(strings.ToLower(path), "token") {
			t.Errorf("openapi.yaml has token path %q", path)
		}
		item, _ := rawItem.(map[string]any)
		for _, rawOp := range item {
			op, _ := rawOp.(map[string]any)
			id, _ := op["operationId"].(string)
			if strings.Contains(strings.ToLower(id), "token") {
				t.Errorf("openapi.yaml has token operationId %q", id)
			}
		}
	}
	components, _ := doc["components"].(map[string]any)
	schemas, _ := components["schemas"].(map[string]any)
	// The only token-shaped schema allowed is the M2 one-time enrollment
	// invite token (32 random bytes base64url, in body/fragment only). API
	// tokens (`mct_`) still have no schema, path, operation or property.
	allowInviteTokenSchemas := map[string]bool{"InviteToken": true}
	allowInviteTokenProps := map[string]bool{
		"EnrollGitHubStartRequest":  true,
		"EnrollGitHubFinishRequest": true,
		"EnrollInspectRequest":      true,
		"EnrollRedeemRequest":       true,
		"EnrollRegisterRequest":     true,
	}
	for name, rawSchema := range schemas {
		if strings.Contains(strings.ToLower(name), "token") && !allowInviteTokenSchemas[name] {
			t.Errorf("openapi.yaml has token schema %q", name)
		}
		schema, _ := rawSchema.(map[string]any)
		props, _ := schema["properties"].(map[string]any)
		for prop := range props {
			// tokens_in/tokens_out are LLM usage counters, not API tokens;
			// context_tokens/max_output_tokens are model token limits.
			llmLimitProp := (name == "PolicyModelLimits" || name == "PolicyLLMCheck") &&
				(prop == "context_tokens" || prop == "max_output_tokens")
			if prop != "tokens_in" && prop != "tokens_out" && !llmLimitProp && strings.Contains(strings.ToLower(prop), "token") {
				if prop == "invite_token" && allowInviteTokenProps[name] {
					continue
				}
				t.Errorf("schema %s exposes token property %q", name, prop)
			}
			// EventRecord carries the event log's chain hashes (hash/prev_hash);
			// no other schema may expose a hash property.
			if prop == "hash" && name != "EventRecord" {
				t.Errorf("schema %s exposes hash property", name)
			}
		}
	}
}

func TestS_36_5_ScenarioCoverage(t *testing.T) {
	root := repoRoot(t)
	wanted := []string{"S_36_1", "S_36_2", "S_36_3", "S_36_4"}
	found := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".mc", "bin", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(data)
		for _, id := range wanted {
			re := regexp.MustCompile(`func Test` + id + `_`)
			if re.MatchString(text) {
				found[id] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	for _, id := range wanted {
		if !found[id] {
			t.Errorf("no test named Test%s_* exists", id)
		}
	}
	apiDoc := readRepoFile(t, "docs/spec/api.md")
	for _, want := range []string{"streamEvents", "listPRs", "getPR", "getDecision", "mc token"} {
		if !strings.Contains(apiDoc, want) {
			t.Errorf("docs/spec/api.md does not document %q", want)
		}
	}
}
