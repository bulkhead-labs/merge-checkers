package repotest

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func flatText(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// S-303-3: no v0.1 text promises Slack alerts, a Compose deploy, gating real
// repositories or a future open-sourcing, and the two unbuilt claims in
// docs/product.md are marked as not built.
func TestS_303_3_DocsDropV01Promises(t *testing.T) {
	root := repoRoot(t)
	docs := map[string]string{
		"README.md":       readRepoFile(t, "README.md"),
		"AGENTS.md":       readRepoFile(t, "AGENTS.md"),
		"docs/product.md": readRepoFile(t, filepath.Join("docs", "product.md")),
	}
	for _, name := range designFileNames(t) {
		docs[filepath.Join("docs", "design", name)] = readDesign(t, name)
	}

	banned := []string{
		"Slack comes built in for v0.1",
		"Webhook and Slack alerts. Compose",
		"Open-sourced at the end, after it gates Bulkhead's",
		"It will be open-sourced at the end of v0.1",
		"open source at launch",
		"open-sourcing",
		"v0.1, private",
		"open source in v0.2",
		"v0.1, MVP: gate a repo",
		"the person confirms",
		"(oversized diffs, binaries, vendored code)",
	}
	// Check every markdown file in the repo, including runbooks, specs and
	// evals, so an old promise cannot survive outside the main docs.
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".mc", "node_modules", ".tmp":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".md") {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		docs[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatalf("walk markdown: %v", err)
	}

	for rel, text := range docs {
		flat := flatText(text)
		for _, phrase := range banned {
			if strings.Contains(flat, phrase) {
				t.Errorf("%s still contains old v0.1 wording %q", rel, phrase)
			}
		}
	}

	product := flatText(docs["docs/product.md"])
	for _, want := range []string{
		"Recognizing vendored code as input a model can't judge is not built yet.",
		"Not built yet: proposing the team's protected branches (`main`, or a chain such as `dev → stage → main`) from the default branch plus every branch that already has a ruleset or classic branch protection, and asking the person to confirm that list.",
	} {
		if !strings.Contains(product, want) {
			t.Errorf("docs/product.md missing %q", want)
		}
	}

	_, after, ok := strings.Cut(product, "v0.2: run it for real.")
	if !ok {
		t.Fatal("docs/product.md roadmap missing \"v0.2: run it for real.\"")
	}
	block, _, ok := strings.Cut(after, "v0.3:")
	if !ok {
		t.Fatal("docs/product.md roadmap missing \"v0.3:\"")
	}
	for _, want := range []string{"real GitHub", "Slack", "Compose deploy"} {
		if !strings.Contains(block, want) {
			t.Errorf("docs/product.md v0.2 roadmap block missing %q: %q", want, block)
		}
	}

	readme := flatText(docs["README.md"])
	for _, want := range []string{
		"v0.1 is the complete product running locally on the fake GitHub",
		"does not gate real repositories yet",
		"not production ready",
		"must not be relied on to protect real repositories yet",
		"Apache License, Version 2.0",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md missing %q", want)
		}
	}
	agents := flatText(docs["AGENTS.md"])
	for _, want := range []string{"Apache-2.0", "not production ready"} {
		if !strings.Contains(agents, want) {
			t.Errorf("AGENTS.md missing %q", want)
		}
	}

	index := flatText(docs["docs/design/README.md"])
	if strings.Contains(index, "Milestones for v0.1") {
		t.Error("docs/design/README.md still has the old \"Milestones for v0.1\" heading")
	}
	if want := "v0.1 is the complete product running locally on the fake GitHub (M1-M3 and MCP); M4, M5, M7 and the Slack alerts in M6 are v0.2, run it for real."; !strings.Contains(index, want) {
		t.Errorf("docs/design/README.md missing milestone note %q", want)
	}
	if !strings.Contains(flatText(docs["docs/design/stack.md"]), "`play`, `version`") {
		t.Error("docs/design/stack.md CLI list does not include version")
	}
	if !strings.Contains(flatText(docs["docs/design/architecture.md"]), "they are v0.2") {
		t.Error("docs/design/architecture.md does not mark the egress proxy, compose stack and gVisor overlay as v0.2")
	}
	if strings.Contains(flatText(docs["docs/design/deployment.md"]), "v0.1 prepares") {
		t.Error("docs/design/deployment.md still says v0.1 prepares")
	}
}
