package repotest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestS_22_7_WorkerGraphAndScenarios(t *testing.T) {
	root := repoRoot(t)

	// Every S-22-n acceptance scenario has a test with its id.
	scenarioRe := regexp.MustCompile(`func (TestS_22_([1-7])_)`)
	seen := map[string]bool{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			name := info.Name()
			if name == ".git" || name == ".mc" || name == "bin" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range scenarioRe.FindAllStringSubmatch(string(data), -1) {
			seen[m[2]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk tests: %v", err)
	}
	for _, n := range []string{"1", "2", "3", "4", "5", "6", "7"} {
		if !seen[n] {
			t.Errorf("no test carries scenario id S-22-%s", n)
		}
	}

	// The worker side (flow/checkrun and its flow base) links no GitHub,
	// signer, ingest or SOPS code.
	const module = "github.com/bulkhead-labs/merge-checkers/"
	forbidden := []string{
		module + "internal/github",
		module + "internal/signer",
		module + "internal/ingest",
		module + "internal/ghfake",
		module + "internal/secrets/sopsage",
		"github.com/google/go-github",
	}
	deps := strings.Fields(goList(t, "list", "-deps", "-f", "{{.ImportPath}}", "./internal/flow/checkrun"))
	for _, dep := range deps {
		for _, bad := range forbidden {
			if dep == bad || strings.HasPrefix(dep, bad+"/") {
				t.Errorf("internal/flow/checkrun transitively links %s", dep)
			}
		}
	}
	// The worker role also depends on queue and flow/checkrun.
	for _, want := range []string{module + "internal/flow/checkrun", module + "internal/queue"} {
		found := false
		for _, dep := range deps {
			if dep == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("internal/flow/checkrun does not depend on %s", want)
		}
	}

	// sopsage is imported only by cmd/mc (and its own tests).
	raw := goList(t, "list", "-deps", "-f", "{{.ImportPath}}", "./internal/flow/checkrun")
	for _, dep := range strings.Fields(raw) {
		if strings.HasPrefix(dep, "github.com/getsops/") || dep == module+"internal/secrets/sopsage" {
			t.Errorf("worker graph links SOPS: %s", dep)
		}
	}
}
