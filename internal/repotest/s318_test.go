package repotest

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// S-318: the removed rows step leaves no trace in tracked files.
func TestS_318_3_NoClaimsCheckedTextInTrackedFiles(t *testing.T) {
	root := repoRoot(t)
	cmd := exec.Command("git", "-C", root, "ls-files", "-z")
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	if err := cmd.Run(); err != nil {
		t.Fatalf("git ls-files failed: %v\n%s", err, errOut.String())
	}
	var files []string
	for _, name := range strings.Split(out.String(), "\x00") {
		if name != "" {
			files = append(files, name)
		}
	}
	if len(files) == 0 {
		t.Fatal("git ls-files returned no tracked files")
	}
	needle := strings.Join([]string{"claims", "checked"}, " ")
	var matches []string
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatalf("read tracked file %s: %v", rel, err)
		}
		if strings.Contains(strings.ToLower(string(data)), needle) {
			matches = append(matches, rel)
		}
	}
	for _, rel := range matches {
		t.Errorf("tracked file %s still contains the removed section phrase", rel)
	}
}

// S-318: the plan step names the code or data behind a dictated claim, and the
// PR template no longer carries the removed section heading.
func TestS_318_4_ProcessPlanNamesCodeOrBuilderCheck(t *testing.T) {
	plan := strings.ToLower(strings.Join(strings.Fields(sectionText(readRepoFile(t, "docs/process.md"), "## 2. The plan")), " "))
	want := "when a plan dictates a number, or the wording of a doc or of anything a user reads outside a screen, it names the code or data that makes it true, or marks it for the builder to check."
	if !strings.Contains(plan, want) {
		t.Errorf("docs/process.md plan section missing %q", want)
	}

	template := strings.ToLower(readRepoFile(t, ".github/pull_request_template.md"))
	heading := "## " + strings.Join([]string{"claims", "checked"}, " ")
	if strings.Contains(template, heading) {
		t.Error(".github/pull_request_template.md still has the removed section heading")
	}
}
