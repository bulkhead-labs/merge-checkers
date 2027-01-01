package repotest

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestS436_7_DocsSayAPersonCanDeny: the pull request page has a Deny button, so no doc
// still says that a deny needs the API or that the page has one button.
func TestS436_7_DocsSayAPersonCanDeny(t *testing.T) {
	gone := []string{
		"no Deny button",
		"A Deny button on the pull request page",
		"nothing on the page says that the reader can deny",
		"Today a deny takes the two API calls",
		"at most one button",
		"one button, Release, or Overrule and release",
	}
	root := repoRoot(t)
	files := []string{"README.md"}
	err := filepath.WalkDir(filepath.Join(root, "docs"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(path) != ".md" {
			return err
		}
		rel, err := filepath.Rel(root, path)
		files = append(files, rel)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		text := flatText(readRepoFile(t, file))
		for _, sentence := range gone {
			if strings.Contains(text, sentence) {
				t.Errorf("%s still says %q", file, sentence)
			}
		}
	}
	for file, want := range map[string]string{
		"docs/product.md":              "and Deny with a reason",
		"docs/design/web-ui.md":        "**Deny dialog**",
		"docs/design/releases.md":      "The Deny button on the pull request page makes the two calls",
		"docs/release-notes/v0.1.0.md": "People on the release list can deny a pull request on its page",
	} {
		if !strings.Contains(flatText(readRepoFile(t, filepath.FromSlash(file))), want) {
			t.Errorf("%s doesn't say %q", file, want)
		}
	}
}
