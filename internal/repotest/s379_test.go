package repotest

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestS379_6_DocsSayAnAdminCanReject: the page of a suggested change has a Reject button, so
// no doc still says that a reject needs the API.
func TestS379_6_DocsSayAnAdminCanReject(t *testing.T) {
	gone := []string{
		"no button yet",
		"there is no button for it yet",
		"the button is not built yet",
		"a reject button are not built yet",
		"A button to reject a suggested change",
		"The button that rejects a change (#379)",
		"Today a reject takes the two API calls",
		"and one button, Approve",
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
		"docs/product.md":              "the buttons Approve and Reject",
		"docs/design/web-ui.md":        "Reject stands beside Approve",
		"docs/design/proposals.md":     "the Reject button on the change's page makes them",
		"docs/release-notes/v0.1.0.md": "An admin can reject one on its page with their key",
	} {
		if !strings.Contains(flatText(readRepoFile(t, filepath.FromSlash(file))), want) {
			t.Errorf("%s doesn't say %q", file, want)
		}
	}
}
