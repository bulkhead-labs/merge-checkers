package prready

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func realE2EWorkflow(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "e2e.yml"))
	if err != nil {
		t.Fatalf("read real e2e.yml: %v", err)
	}
	return string(data)
}

// newScopeTestRepo builds a temporary git repo with a base commit on main and a
// merge commit whose first parent is the base and second parent is the PR head,
// like GitHub's PR merge ref.
func newScopeTestRepo(t *testing.T, base, pr map[string]string) (dir, prSHA string) {
	t.Helper()
	dir = t.TempDir()
	gitCmd(t, dir, "init", "-q", "-b", "main")
	gitCmd(t, dir, "config", "user.email", "scope336@example.com")
	gitCmd(t, dir, "config", "user.name", "scope 336 test")
	gitCmd(t, dir, "config", "commit.gpgsign", "false")
	for rel, content := range base {
		writeFileT(t, dir, rel, content)
	}
	gitCmd(t, dir, "add", "-A")
	gitCmd(t, dir, "commit", "-q", "-m", "base")
	gitCmd(t, dir, "checkout", "-q", "-b", "pr")
	for rel, content := range pr {
		writeFileT(t, dir, rel, content)
	}
	gitCmd(t, dir, "add", "-A")
	gitCmd(t, dir, "commit", "-q", "-m", "PR change")
	prSHA = gitCmd(t, dir, "rev-parse", "HEAD")
	gitCmd(t, dir, "checkout", "-q", "main")
	gitCmd(t, dir, "merge", "-q", "--no-ff", "--no-edit", "pr")
	parents := strings.Fields(gitCmd(t, dir, "rev-list", "--parents", "-n", "1", "HEAD"))
	if len(parents) != 3 || parents[2] != prSHA {
		t.Fatalf("fixture HEAD parents = %v, want second parent %s", parents, prSHA)
	}
	return dir, prSHA
}

func TestS_336_E2EScopeRunsForListedPackageOnly(t *testing.T) {
	workflow := realE2EWorkflow(t)
	for _, pkgDir := range []string{"internal/webauthn", "internal/secrets", "internal/store"} {
		t.Run(pkgDir, func(t *testing.T) {
			rel := pkgDir + "/x.go"
			dir, prSHA := newScopeTestRepo(t,
				map[string]string{
					".github/workflows/e2e.yml": workflow,
					rel:                         "package x\n",
				},
				map[string]string{
					rel: "package x\n\nconst changed = true\n",
				})
			matches, err := E2EScope(context.Background(), dir, prSHA, filepath.Join(dir, ".github", "workflows", "e2e.yml"))
			if err != nil {
				t.Fatalf("E2EScope: %v", err)
			}
			want := []PathMatch{{Path: rel, Pattern: pkgDir + "/**"}}
			if !reflect.DeepEqual(matches, want) {
				t.Errorf("E2EScope matches = %v, want %v", matches, want)
			}
		})
	}

	t.Run("unlisted package skips", func(t *testing.T) {
		rel := "internal/prready/x.go"
		dir, prSHA := newScopeTestRepo(t,
			map[string]string{
				".github/workflows/e2e.yml": workflow,
				rel:                         "package x\n",
			},
			map[string]string{
				rel: "package x\n\nconst changed = true\n",
			})
		matches, err := E2EScope(context.Background(), dir, prSHA, filepath.Join(dir, ".github", "workflows", "e2e.yml"))
		if err != nil {
			t.Fatalf("E2EScope: %v", err)
		}
		if len(matches) != 0 {
			t.Errorf("E2EScope matches = %v, want none for an unlisted package", matches)
		}
	})
}

func TestS_336_ChangedFilesSeesIgnoredSubmodule(t *testing.T) {
	workflow := realE2EWorkflow(t)
	dir := t.TempDir()
	gitCmd(t, dir, "init", "-q", "-b", "main")
	gitCmd(t, dir, "config", "user.email", "scope336@example.com")
	gitCmd(t, dir, "config", "user.name", "scope 336 test")
	gitCmd(t, dir, "config", "commit.gpgsign", "false")
	writeFileT(t, dir, ".github/workflows/e2e.yml", workflow)
	writeFileT(t, dir, "README.md", "# test\n")
	gitCmd(t, dir, "add", "-A")
	gitCmd(t, dir, "commit", "-q", "-m", "base")
	baseSHA := gitCmd(t, dir, "rev-parse", "HEAD")

	gitCmd(t, dir, "checkout", "-q", "-b", "pr")
	writeFileT(t, dir, ".gitmodules", "[submodule \"sub\"]\n\tpath = web/sub\n\turl = https://example.invalid/sub.git\n\tignore = all\n")
	gitCmd(t, dir, "add", ".gitmodules")
	gitCmd(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+baseSHA+",web/sub")
	gitCmd(t, dir, "commit", "-q", "-m", "add ignored submodule")
	prSHA := gitCmd(t, dir, "rev-parse", "HEAD")
	gitCmd(t, dir, "checkout", "-q", "main")
	gitCmd(t, dir, "merge", "-q", "--no-ff", "--no-edit", "pr")

	r := &runner{ctx: context.Background(), dir: dir, env: os.Environ(), stdout: io.Discard, stderr: io.Discard}
	files, err := r.changedFiles("HEAD^1")
	if err != nil {
		t.Fatalf("changedFiles: %v", err)
	}
	foundSubmodule := false
	for _, f := range files {
		if f == "web/sub" {
			foundSubmodule = true
		}
	}
	if !foundSubmodule {
		t.Errorf("changedFiles = %v, want it to list web/sub despite .gitmodules ignore = all", files)
	}

	matches, err := E2EScope(context.Background(), dir, prSHA, filepath.Join(dir, ".github", "workflows", "e2e.yml"))
	if err != nil {
		t.Fatalf("E2EScope: %v", err)
	}
	want := []PathMatch{{Path: "web/sub", Pattern: "web/**"}}
	if !reflect.DeepEqual(matches, want) {
		t.Errorf("E2EScope matches = %v, want %v (verdict run)", matches, want)
	}
}
