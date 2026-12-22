package repotest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestS_111_8_S3DocsStatusChangelogAndIsolation(t *testing.T) {
	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"internal/s3/",
		"internal/s3/s3fake/",
		"stdlib SigV4 S3 client + loopback fake S3 test double built (#111)",
		"S3 SigV4 client",
		"loopback fake S3",
		"format/exporter/verify/deploy remain",
		"Slice 1 is built in #111",
		"#111 built slice 1",
		"M4 mirror slice 1 built",
		"no blocking condition",
		"no normative change",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	changeLog := sectionText(tech, "## Change log")
	for _, want := range []string{
		"M4 mirror slice 1 built",
		"#111",
		"[event-log mirror design](spec/event-log-mirror.md)",
		"[Stack and repo layout]",
		"[Architecture and trust boundaries]",
		"fresh security review pass",
	} {
		if !strings.Contains(changeLog, want) {
			t.Errorf("docs/technical-design.md change log missing %q", want)
		}
	}
	openItems := sectionText(tech, "## Open items")
	for _, want := range []string{
		"Off-host event-log mirror implementation and M4 executable/nightly tests",
		"MinIO + ClickHouse",
		"#111 built slice 1",
		"Nothing else in #72 is implemented yet",
	} {
		if !strings.Contains(openItems, want) {
			t.Errorf("docs/technical-design.md open items missing %q", want)
		}
	}
	// The approved mirror spec is normative and unchanged by #111.
	spec := readRepoFile(t, filepath.Join("docs", "spec", "event-log-mirror.md"))
	for _, want := range []string{
		"mc-event-mirror-v1", "mc-event-mirror-manifest-v1", "mc-event-mirror-anchor-v1",
		"12afc19ae8a8ab96a857344628f6b196b2521ce75e0c2827b44755857d497126",
		"855de7a32d21cde0164777658e92d96499021548155857fa8ad0a95dcf4df22e",
	} {
		if !strings.Contains(spec, want) {
			t.Errorf("docs/spec/event-log-mirror.md lost approved assertion %q", want)
		}
	}
	if strings.Contains(spec, "internal/s3") || strings.Contains(spec, "#111") {
		t.Error("docs/spec/event-log-mirror.md was modified for implementation details")
	}

	root := repoRoot(t)
	module := "github.com/bulkhead-labs/merge-checkers/"

	// Every S-111 scenario id is present in tests.
	testSources := ""
	for _, dir := range []string{filepath.Join("internal", "s3"), filepath.Join("internal", "s3", "s3fake")} {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), "_test.go") {
				data, err := os.ReadFile(filepath.Join(root, dir, entry.Name()))
				if err != nil {
					t.Fatal(err)
				}
				testSources += string(data)
			}
		}
	}
	for _, id := range []string{"S-111-1", "S-111-2", "S-111-3", "S-111-4", "S-111-5", "S-111-6", "S-111-7", "S-111-8"} {
		if !strings.Contains(testSources, id) {
			t.Errorf("no S-111 test carries scenario id %s", id)
		}
	}

	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == ".mc" || name == "bin" || name == "node_modules" || name == "testdata" || name == "web" || name == "e2e" || name == "evals" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		inS3 := strings.HasPrefix(rel, "internal/s3/")
		inFake := strings.HasPrefix(rel, "internal/s3/s3fake/")
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if inS3 {
				for _, forbidden := range []string{
					"github.com/aws/", "github.com/getsops/sops",
					module + "cmd/mc", module + "internal/secrets",
					module + "internal/settings", module + "internal/models",
				} {
					if strings.HasPrefix(imp, forbidden) {
						t.Errorf("%s imports forbidden dependency %s", rel, imp)
					}
				}
				if imp == "os" || strings.HasPrefix(imp, "os/") || imp == "syscall" {
					t.Errorf("%s imports %s; s3 packages must not read env/files", rel, imp)
				}
				if !inFake && imp == "net/http/httptest" {
					t.Errorf("%s imports httptest in production s3 client", rel)
				}
				// Only stdlib or the module's own s3 packages are allowed.
				first := imp
				if i := strings.Index(first, "/"); i >= 0 {
					first = first[:i]
				}
				if strings.Contains(first, ".") && !strings.HasPrefix(imp, module+"internal/s3") {
					t.Errorf("%s imports non-stdlib dependency %s", rel, imp)
				}
			}
			if !inS3 && strings.HasPrefix(imp, module+"internal/s3/s3fake") {
				t.Errorf("%s imports tests-only s3fake", rel)
			}
			if strings.HasPrefix(rel, "cmd/mc/") && strings.HasPrefix(imp, module+"internal/s3") {
				t.Errorf("%s imports s3 package before the mirror CLI wiring issue", rel)
			}
		}
		if inS3 && !strings.HasSuffix(rel, "doc.go") {
			// The client exposes no delete/retention/legal-hold/bypass method.
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv == nil || fn.Name == nil {
					continue
				}
				if receiverTypeName(fn) != "Client" || !ast.IsExported(fn.Name.Name) {
					continue
				}
				lower := strings.ToLower(fn.Name.Name)
				if strings.Contains(lower, "delete") || strings.Contains(lower, "retention") ||
					strings.Contains(lower, "legalhold") || strings.Contains(lower, "bypass") {
					t.Errorf("%s declares forbidden Client method %s", rel, fn.Name.Name)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("go", "list", "-deps", "./internal/s3/...")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps ./internal/s3/...: %v\n%s", err, out)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		dep := strings.TrimSpace(line)
		for _, forbidden := range []string{
			"github.com/aws/aws-sdk-go",
			"github.com/getsops/sops",
			module + "cmd/mc",
			module + "internal/secrets",
			module + "internal/settings",
			module + "internal/models",
		} {
			if strings.HasPrefix(dep, forbidden) {
				t.Errorf("go list -deps ./internal/s3/... pulled forbidden %s", dep)
			}
		}
	}
}

func receiverTypeName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	switch t := fn.Recv.List[0].Type.(type) {
	case *ast.StarExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return id.Name
		}
	case *ast.Ident:
		return t.Name
	}
	return ""
}
