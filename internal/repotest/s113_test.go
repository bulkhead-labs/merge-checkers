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

// S-72-4: mirror exporter docs/status/change-log/open-items assertions and no
// mc dev default process/role changes (dev database role mc_mirror is
// provisioned with the other runtime roles; no mirror process/service or
// credentials by default).
func TestS_113_S_72_4_MirrorExporterDocsStatusIsolationAndNoDevChanges(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range []string{
		filepath.Join("db", "migrations", "00019_event_mirror.sql"),
		filepath.Join("db", "queries", "mirror.sql"),
		filepath.Join("internal", "store", "queries", "mirror.sql.go"),
		filepath.Join("internal", "settings", "mirror.go"),
		filepath.Join("cmd", "mc", "mirror.go"),
		filepath.Join("internal", "mirror", "exporter.go"),
		filepath.Join("internal", "mirror", "partwriter.go"),
		filepath.Join("internal", "mirror", "reconcile.go"),
	} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}
	migration := readRepoFile(t, filepath.Join("db", "migrations", "00019_event_mirror.sql"))
	for _, want := range []string{
		"CREATE TABLE public.mirror_state",
		"org_id text PRIMARY KEY",
		"last_seq bigint NOT NULL DEFAULT 0 CHECK (last_seq >= 0)",
		"last_hash bytea NOT NULL CHECK (octet_length(last_hash) = 32)",
		"consecutive_failures integer NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0)",
		"REVOKE ALL ON TABLE public.mirror_state FROM PUBLIC, mc_app, mc_signer, mc_mirror",
		"GRANT SELECT ON TABLE public.mirror_state TO mc_app",
		"GRANT SELECT, INSERT, UPDATE ON TABLE public.mirror_state TO mc_mirror",
		"GRANT SELECT ON TABLE public.events, public.event_heads TO mc_mirror",
	} {
		if !strings.Contains(migration, want) {
			t.Errorf("00019_event_mirror.sql missing %q", want)
		}
	}
	if strings.Contains(migration, "DELETE ON") || strings.Contains(migration, "GRANT DELETE") {
		t.Error("migration grants DELETE on mirror_state")
	}
	mirrorQueries := readRepoFile(t, filepath.Join("db", "queries", "mirror.sql"))
	for _, want := range []string{
		"-- name: EnsureMirrorState", "-- name: GetMirrorState",
		"-- name: AdvanceMirrorState", "-- name: RecordMirrorFailure",
		"-- name: MarkMirrorHealthy",
		"WHERE org_id = $1 AND last_seq = $7",
	} {
		if !strings.Contains(mirrorQueries, want) {
			t.Errorf("mirror.sql missing %q", want)
		}
	}
	if strings.Contains(strings.ToUpper(mirrorQueries), "DELETE") {
		t.Error("mirror.sql contains DELETE")
	}

	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"migration `00019_event_mirror.sql` lands `mirror_state`",
		"`internal/mirror` implements the exporter (#113)",
		"internal/mirror/       exporter built (#113)",
		"mc_mirror",
		"mirror_state",
		"`mc mirror`",
		"slice 3 is now built in #113",
		"deployment/runbook, IAM policy templates and pinned compose mirror profiles built (#115",
		"slice 4 (#114) is built",
		"(#114)",
		"#115",
		"M4 remains Planned",
		"`mc dev`\n  default process roles/provisioning are unchanged",
		"its database role\n  `mc_mirror` is provisioned with the other runtime roles",
		"no mirror process/service and creates no mirror credentials by default",
		"short-lived advisory-locked exporter sessions per org",
		"metadata-only segment planning plus one-row-at-a-time streaming",
		"M4 mirror slice 3 exporter, role and state built (#113, closes #113)",
		"optional mirror exporter/role + migration 00019_event_mirror.sql/mc_mirror/mirror_state built (#113",
		"no normative change",
		"blocking check none",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	for _, stale := range []string{
		"migration `00019_event_mirror.sql` proposed, not landed",
		"mirror_state`/`mc_mirror` design accepted (#72); `internal/mirror/format` implements the `mc-event-mirror-v1` Parquet/JCS manifest/anchor format (#112, pure library; migration `00019_event_mirror.sql` proposed",
		"#72 design; not built",
		"design accepted #72; migration\n  `00019_event_mirror.sql` proposed, not landed",
		"no mirror role or credentials by default",
	} {
		if strings.Contains(tech, stale) {
			t.Errorf("docs/technical-design.md still contains stale %q", stale)
		}
	}
	changeLog := sectionText(tech, "## Change log")
	for _, want := range []string{
		"M4 mirror slice 3 exporter, role and state built (#113, closes #113)",
		"00019_event_mirror.sql",
		"internal/mirror",
		"loadMirrorS3Source",
		"pg_try_advisory_lock(hashtextextended('mc_mirror:'||org,0))",
		"S-72-1..4",
		"fresh security review pass",
		"no new dependencies",
		"no `mc dev`/compose/Makefile/CI changes",
	} {
		if !strings.Contains(changeLog, want) {
			t.Errorf("change log missing %q", want)
		}
	}
	spec := readRepoFile(t, filepath.Join("docs", "spec", "event-log-mirror.md"))
	for _, unchanged := range []string{"mc-event-mirror-v1", "00019_event_mirror.sql", "secrets/mirror.sops.yaml", "12afc19ae8a8ab96a857344628f6b196b2521ce75e0c2827b44755857d497126"} {
		if !strings.Contains(spec, unchanged) {
			t.Errorf("spec lost %q", unchanged)
		}
	}
	if strings.Contains(spec, "internal/s3") || strings.Contains(spec, "#113") {
		t.Error("spec was modified with implementation details")
	}

	// Scenario ids are present in the exporter/store/CLI/settings tests.
	testSources := ""
	for _, dir := range []string{
		filepath.Join(root, "internal", "mirror"),
		filepath.Join(root, "internal", "store"),
		filepath.Join(root, "internal", "settings"),
		filepath.Join(root, "cmd", "mc"),
	} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			testSources += string(data)
		}
	}
	for _, id := range []string{"S-72-1", "S-72-2", "S-72-3", "S-113"} {
		if !strings.Contains(testSources, id) {
			t.Errorf("no test carries scenario id %s", id)
		}
	}

	// Production code must not import the tests-only s3fake; cmd/mc may now
	// import internal/s3 for the mirror role, and internal/mirror must not
	// import cmd/mc, secrets, or tests-only fakes.
	module := "github.com/bulkhead-labs/merge-checkers/"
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
		inMirror := strings.HasPrefix(rel, "internal/mirror/") && !strings.HasPrefix(rel, "internal/mirror/format/")
		inCmd := strings.HasPrefix(rel, "cmd/mc/")
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(rel, "internal/s3/") && strings.HasPrefix(imp, module+"internal/s3/s3fake") {
				t.Errorf("%s imports tests-only s3fake", rel)
			}
			if inMirror {
				for _, forbidden := range []string{module + "cmd/mc", module + "internal/secrets", module + "internal/s3/s3fake", "github.com/getsops/sops"} {
					if strings.HasPrefix(imp, forbidden) {
						t.Errorf("%s imports forbidden dependency %s", rel, imp)
					}
				}
			}
			if inCmd && strings.HasPrefix(imp, module+"internal/s3/s3fake") {
				t.Errorf("%s imports tests-only s3fake", rel)
			}
			if strings.HasPrefix(rel, "internal/devstack/") && strings.HasPrefix(imp, module+"internal/mirror") {
				t.Errorf("%s imports mirror; mc dev default stack must stay unchanged", rel)
			}
			if rel == "cmd/mc/dev.go" && strings.Contains(imp, "internal/mirror") {
				t.Error("mc dev imports mirror; mc dev default roles must stay unchanged")
			}
		}
		if inMirror {
			// No bypass flags/env reads or delete API in mirror production.
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				name := strings.ToLower(fn.Name.Name)
				if strings.Contains(name, "bypass") || strings.Contains(name, "deletemirror") {
					t.Errorf("%s declares suspicious bypass/delete helper %s", rel, fn.Name.Name)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// go list -deps checks the exporter production dependency graph stays free
	// of s3fake and command/secrets packages.
	cmd := exec.Command("go", "list", "-deps", "./internal/mirror")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps ./internal/mirror: %v\n%s", err, out)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		dep := strings.TrimSpace(line)
		for _, forbidden := range []string{module + "internal/s3/s3fake", module + "internal/secrets", module + "cmd/mc"} {
			if strings.HasPrefix(dep, forbidden) {
				t.Errorf("go list -deps ./internal/mirror pulled forbidden %s", dep)
			}
		}
	}
}
