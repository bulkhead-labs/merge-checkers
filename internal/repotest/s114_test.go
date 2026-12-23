package repotest

import (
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

// S-114-7: docs/status/changelog/repotest and no-bypass/no-new-API assertions.
func TestS_114_7_MirrorVerifyWatcherDoctorDocsAndIsolation(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range []string{
		filepath.Join("internal", "audit", "mirror.go"),
		filepath.Join("internal", "mirror", "verify", "verify.go"),
		filepath.Join("internal", "alerts", "sender.go"),
		filepath.Join("internal", "mirror", "watch", "watch.go"),
		filepath.Join("internal", "doctor", "host.go"),
		filepath.Join("internal", "repotest", "s114_test.go"),
	} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}

	spec := readRepoFile(t, filepath.Join("docs", "spec", "event-log-mirror.md"))
	for _, want := range []string{
		"mc audit verify --mirror",
		"mirror_bucket_prerequisite",
		"10,000 manifests",
		"10,000 anchors",
		"20,000 segment objects",
		"anonymous unlinked mode-0600 temporary spool file",
		"TMPDIR",
		"256 MiB",
		"first_bad_seq=0",
		"mirror_orphan_object_key",
		"mirror_duplicate_segment_key",
		"verify:<reason>",
		"mirror_state_inconsistent",
		"30-second River periodic job",
		"reads only Postgres",
		"never accesses S3",
		"MC_MIRROR_ALERT_FAILURES",
		"1 to 1000",
		"MC_MIRROR_ALERT_LAG",
		"1 s to 24 h",
		"verification_failure",
		"consecutive_failures",
		"trigger changes",
		"resets only after a clean evaluation",
		"30 s to 5 minutes",
		"at-least-once",
		"alert_webhook_url",
		"alert_webhook_secret",
		"keeps log-only mode",
		"X-MC-Signature-256: sha256=",
		"User-Agent: mc\nalerts/1",
		"X-MC-Event: mirror.lag",
		"X-MC-Delivery",
		"HMAC-SHA256(secret, exact body)",
		"verify_reason",
		"4 KiB",
		"10-second",
		"TLS 1.2+",
		"mc-doctor-host-v1",
		"BUCKET`, `CONFIG`, `EGRESS`, `REACHABLE",
		"not configured (optional)",
		"never writes to S3",
		"No-argument `mc doctor` prints the\ncore-report usage and exits 2",
	} {
		if !strings.Contains(spec, want) {
			t.Errorf("docs/spec/event-log-mirror.md missing %q", want)
		}
	}
	for _, banned := range []string{"internal/s3", "#111", "#113"} {
		if strings.Contains(spec, banned) {
			t.Errorf("docs/spec/event-log-mirror.md contains %q", banned)
		}
	}

	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"M4 mirror slice 4 verification, watcher alert and host doctor built (#114, closes #114)",
		"internal/alerts/",
		"internal/doctor/",
		"internal/mirror/verify",
		"internal/mirror/watch",
		"mc-doctor-host-v1",
		"alert_webhook_url",
		"alert_webhook_secret",
		"Slice 4 is built in #114",
		"slice 5 (#115) is built",
		"M4 remains Planned",
		"blocking check none",
		"no new dependencies",
		"fresh security review pass",
		"tests 3014 passed, 0 skipped",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	if strings.Contains(tech, "verify/deploy remain planned") {
		t.Error("docs/technical-design.md still has stale verify/deploy wording")
	}
	if !strings.Contains(sectionText(tech, "## Change log"), "M4 mirror slice 4") {
		t.Error("change log missing #114 row")
	}
	if !strings.Contains(sectionText(tech, "## Open items"), "Nothing else in #72 is implemented yet beyond slices 1..5") {
		t.Error("open items not updated for slice 4")
	}
	product := readRepoFile(t, "docs/product.md")
	if !strings.Contains(product, "| Mirror lag | The off-host event-log mirror is behind, unreachable, or failed verification |") {
		t.Error("product.md Mirror lag row changed")
	}

	// All S-114 scenario ids are carried by tests.
	testIDs := map[string]bool{}
	for _, dir := range []string{
		filepath.Join(root, "internal", "audit"),
		filepath.Join(root, "internal", "alerts"),
		filepath.Join(root, "internal", "doctor"),
		filepath.Join(root, "internal", "mirror", "verify"),
		filepath.Join(root, "internal", "mirror", "watch"),
		filepath.Join(root, "internal", "settings"),
		filepath.Join(root, "internal", "repotest"),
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
			for _, id := range []string{"S-114-1", "S-114-2", "S-114-3", "S-114-4", "S-114-5", "S-114-6", "S-114-7"} {
				if strings.Contains(string(data), "Test"+strings.ReplaceAll(id, "-", "_")) || strings.Contains(string(data), id) {
					testIDs[id] = true
				}
			}
		}
	}
	for _, id := range []string{"S-114-1", "S-114-2", "S-114-3", "S-114-4", "S-114-5", "S-114-6", "S-114-7"} {
		if !testIDs[id] {
			t.Errorf("no test carries scenario id %s", id)
		}
	}

	// No new API/OpenAPI/UI/MCP surface and no new external dependencies.
	if strings.Contains(readRepoFile(t, "api/openapi.yaml"), "mirror") {
		t.Error("api/openapi.yaml gained a mirror surface")
	}
	for _, dir := range []string{filepath.Join("web", "src"), filepath.Join("internal", "mcp")} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if strings.HasSuffix(path, ".go") || strings.HasSuffix(path, ".ts") || strings.HasSuffix(path, ".tsx") {
				data, _ := os.ReadFile(path)
				if strings.Contains(strings.ToLower(string(data)), "mirror.lag") || strings.Contains(string(data), "mc-doctor-host-v1") {
					t.Errorf("UI/MCP gained mirror doctor/alert surface in %s", path)
				}
			}
			return nil
		})
	}
	goMod := readRepoFile(t, "go.mod")
	for _, banned := range []string{"minio", "clickhouse"} {
		if strings.Contains(strings.ToLower(goMod), banned) {
			t.Errorf("go.mod added unexpected dependency %q", banned)
		}
	}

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
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(rel, "internal/s3/") && strings.HasPrefix(imp, module+"internal/s3/s3fake") {
				t.Errorf("%s imports tests-only s3fake", rel)
			}
			if (strings.HasPrefix(rel, "internal/alerts/") || strings.HasPrefix(rel, "internal/mirror/verify/") || strings.HasPrefix(rel, "internal/mirror/watch/") || strings.HasPrefix(rel, "internal/doctor/")) &&
				(imp == module+"internal/secrets" || strings.HasPrefix(imp, module+"internal/secrets/") || imp == module+"cmd/mc") {
				t.Errorf("%s imports forbidden %s", rel, imp)
			}
			if strings.HasPrefix(rel, "internal/doctor/") && strings.Contains(imp, "getsops") {
				t.Errorf("%s imports SOPS", rel)
			}
		}
		if rel == "internal/doctor/host.go" {
			src := readRepoFile(t, rel)
			for _, banned := range []string{"PutObject(", "DeleteObject", "PutObjectRetention", "PutObjectLegalHold", "AbortMultipartUpload"} {
				if strings.Contains(src, banned) {
					t.Errorf("doctor host source contains write operation %q", banned)
				}
			}
		}
		for _, relCheck := range []string{"internal/alerts/sender.go", "internal/mirror/verify/verify.go", "internal/mirror/watch/watch.go", "internal/doctor/host.go"} {
			if rel == relCheck {
				src := readRepoFile(t, rel)
				banned := []string{"MC_MIRROR_SKIP", "skip_verify", "s3fake", "SOPS_AGE_KEY"}
				if rel != "internal/doctor/host.go" {
					banned = append(banned, "os.Getenv")
				}
				for _, b := range banned {
					if strings.Contains(src, b) {
						t.Errorf("%s contains forbidden bypass/secret surface %q", rel, b)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, pkg := range []struct {
		path      string
		noS3      bool
		forbidden []string
	}{
		{"./internal/mirror/watch", true, []string{module + "internal/s3", module + "internal/secrets", module + "cmd/mc", "github.com/getsops/"}},
		{"./internal/alerts", true, []string{module + "internal/s3", module + "internal/secrets", module + "cmd/mc", "github.com/getsops/"}},
		{"./internal/mirror/verify", false, []string{module + "internal/secrets", module + "cmd/mc", "github.com/getsops/"}},
		{"./internal/doctor", false, []string{module + "internal/secrets", module + "cmd/mc", "github.com/getsops/"}},
		{"./internal/audit", false, []string{module + "internal/secrets", module + "cmd/mc", "github.com/getsops/", module + "internal/s3/s3fake"}},
	} {
		cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", pkg.path)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go list -deps %s: %v\n%s", pkg.path, err, out)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			dep := strings.TrimSpace(line)
			for _, bad := range pkg.forbidden {
				if strings.HasPrefix(dep, bad) {
					t.Errorf("%s depends on forbidden %s", pkg.path, dep)
				}
			}
			if strings.HasSuffix(dep, "/internal/s3/s3fake") {
				t.Errorf("%s depends on tests-only s3fake", pkg.path)
			}
		}
	}
}
