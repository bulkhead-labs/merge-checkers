package repotest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestS_72_4_MirrorFormatDocsStatusNoBypass(t *testing.T) {
	spec := readRepoFile(t, filepath.Join("docs", "spec", "event-log-mirror.md"))
	for _, want := range []string{
		"`internal/mirror/format/testdata/small-v1.parquet`",
		"writer reproduces it\nbyte-for-byte",
		"placeholder object hash `ddcfa651...`",
		"hashes below",
		"12afc19ae8a8ab96a857344628f6b196b2521ce75e0c2827b44755857d497126",
		"855de7a32d21cde0164777658e92d96499021548155857fa8ad0a95dcf4df22e",
		"`MaxPageBytes`, `MaxPageHeaderBytes`, `MaxPagesPerChunk`",
		"`MaxRowGroupsPerSegment`",
		"Reader/verifier page safety bounds",
		"Reader/verifier footer safety bounds",
		"DATA_PAGE_V2` + `PLAIN`",
		"5a8fb6654347ee0e9bb000e3e895d6e21ca86c577c489eba23487dbef3004737",
	} {
		if !strings.Contains(spec, want) {
			t.Errorf("docs/spec/event-log-mirror.md missing %q", want)
		}
	}
	if strings.Contains(spec, "will be\ncommitted with the format implementation tests") || strings.Contains(spec, "will be committed with the format implementation tests") {
		t.Error("docs/spec/event-log-mirror.md still says the binary fixture is not committed")
	}

	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"parquet-go `v0.34.0`",
		"Apache-2.0",
		"pure Go, no cgo",
		"mirror format package built (#112",
		"landed in #112",
		"remaining M4 slices",
		"internal/mirror/format/  built (#112)",
		"Mirror format package (#112, closes #112)",
		"parquet-go v0.34.0",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	for _, stale := range []string{
		"planned M4 optional S3/WORM event-log mirror format/exporter/verify",
		"no mirror code, migration",
		"Nothing in #72 is implemented yet (docs-only PR).",
		"a vetted Go Parquet writer for the optional event-log mirror (#72 design; dependency chosen/reviewed in the format issue)",
	} {
		if strings.Contains(tech, stale) {
			t.Errorf("docs/technical-design.md still contains stale %q", stale)
		}
	}
	changeLog := sectionText(tech, "## Change log")
	for _, want := range []string{
		"Mirror format package (#112, closes #112)",
		"parquet-go/parquet-go v0.34.0",
		"small-v1.parquet",
		"5a8fb6654347ee0e9bb000e3e895d6e21ca86c577c489eba23487dbef3004737",
		"internal/events and internal/jcs unchanged",
		"pre-scans every Parquet page header",
		"ErrManifestInvalid",
		"ErrAnchorInvalid",
		"fix round 2",
		"DATA_PAGE_V2` + `PLAIN",
		"MaxRowGroupsPerSegment",
		"footer pre-scan",
		"fresh review round 3 pending",
	} {
		if !strings.Contains(changeLog, want) {
			t.Errorf("docs/technical-design.md Change log missing %q", want)
		}
	}

	goMod := readRepoFile(t, "go.mod")
	if !strings.Contains(goMod, "github.com/parquet-go/parquet-go v0.34.0") {
		t.Error("go.mod missing pinned parquet-go v0.34.0")
	}
	if _, err := os.Stat(filepath.Join(repoRoot(t), "internal", "mirror", "format", "testdata", "small-v1.parquet")); err != nil {
		t.Errorf("missing committed Parquet fixture: %v", err)
	}

	// The pure format library has no environment, network, filesystem-secret,
	// subprocess, flag or storage bypass surface.
	entries, err := os.ReadDir(filepath.Join(repoRoot(t), "internal", "mirror", "format"))
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasSuffix(name, "_test.go") || !strings.HasSuffix(name, ".go") {
			continue
		}
		checked++
		src := readRepoFile(t, filepath.Join("internal", "mirror", "format", name))
		for _, banned := range []string{
			`"os"`, `"net/`, `"os/exec"`, `"database/sql"`, `"flag"`, `"internal/secrets"`,
			"os.Getenv", "os.Args", "SOPS_AGE_KEY",
		} {
			if strings.Contains(src, banned) {
				t.Errorf("internal/mirror/format/%s contains forbidden surface %q", name, banned)
			}
		}
	}
	if checked < 8 {
		t.Fatalf("scanned only %d format source files", checked)
	}
}
