//go:build mirrore2e

package mirror

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

var (
	mcBin       string
	repoRootDir string
)

// Pinned image references used by the mirror-e2e compose profile. These are
// the approved pins (issue #115, Abdul approval 2026-12-22); the compose file
// repeats them and repotest s115 asserts both stay tag+digest pinned.
const (
	pinnedSiloImage       = "pgsty/silo:RELEASE.2026-12-16T00-00-00Z@sha256:e4c99e238f95c277084ff4ea3d1767cda5cd53739d1405d86f5bb6cfa5022d8f"
	pinnedMcliImage       = "pgsty/mc:RELEASE.2026-12-16T00-00-00Z@sha256:6dbd022bd3c11bad8242646240b8fcd28f6facc1121b3616f6d0a49771f05080"
	pinnedClickHouseImage = "clickhouse/clickhouse-server:25.8.33.6@sha256:0152dd511befe6a2c2ef53e930726179669b08116da78500b37c51c96ff5ee77"
)

func TestMain(m *testing.M) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		fmt.Fprintln(os.Stderr, "e2e/mirror: runtime.Caller failed")
		os.Exit(1)
	}
	repoRootDir = filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	parent := filepath.Join(repoRootDir, ".mc", "mirror-e2e")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "e2e/mirror: create state parent: %v\n", err)
		os.Exit(1)
	}
	dir, err := os.MkdirTemp(parent, "bin-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e/mirror: make temp dir: %v\n", err)
		os.Exit(1)
	}
	mcBin = filepath.Join(dir, "mc")
	build := exec.Command("go", "build", "-trimpath", "-o", mcBin, "./cmd/mc")
	build.Dir = repoRootDir
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e/mirror: build mc: %v\n%s\n", err, out)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
