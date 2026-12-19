package pgcluster

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ulikunitz/xz"
)

var unitSeq atomic.Uint64

func testRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("cannot find go.mod above test working directory")
		}
		dir = parent
	}
}

// newUnitBase returns a unique directory under the worktree's gitignored .mc,
// with a cleanup that removes it.
func newUnitBase(t *testing.T, name string) string {
	t.Helper()
	root := testRepoRoot(t)
	base := filepath.Join(root, ".mc", fmt.Sprintf("unit-%d-%s-%d", os.Getpid(), name, unitSeq.Add(1)))
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatalf("create unit base: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	return base
}

// nonTempUnitBase is newUnitBase when the checkout is outside os.TempDir.
// If the checkout itself lives under os.TempDir (for example a review clone in
// /tmp), <repo>/.mc is under temp too, so this relocates the test state to a
// non-temp directory to keep the S-19-3 "state is not under os.TempDir"
// assertion meaningful.
func nonTempUnitBase(t *testing.T, name string) string {
	t.Helper()
	base := newUnitBase(t, name)
	temp := filepath.Clean(os.TempDir())
	if !underDir(base, temp) {
		return base
	}
	candidates := []string{"/var/tmp"}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, home)
	}
	for _, root := range candidates {
		if root == "" {
			continue
		}
		absRoot, err := filepath.Abs(root)
		if err != nil || absRoot == temp || underDir(absRoot, temp) {
			continue
		}
		dir, err := os.MkdirTemp(absRoot, "mc-"+name+"-")
		if err != nil {
			continue
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		return dir
	}
	t.Fatalf("cannot create a test state directory outside os.TempDir() (%s)", temp)
	return ""
}

func startClusterT(t *testing.T, stateDir string, temporary bool) *Cluster {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	c, err := Start(ctx, Config{StateDir: stateDir, Temporary: temporary})
	cancel()
	if err != nil {
		t.Fatalf("Start(%s): %v", stateDir, err)
	}
	t.Cleanup(func() {
		sctx, scancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer scancel()
		if err := c.Stop(sctx); err != nil {
			t.Errorf("Stop(%s): %v", stateDir, err)
		}
	})
	return c
}

func shortXDG(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(os.TempDir(), "mc-xdg-")
	if err != nil {
		t.Fatalf("create XDG_RUNTIME_DIR: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("XDG_RUNTIME_DIR", dir)
	return dir
}

func underDir(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

type syntheticTarEntry struct {
	name string
	mode int64
	body string
	link string
	typ  byte
}

func buildSyntheticJar(t *testing.T) ([]byte, string) {
	t.Helper()
	return buildSyntheticJarWith(t, nil)
}

func buildSyntheticJarWith(t *testing.T, extra []syntheticTarEntry) ([]byte, string) {
	t.Helper()
	var xzBuf bytes.Buffer
	xzWriter, err := xz.NewWriter(&xzBuf)
	if err != nil {
		t.Fatalf("xz.NewWriter: %v", err)
	}
	tw := tar.NewWriter(xzWriter)
	entries := []syntheticTarEntry{
		{name: "bin", mode: 0o755, typ: tar.TypeDir},
		{name: "bin/initdb", mode: 0o755, body: "#!/bin/sh\nexit 0\n", typ: tar.TypeReg},
		{name: "bin/postgres", mode: 0o755, body: "#!/bin/sh\nexit 0\n", typ: tar.TypeReg},
		{name: "share", mode: 0o755, typ: tar.TypeDir},
		{name: "share/data.txt", mode: 0o644, body: "synthetic\n", typ: tar.TypeReg},
		{name: "lib", mode: 0o755, typ: tar.TypeDir},
		{name: "lib/libx.so.1", mode: 0o644, body: "lib\n", typ: tar.TypeReg},
		{name: "lib/libx.so", mode: 0o777, link: "libx.so.1", typ: tar.TypeSymlink},
	}
	entries = append(entries, extra...)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: e.mode, Typeflag: e.typ, Linkname: e.link}
		if e.typ == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar.WriteHeader(%s): %v", e.name, err)
		}
		if e.typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("tar.Write(%s): %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := xzWriter.Close(); err != nil {
		t.Fatalf("close xz: %v", err)
	}

	var jarBuf bytes.Buffer
	zw := zip.NewWriter(&jarBuf)
	w, err := zw.Create("postgres-linux-test.txz")
	if err != nil {
		t.Fatalf("zip.Create: %v", err)
	}
	if _, err := w.Write(xzBuf.Bytes()); err != nil {
		t.Fatalf("zip.Write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	jar := jarBuf.Bytes()
	sum := sha256.Sum256(jar)
	return jar, hex.EncodeToString(sum[:])
}

func connectSoon(ctx context.Context, dsn string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		attemptCtx, cancel := context.WithTimeout(ctx, time.Second)
		conn, err := pgx.Connect(attemptCtx, dsn)
		if err == nil {
			var one int
			err = conn.QueryRow(attemptCtx, "SELECT 1").Scan(&one)
			_ = conn.Close(attemptCtx)
			cancel()
			if err == nil && one == 1 {
				return nil
			}
		} else {
			cancel()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("database did not become ready: %v", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func dsnForSock(sockDir, dbname string) string {
	return fmt.Sprintf("host=%s port=5432 user=postgres dbname=%s sslmode=disable",
		conninfoValue(sockDir), conninfoValue(dbname))
}
