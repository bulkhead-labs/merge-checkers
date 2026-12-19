package pgcluster

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestS_19_1_EnsureBinariesFetchCacheAndVerify(t *testing.T) {
	jar, sha := buildSyntheticJar(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(jar)
	}))
	defer srv.Close()

	cache := t.TempDir()
	opts := binaryOptions{
		CacheBase: cache,
		Version:   "18.7.0",
		Arch:      "test",
		JarURL:    srv.URL + "/postgres.jar",
		SHA256:    sha,
	}

	t.Run("wrong sha256 is rejected before extraction", func(t *testing.T) {
		bad := opts
		bad.Arch = "badsha"
		bad.SHA256 = strings.Repeat("0", 64)
		if _, err := ensureBinaries(context.Background(), bad); err == nil {
			t.Fatal("ensureBinaries accepted a jar with the wrong sha256")
		} else if !strings.Contains(err.Error(), "sha256") {
			t.Fatalf("error = %v, want a sha256 mismatch", err)
		}
		if _, err := os.Stat(filepath.Join(cache, "18.7.0-badsha")); !os.IsNotExist(err) {
			t.Fatalf("bad jar left an extracted cache directory: %v", err)
		}
	})

	t.Run("extracts once with eight concurrent fetch attempts", func(t *testing.T) {
		hits.Store(0)
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		wantDir := filepath.Join(cache, "18.7.0-test", "bin")
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				dir, err := ensureBinaries(context.Background(), opts)
				if err != nil {
					errs <- err
					return
				}
				if dir != wantDir {
					errs <- fmt.Errorf("bin dir = %s, want %s", dir, wantDir)
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Errorf("ensureBinaries: %v", err)
		}
		if got := hits.Load(); got != 1 {
			t.Errorf("downloads = %d, want exactly 1", got)
		}

		marker, err := os.ReadFile(filepath.Join(cache, "18.7.0-test", ".ok"))
		if err != nil {
			t.Fatalf("read .ok marker: %v", err)
		}
		if strings.TrimSpace(string(marker)) != sha {
			t.Errorf(".ok marker = %q, want %s", strings.TrimSpace(string(marker)), sha)
		}
		info, err := os.Stat(filepath.Join(wantDir, "postgres"))
		if err != nil {
			t.Fatalf("stat extracted postgres: %v", err)
		}
		if info.Mode().Perm()&0o111 == 0 {
			t.Errorf("extracted postgres mode = %o, want executable", info.Mode().Perm())
		}
		if _, err := os.Stat(filepath.Join(cache, "18.7.0-test", "share", "data.txt")); err != nil {
			t.Errorf("extracted share/data.txt missing: %v", err)
		}
		link, err := os.Readlink(filepath.Join(cache, "18.7.0-test", "lib", "libx.so"))
		if err != nil || link != "libx.so.1" {
			t.Errorf("extracted symlink = %q, %v; want libx.so.1", link, err)
		}
		for _, entry := range mustReadDir(t, cache) {
			if strings.HasPrefix(entry, ".") && entry != ".lock" {
				t.Errorf("leftover temporary cache entry %q", entry)
			}
		}
	})

	t.Run("second fetch is offline", func(t *testing.T) {
		srv.Close()
		dir, err := ensureBinaries(context.Background(), opts)
		if err != nil {
			t.Fatalf("offline ensureBinaries: %v", err)
		}
		if dir != filepath.Join(cache, "18.7.0-test", "bin") {
			t.Errorf("bin dir = %s", dir)
		}
	})
}

func TestS_19_1_AbsoluteSymlinkIsRejected(t *testing.T) {
	jar, sha := buildSyntheticJarWith(t, []syntheticTarEntry{
		{name: "lib/evil", mode: 0o777, link: "/etc/passwd", typ: tar.TypeSymlink},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(jar)
	}))
	defer srv.Close()

	cache := t.TempDir()
	opts := binaryOptions{
		CacheBase: cache,
		Version:   "18.7.0",
		Arch:      "abs-symlink",
		JarURL:    srv.URL + "/postgres.jar",
		SHA256:    sha,
	}
	dir, err := ensureBinaries(context.Background(), opts)
	if err == nil {
		t.Fatalf("ensureBinaries accepted an absolute symlink entry (dir %s)", dir)
	}
	if !strings.Contains(err.Error(), "symlink") || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("error = %v, want absolute symlink rejection", err)
	}
	if _, err := os.Stat(filepath.Join(cache, "18.7.0-abs-symlink")); !os.IsNotExist(err) {
		t.Fatalf("rejected jar left an extracted cache directory: %v", err)
	}
	for _, entry := range mustReadDir(t, cache) {
		if strings.HasPrefix(entry, ".extract-") {
			t.Errorf("rejected jar left extraction staging dir %q", entry)
		}
	}
}

func mustReadDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Name()
	}
	return out
}

func TestS_19_1_RealClusterIsSocketOnlyAndPrivate(t *testing.T) {
	xdg := shortXDG(t)
	base := newUnitBase(t, "s19-1")
	stateDir := filepath.Join(base, "state")
	c := startClusterT(t, stateDir, true)

	absState, err := filepath.Abs(stateDir)
	if err != nil {
		t.Fatalf("abs state dir: %v", err)
	}
	sum := sha256.Sum256([]byte(absState))
	wantSock := filepath.Join(xdg, "mc-"+hex.EncodeToString(sum[:])[:12])
	if c.SocketDir() != wantSock {
		t.Errorf("SocketDir = %s, want %s", c.SocketDir(), wantSock)
	}
	if !strings.HasPrefix(c.SocketDir(), xdg+string(os.PathSeparator)+"mc-") {
		t.Errorf("SocketDir = %s, want under %s/mc-<hash>", c.SocketDir(), xdg)
	}
	info, err := os.Lstat(c.SocketDir())
	if err != nil {
		t.Fatalf("stat socket dir: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("socket dir mode = %o, want 0700", info.Mode().Perm())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		t.Errorf("socket dir owner uid = %v, want %d", info.Sys(), os.Getuid())
	}
	sockPath := filepath.Join(c.SocketDir(), ".s.PGSQL.5432")
	if len(sockPath) > 107 {
		t.Errorf("socket path %q is %d bytes, want <= 107", sockPath, len(sockPath))
	}
	sinfo, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("stat socket file: %v", err)
	}
	if sinfo.Mode().Perm() != 0o700 {
		t.Errorf("socket file mode = %o, want 0700", sinfo.Mode().Perm())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, c.DSN("postgres"))
	if err != nil {
		t.Fatalf("connect over socket: %v", err)
	}
	defer conn.Close(context.Background())

	var listen string
	if err := conn.QueryRow(ctx, "SHOW listen_addresses").Scan(&listen); err != nil {
		t.Fatalf("SHOW listen_addresses: %v", err)
	}
	if listen != "" {
		t.Errorf("listen_addresses = %q, want empty (no TCP listener)", listen)
	}

	rows, err := conn.Query(ctx, "SELECT type, auth_method FROM pg_hba_file_rules ORDER BY line_number")
	if err != nil {
		t.Fatalf("pg_hba_file_rules: %v", err)
	}
	type rule struct{ kind, auth string }
	var rules []rule
	for rows.Next() {
		var r rule
		if err := rows.Scan(&r.kind, &r.auth); err != nil {
			t.Fatalf("scan pg_hba rule: %v", err)
		}
		rules = append(rules, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("pg_hba_file_rules rows: %v", err)
	}
	if len(rules) != 1 || rules[0].kind != "local" || rules[0].auth != "trust" {
		t.Errorf("pg_hba_file_rules = %+v, want only one local trust rule", rules)
	}
	hba, err := os.ReadFile(filepath.Join(stateDir, "pg", "data", "pg_hba.conf"))
	if err != nil {
		t.Fatalf("read pg_hba.conf: %v", err)
	}
	if string(hba) != "local all all trust\n" {
		t.Errorf("pg_hba.conf = %q, want exactly local trust", string(hba))
	}

	binDir, err := EnsureBinaries(context.Background())
	if err != nil {
		t.Fatalf("EnsureBinaries: %v", err)
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", c.PID()))
	if err != nil {
		t.Fatalf("read /proc/%d/exe: %v", c.PID(), err)
	}
	if !samePath(exe, filepath.Join(binDir, "postgres")) {
		t.Errorf("/proc/%d/exe = %s, want cached %s", c.PID(), exe, filepath.Join(binDir, "postgres"))
	}

	cfg, err := pgx.ParseConfig(c.DSN("postgres"))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if cfg.Host != c.SocketDir() || cfg.Port != 5432 || cfg.User != "postgres" || cfg.Database != "postgres" {
		t.Errorf("DSN parsed to host=%q port=%d user=%q db=%q", cfg.Host, cfg.Port, cfg.User, cfg.Database)
	}
}
