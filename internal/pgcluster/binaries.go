package pgcluster

import (
	"archive/tar"
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/ulikunitz/xz"
)

const (
	okMarkerName = ".ok"
	lockFileName = ".lock"
)

type binaryOptions struct {
	CacheBase string
	Version   string
	Arch      string
	JarURL    string
	SHA256    string
}

// EnsureBinaries makes sure the pinned PostgreSQL binaries for this platform
// are extracted in the local cache and returns the directory holding
// initdb and postgres. The first call downloads the jar from Maven Central;
// later calls use the cache without touching the network.
func EnsureBinaries(ctx context.Context) (string, error) {
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("pgcluster: only Linux is supported for now (got %s)", runtime.GOOS)
	}
	p, ok := pins[runtime.GOARCH]
	if !ok {
		return "", fmt.Errorf("pgcluster: no pinned Postgres binaries for linux/%s", runtime.GOARCH)
	}
	cacheBase, err := defaultCacheBase()
	if err != nil {
		return "", err
	}
	return ensureBinaries(ctx, binaryOptions{
		CacheBase: cacheBase,
		Version:   PostgresVersion,
		Arch:      runtime.GOARCH,
		JarURL:    jarURL(p),
		SHA256:    p.SHA256,
	})
}

func defaultCacheBase() (string, error) {
	base := os.Getenv("XDG_CACHE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", fmt.Errorf("pgcluster: cannot find home directory for cache: %v", err)
		}
		base = filepath.Join(home, ".cache")
	}
	return filepath.Join(base, "mc", "postgres"), nil
}

func ensureBinaries(ctx context.Context, opts binaryOptions) (string, error) {
	if opts.CacheBase == "" || opts.Version == "" || opts.Arch == "" || opts.JarURL == "" || opts.SHA256 == "" {
		return "", errors.New("pgcluster: incomplete binary fetch options")
	}
	if err := os.MkdirAll(opts.CacheBase, 0o755); err != nil {
		return "", fmt.Errorf("pgcluster: create cache directory: %w", err)
	}
	lockFile, err := os.OpenFile(filepath.Join(opts.CacheBase, lockFileName), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", fmt.Errorf("pgcluster: open cache lock: %w", err)
	}
	defer lockFile.Close()
	if err := acquireLock(ctx, lockFile); err != nil {
		return "", fmt.Errorf("pgcluster: lock cache: %w", err)
	}
	defer func() { _ = platformUnlock(lockFile) }()

	target := filepath.Join(opts.CacheBase, opts.Version+"-"+opts.Arch)
	if okMarker(target, opts.SHA256) && binariesPresent(target) {
		return filepath.Join(target, "bin"), nil
	}

	tmp, err := os.CreateTemp(opts.CacheBase, ".download-*")
	if err != nil {
		return "", fmt.Errorf("pgcluster: create download file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, opts.JarURL, nil)
	if err != nil {
		tmp.Close()
		return "", fmt.Errorf("pgcluster: build download request: %w", err)
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		tmp.Close()
		return "", fmt.Errorf("pgcluster: download %s: %w", opts.JarURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		tmp.Close()
		return "", fmt.Errorf("pgcluster: download %s: unexpected status %s", opts.JarURL, resp.Status)
	}
	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, hasher), resp.Body); err != nil {
		tmp.Close()
		return "", fmt.Errorf("pgcluster: download %s: %w", opts.JarURL, err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("pgcluster: close download: %w", err)
	}
	sum := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(sum, opts.SHA256) {
		return "", fmt.Errorf("pgcluster: sha256 mismatch for %s: got %s, want %s", opts.JarURL, sum, opts.SHA256)
	}

	zr, err := zip.OpenReader(tmpName)
	if err != nil {
		return "", fmt.Errorf("pgcluster: open Postgres jar: %w", err)
	}
	defer zr.Close()

	var archive *zip.File
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, ".txz") {
			if archive != nil {
				return "", fmt.Errorf("pgcluster: jar has more than one .txz archive (%s and %s)", archive.Name, f.Name)
			}
			archive = f
		}
	}
	if archive == nil {
		return "", errors.New("pgcluster: Postgres jar has no .txz archive")
	}

	staging, err := os.MkdirTemp(opts.CacheBase, ".extract-*")
	if err != nil {
		return "", fmt.Errorf("pgcluster: create extraction directory: %w", err)
	}
	installed := false
	defer func() {
		if !installed {
			_ = os.RemoveAll(staging)
		}
	}()

	rc, err := archive.Open()
	if err != nil {
		return "", fmt.Errorf("pgcluster: open %s in jar: %w", archive.Name, err)
	}
	xzr, err := xz.NewReader(rc)
	if err != nil {
		rc.Close()
		return "", fmt.Errorf("pgcluster: read xz stream: %w", err)
	}
	extractErr := extractTar(staging, tar.NewReader(xzr))
	closeErr := rc.Close()
	if extractErr != nil {
		return "", extractErr
	}
	if closeErr != nil {
		return "", fmt.Errorf("pgcluster: close jar archive: %w", closeErr)
	}
	if !binariesPresent(staging) {
		return "", errors.New("pgcluster: extracted archive is missing bin/initdb or bin/postgres")
	}
	if err := os.WriteFile(filepath.Join(staging, okMarkerName), []byte(opts.SHA256+"\n"), 0o644); err != nil {
		return "", fmt.Errorf("pgcluster: write cache marker: %w", err)
	}

	if _, err := os.Lstat(target); err == nil {
		if err := os.RemoveAll(target); err != nil {
			return "", fmt.Errorf("pgcluster: replace old cache directory: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("pgcluster: inspect cache directory: %w", err)
	}
	if err := os.Rename(staging, target); err != nil {
		return "", fmt.Errorf("pgcluster: install Postgres binaries: %w", err)
	}
	installed = true
	return filepath.Join(target, "bin"), nil
}

func okMarker(dir, want string) bool {
	b, err := os.ReadFile(filepath.Join(dir, okMarkerName))
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(string(b)), want)
}

func binariesPresent(dir string) bool {
	for _, name := range []string{"initdb", "postgres"} {
		info, err := os.Stat(filepath.Join(dir, "bin", name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			return false
		}
	}
	return true
}

func extractTar(dst string, tr *tar.Reader) error {
	root, err := filepath.Abs(dst)
	if err != nil {
		return fmt.Errorf("pgcluster: resolve extraction root: %w", err)
	}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("pgcluster: read Postgres archive: %w", err)
		}
		name := filepath.Clean(hdr.Name)
		if name == "." {
			continue
		}
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
			return fmt.Errorf("pgcluster: unsafe archive path %q", hdr.Name)
		}
		path := filepath.Join(root, name)
		mode := os.FileMode(hdr.Mode).Perm()
		switch hdr.Typeflag {
		case tar.TypeDir:
			if mode == 0 {
				mode = 0o755
			}
			if mode&0o700 != 0o700 {
				mode |= 0o700
			}
			if err := os.MkdirAll(path, mode); err != nil {
				return fmt.Errorf("pgcluster: create directory %s: %w", name, err)
			}
			if err := os.Chmod(path, mode); err != nil {
				return fmt.Errorf("pgcluster: set mode on %s: %w", name, err)
			}
		case tar.TypeReg:
			if mode == 0 {
				mode = 0o644
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return fmt.Errorf("pgcluster: create parent of %s: %w", name, err)
			}
			f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
			if err != nil {
				return fmt.Errorf("pgcluster: create %s: %w", name, err)
			}
			_, copyErr := io.Copy(f, tr)
			closeErr := f.Close()
			if copyErr != nil {
				return fmt.Errorf("pgcluster: extract %s: %w", name, copyErr)
			}
			if closeErr != nil {
				return fmt.Errorf("pgcluster: close %s: %w", name, closeErr)
			}
			if err := os.Chmod(path, mode); err != nil {
				return fmt.Errorf("pgcluster: set mode on %s: %w", name, err)
			}
		case tar.TypeSymlink:
			if filepath.IsAbs(hdr.Linkname) {
				return fmt.Errorf("pgcluster: symlink %s has absolute target %q", name, hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return fmt.Errorf("pgcluster: create parent of %s: %w", name, err)
			}
			if !withinRoot(root, filepath.Join(filepath.Dir(path), hdr.Linkname)) {
				return fmt.Errorf("pgcluster: symlink %s escapes extraction root", name)
			}
			if err := os.Symlink(hdr.Linkname, path); err != nil {
				return fmt.Errorf("pgcluster: create symlink %s: %w", name, err)
			}
		case tar.TypeLink:
			link := filepath.Clean(hdr.Linkname)
			if filepath.IsAbs(link) || link == ".." || strings.HasPrefix(link, ".."+string(filepath.Separator)) {
				return fmt.Errorf("pgcluster: unsafe hard link %s -> %s", name, hdr.Linkname)
			}
			linkPath := filepath.Join(root, link)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return fmt.Errorf("pgcluster: create parent of %s: %w", name, err)
			}
			if err := os.Link(linkPath, path); err != nil {
				return fmt.Errorf("pgcluster: create hard link %s: %w", name, err)
			}
		case tar.TypeXHeader, tar.TypeXGlobalHeader:
			continue
		default:
			return fmt.Errorf("pgcluster: unsupported archive entry %s (type %d)", name, hdr.Typeflag)
		}
	}
}

func withinRoot(root, target string) bool {
	if !filepath.IsAbs(target) {
		target = filepath.Join(root, target)
	}
	target = filepath.Clean(target)
	return target == root || strings.HasPrefix(target, root+string(filepath.Separator))
}
