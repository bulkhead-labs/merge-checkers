package sopsage

import (
	"bufio"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
)

func TestPluginOwnerAllowed(t *testing.T) {
	for _, tc := range []struct {
		name string
		uid  int
		euid int
		want bool
	}{
		{"root_owned", 0, 1001, true},
		{"current_euid", 1001, 1001, true},
		{"other_owner", 1002, 1001, false},
		{"other_owner_when_euid_root", 1001, 0, false},
	} {
		if got := pluginOwnerAllowed(tc.uid, tc.euid); got != tc.want {
			t.Errorf("%s: pluginOwnerAllowed(%d, %d) = %v, want %v", tc.name, tc.uid, tc.euid, got, tc.want)
		}
	}
}

func writeTestPluginScript(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestPluginExecutableOwnerCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "age-plugin-tpm")
	writeTestPluginScript(t, path, "#!/bin/sh\nexit 0\n")
	paths := map[string]string{"tpm": path}
	if got, err := pluginExecutable("tpm", paths); err != nil || got != path {
		t.Fatalf("pluginExecutable = %q err=%v, want %q", got, err, path)
	}
	oldEuid := pluginEuid
	t.Cleanup(func() { pluginEuid = oldEuid })
	pluginEuid = func() int { return os.Geteuid() + 1 }
	if _, err := pluginExecutable("tpm", paths); !errors.Is(err, secrets.ErrIdentity) {
		t.Errorf("owner mismatch error = %v, want ErrIdentity", err)
	}
}

type syntheticPluginFileInfo struct {
	name string
	size int64
	mode os.FileMode
	sys  any
}

func (f syntheticPluginFileInfo) Name() string       { return f.name }
func (f syntheticPluginFileInfo) Size() int64        { return f.size }
func (f syntheticPluginFileInfo) Mode() os.FileMode  { return f.mode }
func (f syntheticPluginFileInfo) ModTime() time.Time { return time.Time{} }
func (f syntheticPluginFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f syntheticPluginFileInfo) Sys() any           { return f.sys }

func TestPluginExecutableModeOwnerRefusals(t *testing.T) {
	const euid = 1000
	oldEuid := pluginEuid
	t.Cleanup(func() { pluginEuid = oldEuid })
	pluginEuid = func() int { return euid }
	stat := func(uid uint32) *syscall.Stat_t { return &syscall.Stat_t{Uid: uid} }
	for _, tc := range []struct {
		name string
		info syntheticPluginFileInfo
		want bool
	}{
		{"current_owner_executable", syntheticPluginFileInfo{size: 100, mode: 0o755, sys: stat(euid)}, true},
		{"root_owner_executable", syntheticPluginFileInfo{size: 100, mode: 0o755, sys: stat(0)}, true},
		{"other_owner_refused", syntheticPluginFileInfo{size: 100, mode: 0o755, sys: stat(euid + 1)}, false},
		{"non_executable_refused", syntheticPluginFileInfo{size: 100, mode: 0o644, sys: stat(euid)}, false},
		{"group_writable_refused", syntheticPluginFileInfo{size: 100, mode: 0o775, sys: stat(euid)}, false},
		{"world_writable_refused", syntheticPluginFileInfo{size: 100, mode: 0o757, sys: stat(euid)}, false},
		{"setuid_refused", syntheticPluginFileInfo{size: 100, mode: 0o755 | os.ModeSetuid, sys: stat(euid)}, false},
		{"setgid_refused", syntheticPluginFileInfo{size: 100, mode: 0o755 | os.ModeSetgid, sys: stat(euid)}, false},
		{"symlink_refused", syntheticPluginFileInfo{size: 100, mode: 0o755 | os.ModeSymlink, sys: stat(euid)}, false},
		{"directory_refused", syntheticPluginFileInfo{size: 100, mode: 0o755 | os.ModeDir, sys: stat(euid)}, false},
		{"empty_refused", syntheticPluginFileInfo{size: 0, mode: 0o755, sys: stat(euid)}, false},
		{"missing_stat_refused", syntheticPluginFileInfo{size: 100, mode: 0o755}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkPluginExecutable("tpm", tc.info)
			if tc.want {
				if err != nil {
					t.Errorf("checkPluginExecutable = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, secrets.ErrIdentity) {
				t.Errorf("checkPluginExecutable = %v, want ErrIdentity", err)
			}
		})
	}
}

func TestPluginOpenFileRefusals(t *testing.T) {
	writeExec := func(t *testing.T, path string, perm os.FileMode, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, os.FileMode(perm)|mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		perm os.FileMode
		mode os.FileMode
	}{
		{"group_writable", 0o775, 0},
		{"world_writable", 0o757, 0},
		{"not_executable", 0o644, 0},
		{"setuid", 0o755, os.ModeSetuid},
		{"setgid", 0o755, os.ModeSetgid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "age-plugin-tpm")
			writeExec(t, path, tc.perm, tc.mode)
			if _, err := pluginExecutable("tpm", map[string]string{"tpm": path}); !errors.Is(err, secrets.ErrIdentity) {
				t.Errorf("pluginExecutable = %v, want ErrIdentity", err)
			}
		})
	}
	t.Run("empty", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "age-plugin-tpm")
		if err := os.WriteFile(path, nil, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := pluginExecutable("tpm", map[string]string{"tpm": path}); !errors.Is(err, secrets.ErrIdentity) {
			t.Errorf("empty pluginExecutable = %v, want ErrIdentity", err)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real-age-plugin-tpm")
		writeTestPluginScript(t, target, "#!/bin/sh\nexit 0\n")
		link := filepath.Join(dir, "age-plugin-tpm")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := pluginExecutable("tpm", map[string]string{"tpm": link}); !errors.Is(err, secrets.ErrIdentity) {
			t.Errorf("symlink pluginExecutable = %v, want ErrIdentity", err)
		}
	})
	t.Run("non_regular_directory", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "age-plugin-tpm")
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := pluginExecutable("tpm", map[string]string{"tpm": path}); !errors.Is(err, secrets.ErrIdentity) {
			t.Errorf("directory pluginExecutable = %v, want ErrIdentity", err)
		}
	})
}

func TestPluginIOTimeoutDefault(t *testing.T) {
	if defaultPluginIOTimeout < 120*time.Second {
		t.Fatalf("defaultPluginIOTimeout = %s, want at least 120s for interactive hardware touch waits", defaultPluginIOTimeout)
	}
	if got := effectivePluginIOTimeout(0); got != defaultPluginIOTimeout {
		t.Errorf("effectivePluginIOTimeout(0) = %s, want %s", got, defaultPluginIOTimeout)
	}
	if got := effectivePluginIOTimeout(250 * time.Millisecond); got != 250*time.Millisecond {
		t.Errorf("effectivePluginIOTimeout(250ms) = %s, want 250ms", got)
	}
}

func TestPluginExecByFD(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "age-plugin-tpm")
	originalMarker := filepath.Join(dir, "original-ran")
	replacementMarker := filepath.Join(dir, "replacement-ran")
	writeTestPluginScript(t, path, "#!/bin/sh\necho original > '"+originalMarker+"'\nexit 0\n")
	oldAfterOpen := pluginAfterOpen
	t.Cleanup(func() { pluginAfterOpen = oldAfterOpen })
	pluginAfterOpen = func(p string) {
		replacement := filepath.Join(dir, "replacement.sh")
		script := "#!/bin/sh\necho replacement > '" + replacementMarker + "'\nexit 0\n"
		if err := os.WriteFile(replacement, []byte(script), 0o700); err != nil {
			t.Errorf("write replacement: %v", err)
			return
		}
		if err := os.Rename(replacement, p); err != nil {
			t.Errorf("replace plugin path: %v", err)
		}
	}
	conn, err := openPluginConnection("tpm", "recipient-v1", map[string]string{"tpm": path}, 2*time.Second)
	if err != nil {
		t.Fatalf("openPluginConnection: %v", err)
	}
	// S-488-1: wait until the original script has finished writing its marker,
	// a replacement has run, or the deadline passes. The marker file exists
	// empty before the write, so check its content, then close.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if data, readErr := os.ReadFile(originalMarker); readErr == nil && strings.TrimSpace(string(data)) == "original" {
			break
		}
		if _, statErr := os.Stat(replacementMarker); statErr == nil {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	conn.close()
	if data, err := os.ReadFile(originalMarker); err != nil || strings.TrimSpace(string(data)) != "original" {
		t.Errorf("opened original plugin was not executed: marker=%q err=%v", data, err)
	}
	// S-488-2: the opened file must run, not the replacement swapped in at the path.
	if _, err := os.Stat(replacementMarker); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("executed the replacement at the path instead of the opened file (marker err=%v)", err)
	}
}

func TestReadPluginStanzaBounds(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		r := bufio.NewReader(strings.NewReader("-> msg\n\n"))
		s, err := readPluginStanza(r)
		if err != nil || s.typ != "msg" || len(s.body) != 0 {
			t.Fatalf("stanza = %+v err=%v", s, err)
		}
	})
	t.Run("missing newline", func(t *testing.T) {
		r := bufio.NewReader(strings.NewReader("-> msg"))
		if _, err := readPluginStanza(r); !errors.Is(err, errPluginProtocol) {
			t.Errorf("err = %v, want protocol error", err)
		}
	})
	t.Run("overlong header line", func(t *testing.T) {
		r := bufio.NewReader(strings.NewReader("-> " + strings.Repeat("a", maxPluginLineBytes) + "\n\n"))
		if _, err := readPluginStanza(r); !errors.Is(err, errPluginProtocol) {
			t.Errorf("err = %v, want protocol error", err)
		}
	})
	t.Run("overlong body line", func(t *testing.T) {
		line := base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat("x", 49)))
		r := bufio.NewReader(strings.NewReader("-> msg\n" + line + "\n\n"))
		if _, err := readPluginStanza(r); !errors.Is(err, errPluginProtocol) {
			t.Errorf("err = %v, want protocol error", err)
		}
	})
	t.Run("oversized body", func(t *testing.T) {
		line := base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat("x", 48)))
		var b strings.Builder
		b.WriteString("-> msg\n")
		for written := 0; written <= maxPluginStanzaBody; written += 48 {
			b.WriteString(line)
			b.WriteByte('\n')
		}
		r := bufio.NewReader(strings.NewReader(b.String()))
		if _, err := readPluginStanza(r); !errors.Is(err, errPluginProtocol) {
			t.Errorf("err = %v, want protocol error", err)
		}
	})
	t.Run("unterminated body", func(t *testing.T) {
		r := bufio.NewReader(strings.NewReader("-> msg\n" + strings.Repeat("A", 64)))
		if _, err := readPluginStanza(r); !errors.Is(err, errPluginProtocol) {
			t.Errorf("err = %v, want protocol error", err)
		}
	})
}
