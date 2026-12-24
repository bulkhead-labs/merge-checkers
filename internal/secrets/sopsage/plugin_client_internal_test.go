package sopsage

import (
	"bufio"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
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

func TestPluginExecByFD(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "age-plugin-tpm")
	srcPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	dst, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		_ = src.Close()
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = src.Close()
		t.Fatal(err)
	}
	_ = src.Close()
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "replacement-ran")
	oldAfterOpen := pluginAfterOpen
	t.Cleanup(func() { pluginAfterOpen = oldAfterOpen })
	pluginAfterOpen = func(p string) {
		replacement := filepath.Join(dir, "replacement.sh")
		script := "#!/bin/sh\ntouch '" + marker + "'\nexit 0\n"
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
	conn.close()
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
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
