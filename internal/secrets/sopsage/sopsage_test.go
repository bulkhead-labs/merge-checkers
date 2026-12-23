package sopsage_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/getsops/sops/v3/logging"
	"github.com/sirupsen/logrus"
	"go.yaml.in/yaml/v3"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
)

const (
	marker       = "sopsage-secret-marker-a13f"
	secondMarker = "sopsage-second-marker-7c40"
)

func TestS_20_1_RoundTripWithInjectedIdentity(t *testing.T) {
	dir := t.TempDir()
	id := sopsagetest.NewIdentity(t)
	sopsagetest.Seal(t, dir, secrets.Signer, secrets.AppPrivateKey, []byte(marker), id)
	bundle := sopsagetest.Load(t, dir, secrets.Signer, id)
	got, err := bundle.Bytes(secrets.AppPrivateKey)
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	if string(got) != marker {
		t.Errorf("decrypted value = %q, want marker", got)
	}
	if bundle.Service() != secrets.Signer {
		t.Errorf("bundle service = %q, want signer", bundle.Service())
	}
}

func TestS_20_1_IgnoresSOPSAgeEnv(t *testing.T) {
	dir := t.TempDir()
	right := sopsagetest.NewIdentity(t)
	wrong := sopsagetest.NewIdentity(t)
	sopsagetest.Seal(t, dir, secrets.Signer, secrets.AppPrivateKey, []byte(marker), right)

	rightText, err := os.ReadFile(right.Path)
	if err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(t.TempDir(), "cmd-ran")
	script := filepath.Join(t.TempDir(), "age-cmd.sh")
	scriptBody := fmt.Sprintf("#!/bin/sh\ntouch '%s'\ncat '%s'\n", markerPath, right.Path)
	if err := os.WriteFile(script, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}
	homeDir := t.TempDir()
	configDir := filepath.Join(homeDir, ".config", "sops", "age")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "keys.txt"), rightText, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SOPS_AGE_KEY", string(rightText))
	t.Setenv("SOPS_AGE_KEY_FILE", right.Path)
	t.Setenv("SOPS_AGE_KEY_CMD", script)
	t.Setenv("SOPS_AGE_SSH_PRIVATE_KEY_FILE", right.Path)
	t.Setenv("HOME", homeDir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(homeDir, ".config"))

	bundle, err := sopsage.Load(dir, secrets.Signer, wrong.Identities)
	if !errors.Is(err, secrets.ErrDecrypt) || bundle != nil {
		t.Fatalf("Load with wrong injected identity: bundle=%v err=%v, want ErrDecrypt", bundle, err)
	}
	if _, err := os.Stat(markerPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("SOPS_AGE_KEY_CMD ran (stat marker err=%v)", err)
	}

	junkFile := filepath.Join(t.TempDir(), "junk.keys")
	if err := os.WriteFile(junkFile, []byte("not an age identity\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "keys.txt"), []byte("not an identity\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOPS_AGE_KEY", "not an identity")
	t.Setenv("SOPS_AGE_KEY_FILE", junkFile)

	bundle, err = sopsage.Load(dir, secrets.Signer, right.Identities)
	if err != nil {
		t.Fatalf("Load with injected right identity and junk env: %v", err)
	}
	got, err := bundle.Bytes(secrets.AppPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != marker {
		t.Errorf("decrypted value = %q, want marker", got)
	}
	bundle.Destroy()
	if _, err := os.Stat(markerPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("SOPS_AGE_KEY_CMD ran during second load")
	}

	bundle, err = sopsage.Load(dir, secrets.Signer, nil)
	if !errors.Is(err, secrets.ErrIdentity) || bundle != nil {
		t.Errorf("Load with no identities: bundle=%v err=%v, want ErrIdentity", bundle, err)
	}
}

func TestS_20_1_NothingWrittenOrLogged(t *testing.T) {
	dir := t.TempDir()
	id := sopsagetest.NewIdentity(t)
	sopsagetest.Seal(t, dir, secrets.Signer, secrets.AppPrivateKey, []byte(marker), id)

	before := snapshotDir(t, dir)

	var logBuf bytes.Buffer
	savedLoggers := map[*logrus.Logger]struct {
		out   io.Writer
		level logrus.Level
	}{}
	for _, l := range logging.Loggers {
		savedLoggers[l] = struct {
			out   io.Writer
			level logrus.Level
		}{out: l.Out, level: l.GetLevel()}
		l.SetOutput(&logBuf)
		l.SetLevel(logrus.DebugLevel)
	}
	defer func() {
		for l, saved := range savedLoggers {
			l.SetOutput(saved.out)
			l.SetLevel(saved.level)
		}
	}()

	var slogBuf bytes.Buffer
	oldSlog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&slogBuf, nil)))
	defer slog.SetDefault(oldSlog)

	bundle, err := sopsage.Load(dir, secrets.Signer, id.Identities)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got, err := bundle.Bytes(secrets.AppPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != marker {
		t.Fatalf("value = %q, want marker", got)
	}
	slog.Info("loaded bundle", "bundle", bundle)
	for _, out := range []string{
		logBuf.String(),
		slogBuf.String(),
		fmt.Sprintf("%v", bundle),
		fmt.Sprintf("%+v", bundle),
		fmt.Sprintf("%#v", bundle),
	} {
		if strings.Contains(out, marker) {
			t.Errorf("output leaked value: %q", out)
		}
	}
	jb, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("json.Marshal bundle: %v", err)
	}
	if strings.Contains(string(jb), marker) || !strings.Contains(string(jb), "redacted") {
		t.Errorf("json bundle = %s", jb)
	}
	bundle.Destroy()

	after := snapshotDir(t, dir)
	if before != after {
		t.Errorf("state dir changed during Load:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func snapshotDir(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s %s %d %s\n", rel, info.Mode(), info.Size(), info.ModTime().UTC().Format(time.RFC3339Nano))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestS_20_2_SealCreatesAndUpdates(t *testing.T) {
	dir := t.TempDir()
	id := sopsagetest.NewIdentity(t)
	sealer := sopsagetest.Sealer(dir, id)

	if err := sealer.Set(secrets.Signer, secrets.AppPrivateKey, []byte(marker)); err != nil {
		t.Fatalf("Set first: %v", err)
	}
	path := filepath.Join(dir, secrets.Signer.FileName())
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("sealed file mode = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(id.Recipient)) {
		t.Error("sealed file does not contain the age recipient")
	}
	doc := readYAML(t, path)
	if _, ok := doc["sops"]; !ok {
		t.Fatal("sealed file has no sops metadata")
	}
	encryptedCount := 0
	for name, val := range doc {
		if name == "sops" {
			continue
		}
		s, ok := val.(string)
		if !ok || !strings.HasPrefix(s, "ENC[AES256_GCM") {
			t.Errorf("leaf %q is not encrypted: %v", name, val)
		}
		encryptedCount++
	}
	if encryptedCount != 1 {
		t.Errorf("encrypted leaves = %d, want 1", encryptedCount)
	}

	// Overwrite the existing value.
	if err := sealer.Set(secrets.Signer, secrets.AppPrivateKey, []byte(secondMarker)); err != nil {
		t.Fatalf("Set overwrite: %v", err)
	}
	bundle := sopsagetest.Load(t, dir, secrets.Signer, id)
	got, err := bundle.Bytes(secrets.AppPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != secondMarker {
		t.Errorf("overwritten value = %q, want second marker", got)
	}

	// Add a second value while keeping the first.
	if err := sealer.Set(secrets.Signer, "extra_key", []byte("extra-value")); err != nil {
		t.Fatalf("Set extra: %v", err)
	}
	bundle = sopsagetest.Load(t, dir, secrets.Signer, id)
	got, err = bundle.Bytes(secrets.AppPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != secondMarker {
		t.Errorf("preserved value = %q, want second marker", got)
	}
	extra, err := bundle.Bytes("extra_key")
	if err != nil {
		t.Fatal(err)
	}
	if string(extra) != "extra-value" {
		t.Errorf("extra value = %q", extra)
	}

	// Replace drops old keys.
	if err := sealer.Replace(secrets.Signer, map[string][]byte{"only_key": []byte("only-value")}); err != nil {
		t.Fatalf("Replace: %v", err)
	}
	bundle = sopsagetest.Load(t, dir, secrets.Signer, id)
	if _, err := bundle.Bytes(secrets.AppPrivateKey); !errors.Is(err, secrets.ErrMissingKey) {
		t.Errorf("old key after Replace error = %v, want ErrMissingKey", err)
	}
	only, err := bundle.Bytes("only_key")
	if err != nil || string(only) != "only-value" {
		t.Errorf("only_key = %q err=%v", only, err)
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("updated file mode = %o, want 600", info.Mode().Perm())
	}
}

func TestS_20_2_UpdateWithoutIdentityFailsClosed(t *testing.T) {
	dir := t.TempDir()
	id := sopsagetest.NewIdentity(t)
	sopsagetest.Seal(t, dir, secrets.Signer, secrets.AppPrivateKey, []byte(marker), id)
	path := filepath.Join(dir, secrets.Signer.FileName())
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	noID := sopsage.Sealer{Dir: dir, Recipients: []string{id.Recipient}}
	if err := noID.Set(secrets.Signer, "new_key", []byte("new-value")); !errors.Is(err, secrets.ErrIdentity) {
		t.Errorf("Set without identity error = %v, want ErrIdentity", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("undecryptable update changed the file")
	}

	wrong := sopsagetest.NewIdentity(t)
	wrongSealer := sopsagetest.Sealer(dir, wrong)
	if err := wrongSealer.Set(secrets.Signer, "new_key", []byte("new-value")); !errors.Is(err, secrets.ErrDecrypt) {
		t.Errorf("Set with wrong identity error = %v, want ErrDecrypt", err)
	}
	after, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("wrong-identity update changed the file")
	}

	// A symlinked existing file is refused without touching its target.
	otherDir := t.TempDir()
	sopsagetest.Seal(t, otherDir, secrets.Signer, secrets.AppPrivateKey, []byte(marker), id)
	symDir := t.TempDir()
	link := filepath.Join(symDir, secrets.Signer.FileName())
	if err := os.Symlink(filepath.Join(otherDir, secrets.Signer.FileName()), link); err != nil {
		t.Fatal(err)
	}
	symSealer := sopsagetest.Sealer(symDir, id)
	if err := symSealer.Set(secrets.Signer, "new_key", []byte("new-value")); !errors.Is(err, secrets.ErrFormat) {
		t.Errorf("Set through symlink error = %v, want ErrFormat", err)
	}
	targetAfter, err := os.ReadFile(filepath.Join(otherDir, secrets.Signer.FileName()))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(targetAfter, []byte("new_key")) {
		t.Error("symlink target was modified")
	}
}

func TestS_20_2_OneFilePerService(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "state")
	id := sopsagetest.NewIdentity(t)
	sealer := sopsagetest.Sealer(dir, id)
	for _, svc := range []secrets.Service{secrets.Signer, secrets.Worker, secrets.App, secrets.Mirror} {
		if err := sealer.Set(svc, "value", []byte(string(svc)+"-value")); err != nil {
			t.Fatalf("Set %s: %v", svc, err)
		}
	}
	for _, svc := range []secrets.Service{secrets.Signer, secrets.Worker, secrets.App, secrets.Mirror} {
		path := filepath.Join(dir, svc.FileName())
		if _, err := os.Stat(path); err != nil {
			t.Errorf("missing file for %s: %v", svc, err)
		}
		bundle := sopsagetest.Load(t, dir, svc, id)
		got, err := bundle.Bytes("value")
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(svc)+"-value" {
			t.Errorf("%s value = %q", svc, got)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "signer.sops.yaml")); err != nil {
		t.Error("signer file missing")
	}

	badServices := []secrets.Service{"other", "../x", "foo_unencrypted", secrets.Service(string([]byte{0xff}))}
	for _, svc := range badServices {
		if err := sealer.Set(svc, "value", []byte("x")); err == nil {
			t.Errorf("Set(%q) succeeded, want error", svc)
		}
		if _, err := sopsage.Load(dir, svc, id.Identities); err == nil {
			t.Errorf("Load(%q) succeeded, want error", svc)
		}
	}
	badNames := []string{"foo_unencrypted", "Sops", "bad-name", "", "sops", string([]byte{0xff})}
	for _, name := range badNames {
		if err := sealer.Set(secrets.Signer, name, []byte("x")); err == nil {
			t.Errorf("Set name %q succeeded, want error", name)
		}
	}
	if err := sealer.Set(secrets.Signer, "good_name", []byte{0xff, 0xfe}); err == nil {
		t.Error("Set invalid UTF-8 value succeeded, want error")
	}
	if err := sealer.Set(secrets.Signer, "empty_value", nil); err == nil {
		t.Error("Set empty value succeeded, want error")
	}
	if _, err := os.Stat(filepath.Join(root, "x.sops.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("path traversal created a file outside dir")
	}
}

func TestS_20_2_FreshIdentityPerTest(t *testing.T) {
	id1 := sopsagetest.NewIdentity(t)
	id2 := sopsagetest.NewIdentity(t)
	if id1.Recipient == id2.Recipient {
		t.Error("two helper identities have the same recipient")
	}
	if id1.Path == id2.Path {
		t.Error("two helper identities share a path")
	}
	for _, id := range []sopsagetest.Identity{id1, id2} {
		info, err := os.Stat(id.Path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("identity mode = %o, want 600", info.Mode().Perm())
		}
	}
	if _, err := secrets.GenerateIdentityFile(id1.Path); !errors.Is(err, fs.ErrExist) {
		t.Errorf("GenerateIdentityFile overwrite error = %v, want fs.ErrExist", err)
	}
}

func TestS_20_3_FailsClosed(t *testing.T) {
	right := sopsagetest.NewIdentity(t)
	wrong := sopsagetest.NewIdentity(t)

	type testCase struct {
		name string
		want error
		run  func(t *testing.T, dir string) error
	}
	sealBase := func(t *testing.T, dir string, id sopsagetest.Identity) {
		t.Helper()
		sealer := sopsagetest.Sealer(dir, id)
		err := sealer.Replace(secrets.Signer, map[string][]byte{
			"alpha": []byte(marker),
			"beta":  []byte(secondMarker),
		})
		if err != nil {
			t.Fatalf("seal base: %v", err)
		}
	}
	expectLoadErr := func(dir string, ids []age.Identity) error {
		b, err := sopsage.Load(dir, secrets.Signer, ids)
		if b != nil {
			t.Error("Load returned a non-nil bundle on failure")
		}
		if err == nil {
			t.Error("Load succeeded, want failure")
		}
		return err
	}
	rewrite := func(t *testing.T, dir string, fn func(doc map[string]any)) {
		t.Helper()
		path := filepath.Join(dir, secrets.Signer.FileName())
		doc := readYAML(t, path)
		fn(doc)
		writeYAML(t, path, doc)
	}
	meta := func(t *testing.T, doc map[string]any) map[string]any {
		t.Helper()
		m, ok := doc["sops"].(map[string]any)
		if !ok {
			t.Fatalf("sops metadata has type %T", doc["sops"])
		}
		return m
	}

	cases := []testCase{
		{
			name: "wrong_identity",
			want: secrets.ErrDecrypt,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, right)
				return expectLoadErr(dir, wrong.Identities)
			},
		},
		{
			name: "recipient_for_another_key",
			want: secrets.ErrDecrypt,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, wrong)
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "flipped_value_byte",
			want: secrets.ErrDecrypt,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, right)
				rewrite(t, dir, func(doc map[string]any) {
					doc["alpha"] = flipCiphertext(t, doc["alpha"].(string))
				})
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "values_swapped",
			want: secrets.ErrDecrypt,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, right)
				rewrite(t, dir, func(doc map[string]any) {
					doc["alpha"], doc["beta"] = doc["beta"], doc["alpha"]
				})
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "edited_mac",
			want: secrets.ErrDecrypt,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, right)
				rewrite(t, dir, func(doc map[string]any) {
					m := meta(t, doc)
					m["mac"] = flipCiphertext(t, m["mac"].(string))
				})
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "removed_mac",
			want: secrets.ErrFormat,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, right)
				rewrite(t, dir, func(doc map[string]any) {
					delete(meta(t, doc), "mac")
				})
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "edited_lastmodified",
			want: secrets.ErrDecrypt,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, right)
				rewrite(t, dir, func(doc map[string]any) {
					meta(t, doc)["lastmodified"] = "2020-01-01T00:00:00Z"
				})
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "injected_value",
			want: secrets.ErrFormat,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, right)
				rewrite(t, dir, func(doc map[string]any) {
					doc["injected"] = marker
				})
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "mac_only_encrypted",
			want: secrets.ErrFormat,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, right)
				rewrite(t, dir, func(doc map[string]any) {
					meta(t, doc)["mac_only_encrypted"] = true
				})
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "changed_unencrypted_suffix",
			want: secrets.ErrFormat,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, right)
				rewrite(t, dir, func(doc map[string]any) {
					meta(t, doc)["unencrypted_suffix"] = "_custom"
				})
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "added_pgp",
			want: secrets.ErrFormat,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, right)
				rewrite(t, dir, func(doc map[string]any) {
					meta(t, doc)["pgp"] = []any{map[string]any{
						"created_at": "2026-01-01T00:00:00Z",
						"enc":        "unused",
						"fp":         "0123456789ABCDEF0123456789ABCDEF01234567",
					}}
				})
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "added_kms",
			want: secrets.ErrFormat,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, right)
				rewrite(t, dir, func(doc map[string]any) {
					meta(t, doc)["kms"] = []any{map[string]any{
						"arn":         "arn:aws:kms:us-east-1:000000000000:key/00000000-0000-0000-0000-000000000000",
						"created_at":  "2026-01-01T00:00:00Z",
						"enc":         "unused",
						"aws_profile": "",
					}}
				})
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "added_key_groups",
			want: secrets.ErrFormat,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, right)
				rewrite(t, dir, func(doc map[string]any) {
					meta(t, doc)["key_groups"] = []any{map[string]any{
						"age": []any{map[string]any{
							"recipient": right.Recipient,
							"enc":       "unused",
						}},
					}}
				})
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "missing_file",
			want: secrets.ErrNotFound,
			run: func(t *testing.T, dir string) error {
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "empty_file",
			want: secrets.ErrFormat,
			run: func(t *testing.T, dir string) error {
				path := filepath.Join(dir, secrets.Signer.FileName())
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "truncated_file",
			want: secrets.ErrFormat,
			run: func(t *testing.T, dir string) error {
				sealBase(t, dir, right)
				path := filepath.Join(dir, secrets.Signer.FileName())
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, data[:len(data)/2], 0o600); err != nil {
					t.Fatal(err)
				}
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "oversize_file",
			want: secrets.ErrFormat,
			run: func(t *testing.T, dir string) error {
				path := filepath.Join(dir, secrets.Signer.FileName())
				data := bytes.Repeat([]byte("a"), (1<<20)+1)
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "symlink_file",
			want: secrets.ErrFormat,
			run: func(t *testing.T, dir string) error {
				realDir := t.TempDir()
				sealBase(t, realDir, right)
				link := filepath.Join(dir, secrets.Signer.FileName())
				if err := os.Symlink(filepath.Join(realDir, secrets.Signer.FileName()), link); err != nil {
					t.Fatal(err)
				}
				return expectLoadErr(dir, right.Identities)
			},
		},
		{
			name: "missing_identity_file",
			want: secrets.ErrIdentity,
			run: func(t *testing.T, dir string) error {
				_, err := secrets.LoadIdentityFile(filepath.Join(t.TempDir(), "missing.key"))
				return err
			},
		},
		{
			name: "identity_mode_0644",
			want: secrets.ErrIdentity,
			run: func(t *testing.T, dir string) error {
				path := filepath.Join(t.TempDir(), "id.key")
				if _, err := secrets.GenerateIdentityFile(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
				_, err := secrets.LoadIdentityFile(path)
				return err
			},
		},
		{
			name: "symlink_identity_file",
			want: secrets.ErrIdentity,
			run: func(t *testing.T, dir string) error {
				real := filepath.Join(t.TempDir(), "id.key")
				if _, err := secrets.GenerateIdentityFile(real); err != nil {
					t.Fatal(err)
				}
				link := filepath.Join(t.TempDir(), "link.key")
				if err := os.Symlink(real, link); err != nil {
					t.Fatal(err)
				}
				_, err := secrets.LoadIdentityFile(link)
				return err
			},
		},
		{
			name: "junk_identity_file",
			want: secrets.ErrIdentity,
			run: func(t *testing.T, dir string) error {
				path := filepath.Join(t.TempDir(), "junk.key")
				if err := os.WriteFile(path, []byte("not an age key\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				_, err := secrets.LoadIdentityFile(path)
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			err := tc.run(t, dir)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if err != nil {
				for _, needle := range []string{marker, secondMarker} {
					if strings.Contains(err.Error(), needle) {
						t.Errorf("error leaks value: %v", err)
					}
				}
			}
		})
	}
}

func flipCiphertext(t *testing.T, value string) string {
	t.Helper()
	re := regexp.MustCompile(`^(ENC\[AES256_GCM,data:)([^,]+)(,.*)$`)
	m := re.FindStringSubmatch(value)
	if m == nil {
		t.Fatalf("not an encrypted value: %q", value)
	}
	raw, err := base64.StdEncoding.DecodeString(m[2])
	if err != nil || len(raw) == 0 {
		t.Fatalf("decode ciphertext data: %v", err)
	}
	raw[0] ^= 0x01
	return m[1] + base64.StdEncoding.EncodeToString(raw) + m[3]
}

func readYAML(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse YAML %s: %v", path, err)
	}
	return doc
}

func writeYAML(t *testing.T, path string, doc map[string]any) {
	t.Helper()
	out, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal YAML: %v", err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestS_20_3_NoEnvOrBypassInSecretsCode(t *testing.T) {
	root := ".."
	forbidden := regexp.MustCompile(`(?i)insecure|plaintext|skip|bypass|devmode`)
	envAccess := regexp.MustCompile(`\bos\.(Getenv|LookupEnv|Environ)\b`)
	fset := token.NewFileSet()
	checked := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		checked++
		if envAccess.Match(src) {
			t.Errorf("%s reads process environment directly", path)
		}
		file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
		if err != nil {
			return err
		}
		// Skip external field names from SOPS's protobuf types, such as
		// EncryptRequest.Plaintext and DecryptResponse.Plaintext; local names
		// and declarations are still checked.
		skip := map[*ast.Ident]bool{}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				skip[x.Sel] = true
			case *ast.KeyValueExpr:
				if id, ok := x.Key.(*ast.Ident); ok {
					skip[id] = true
				}
			}
			return true
		})
		ast.Inspect(file, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok || skip[id] {
				return true
			}
			if forbidden.MatchString(id.Name) {
				t.Errorf("%s:%d uses forbidden identifier %q", path, fset.Position(id.Pos()).Line, id.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk secrets packages: %v", err)
	}
	if checked == 0 {
		t.Fatal("no non-test Go files checked")
	}
}

func TestS_20_5_NoPlaintextKeyInStateOrEnv(t *testing.T) {
	// In dev and tests every role runs as one OS user, so mode 0600 keeps key
	// files from other users, not from other roles. This test has no role
	// processes, so role environments are represented by the test process's
	// environment. #14 and #24 reuse ScanDir and ScanEnv on real role processes.
	state := t.TempDir()
	secretsDir := filepath.Join(state, "secrets")
	keysDir := filepath.Join(state, "keys")
	ids := map[secrets.Service]sopsagetest.Identity{}
	recips := map[secrets.Service]string{}
	for _, svc := range []secrets.Service{secrets.Signer, secrets.Worker, secrets.App} {
		path := filepath.Join(keysDir, string(svc)+".age.key")
		recipient, err := secrets.GenerateIdentityFile(path)
		if err != nil {
			t.Fatalf("GenerateIdentityFile %s: %v", svc, err)
		}
		loaded, err := secrets.LoadIdentityFile(path)
		if err != nil {
			t.Fatalf("LoadIdentityFile %s: %v", svc, err)
		}
		ids[svc] = sopsagetest.Identity{Path: path, Recipient: recipient, Identities: loaded}
		recips[svc] = recipient
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	sealer := sopsage.Sealer{
		Dir:        secretsDir,
		Recipients: []string{recips[secrets.Signer]},
		Identities: ids[secrets.Signer].Identities,
	}
	if err := sealer.Set(secrets.Signer, secrets.AppPrivateKey, keyPEM); err != nil {
		t.Fatalf("seal signer key: %v", err)
	}

	bundle, err := sopsage.Load(secretsDir, secrets.Signer, ids[secrets.Signer].Identities)
	if err != nil {
		t.Fatalf("load signer key: %v", err)
	}
	loadedPEM, err := bundle.Bytes(secrets.AppPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := appkey.FromPEM(loadedPEM)
	if err != nil {
		t.Fatalf("FromPEM: %v", err)
	}
	clear(loadedPEM)
	bundle.Destroy()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	token, err := signer.SignAppJWT(t.Context(), "4242", now)
	if err != nil {
		t.Fatalf("SignAppJWT: %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT has %d parts, want 3", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("JWT signature does not verify: %v", err)
	}

	findings, err := secrets.ScanDir(state, func(rel, pattern string) bool {
		if pattern != secrets.PatternAgeSecretKey {
			return false
		}
		if !strings.HasPrefix(rel, "keys/") || !strings.HasSuffix(rel, ".age.key") {
			return false
		}
		rest := strings.TrimPrefix(rel, "keys/")
		return !strings.Contains(rest, "/")
	})
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("state dir has secret markers: %+v", findings)
	}

	envFindings := secrets.ScanEnv(os.Environ())
	if len(envFindings) != 0 {
		t.Errorf("environment has secret markers: %+v", envFindings)
	}

	// Check the private key body lines are not in any state file.
	bodyLines := []string{}
	for _, line := range strings.Split(string(keyPEM), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-----") {
			continue
		}
		bodyLines = append(bodyLines, line)
	}
	if len(bodyLines) == 0 {
		t.Fatal("generated PEM has no body lines")
	}
	err = filepath.WalkDir(state, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range bodyLines {
			if bytes.Contains(data, []byte(line)) {
				t.Errorf("private key body line found in %s", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk state: %v", err)
	}
}

func TestSealerCreateIsCreateOnly(t *testing.T) {
	dir := t.TempDir()
	id := sopsagetest.NewIdentity(t)
	sealer := sopsagetest.Sealer(dir, id)
	created, err := sealer.Create(secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(marker)})
	if err != nil || !created {
		t.Fatalf("Create new file: created=%v err=%v", created, err)
	}
	path := filepath.Join(dir, secrets.Signer.FileName())
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Same-identity Create must refuse instead of decrypting and replacing.
	created, err = sealer.Create(secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(secondMarker)})
	if !errors.Is(err, secrets.ErrExists) || created {
		t.Fatalf("Create existing file: created=%v err=%v, want ErrExists", created, err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("Create modified an existing SOPS file")
	}
	bundle := sopsagetest.Load(t, dir, secrets.Signer, id)
	got, err := bundle.Bytes(secrets.AppPrivateKey)
	if err != nil || string(got) != marker {
		t.Errorf("existing value = %q err=%v, want original marker", got, err)
	}
}
