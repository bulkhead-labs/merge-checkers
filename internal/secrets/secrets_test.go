package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

func TestS_20_1_BundleRedactsValues(t *testing.T) {
	const marker = "bundle-secret-marker-9f2a7c"
	b := NewBundle(Signer, map[string][]byte{
		"token":  []byte(marker),
		"second": []byte("another-secret-41b0"),
	})
	if b.Service() != Signer {
		t.Errorf("Service() = %q, want %q", b.Service(), Signer)
	}
	got, err := b.Bytes("token")
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	if string(got) != marker {
		t.Fatalf("Bytes = %q, want marker", got)
	}
	got[0] = 'X'
	got2, err := b.Bytes("token")
	if err != nil {
		t.Fatalf("Bytes second: %v", err)
	}
	if string(got2) != marker {
		t.Errorf("Bytes returned an alias; second read = %q", got2)
	}
	if _, err := b.Bytes("absent"); !errors.Is(err, ErrMissingKey) {
		t.Errorf("Bytes(absent) error = %v, want ErrMissingKey", err)
	}

	for _, formatted := range []string{
		fmt.Sprintf("%v", b),
		fmt.Sprintf("%+v", b),
		fmt.Sprintf("%#v", b),
		fmt.Sprintf("%s", b),
	} {
		if strings.Contains(formatted, marker) || !strings.Contains(formatted, "redacted") {
			t.Errorf("format output %q leaks or lacks redaction", formatted)
		}
	}
	if want := "secrets.Bundle(signer, 2 values, redacted)"; b.String() != want {
		t.Errorf("String() = %q, want %q", b.String(), want)
	}

	jb, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(jb), marker) || !strings.Contains(string(jb), "redacted") {
		t.Errorf("json = %s, want redacted", jb)
	}
	tb, err := b.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}
	if strings.Contains(string(tb), marker) || !strings.Contains(string(tb), "redacted") {
		t.Errorf("text = %s, want redacted", tb)
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("loaded", "bundle", b)
	if strings.Contains(buf.String(), marker) || !strings.Contains(buf.String(), "redacted") {
		t.Errorf("slog output = %q, want redacted", buf.String())
	}

	b.Destroy()
	if _, err := b.Bytes("token"); !errors.Is(err, ErrMissingKey) {
		t.Errorf("Bytes after Destroy error = %v, want ErrMissingKey", err)
	}
	var nilBundle *Bundle
	if !strings.Contains(nilBundle.String(), "redacted") {
		t.Errorf("nil bundle String = %q", nilBundle.String())
	}
}

func TestS_20_2_GenerateIdentityFileRules(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "keys", "signer.age.key")
	recipient, err := GenerateIdentityFile(path)
	if err != nil {
		t.Fatalf("GenerateIdentityFile: %v", err)
	}
	if !strings.HasPrefix(recipient, "age1") {
		t.Errorf("recipient = %q, want age1 prefix", recipient)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat identity: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("identity mode = %o, want 600", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("stat identity dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Errorf("identity dir mode = %o, want 700", dirInfo.Mode().Perm())
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateIdentityFile(path); !errors.Is(err, fs.ErrExist) {
		t.Errorf("second GenerateIdentityFile error = %v, want fs.ErrExist", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, after) {
		t.Error("existing identity file was overwritten")
	}

	ids, err := LoadIdentityFile(path)
	if err != nil {
		t.Fatalf("LoadIdentityFile: %v", err)
	}
	if len(ids) != 1 {
		t.Fatalf("LoadIdentityFile returned %d identities, want 1", len(ids))
	}
	if _, ok := ids[0].(*age.X25519Identity); !ok {
		t.Errorf("identity type = %T, want *age.X25519Identity", ids[0])
	}

	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentityFile(path); !errors.Is(err, ErrIdentity) {
		t.Errorf("mode 0644 error = %v, want ErrIdentity", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(root, "identity-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentityFile(link); !errors.Is(err, ErrIdentity) {
		t.Errorf("symlink error = %v, want ErrIdentity", err)
	}

	missing := filepath.Join(root, "missing.key")
	if _, err := LoadIdentityFile(missing); !errors.Is(err, ErrIdentity) {
		t.Errorf("missing error = %v, want ErrIdentity", err)
	}

	junk := filepath.Join(root, "junk.key")
	if err := os.WriteFile(junk, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentityFile(junk); !errors.Is(err, ErrIdentity) {
		t.Errorf("junk error = %v, want ErrIdentity", err)
	}

	big := filepath.Join(root, "big.key")
	if err := os.WriteFile(big, bytes.Repeat([]byte{'A'}, maxIdentityFileSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentityFile(big); !errors.Is(err, ErrIdentity) {
		t.Errorf("oversize error = %v, want ErrIdentity", err)
	}

	if _, err := LoadIdentityFile(root); !errors.Is(err, ErrIdentity) {
		t.Errorf("directory error = %v, want ErrIdentity", err)
	}
}

func TestS_20_5_ScannerFlagsPlantedKey(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	plantedPEM := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsomething\n-----END RSA PRIVATE KEY-----\n"
	if err := os.WriteFile(filepath.Join(root, "secrets", "leak.pem"), []byte(plantedPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	plantedAge := "AGE-SECRET-KEY-1PLANTEDAGEKEY\n"
	if err := os.WriteFile(filepath.Join(root, "keys", "ok.age.key"), []byte(plantedAge), 0o600); err != nil {
		t.Fatal(err)
	}
	ageArmor := "-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24\n-----END AGE ENCRYPTED FILE-----\n"
	if err := os.WriteFile(filepath.Join(root, "secrets", "signer.sops.yaml"), []byte(ageArmor), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("nothing here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "truncated.txt"), []byte("noise PRIVATE KEY----- noise\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanDir(root, nil)
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	has := func(rel, pattern string) bool {
		for _, f := range findings {
			if f.Path == rel && f.Pattern == pattern {
				return true
			}
		}
		return false
	}
	if !has("secrets/leak.pem", PatternPEMHeader) || !has("secrets/leak.pem", PatternPrivateKey) {
		t.Errorf("planted PEM not flagged: %+v", findings)
	}
	if !has("keys/ok.age.key", PatternAgeSecretKey) {
		t.Errorf("planted age key not flagged: %+v", findings)
	}
	if !has("truncated.txt", PatternPrivateKey) {
		t.Errorf("truncated private key marker not flagged: %+v", findings)
	}
	for _, f := range findings {
		if f.Path == "secrets/signer.sops.yaml" {
			t.Errorf("age armor should not flag: %+v", f)
		}
		if f.Path == "notes.txt" {
			t.Errorf("benign file flagged: %+v", f)
		}
	}

	allowed, err := ScanDir(root, func(rel, pattern string) bool {
		return pattern == PatternAgeSecretKey && rel == "keys/ok.age.key"
	})
	if err != nil {
		t.Fatalf("ScanDir allow: %v", err)
	}
	for _, f := range allowed {
		if f.Pattern == PatternAgeSecretKey {
			t.Errorf("allowed age key was reported: %+v", f)
		}
	}
	if len(allowed) == 0 {
		t.Fatal("allow callback hid the planted PEM too")
	}

	envFindings := ScanEnv([]string{
		"PATH=/usr/bin",
		"PEM=-----BEGIN RSA PRIVATE KEY-----",
		"AGE=AGE-SECRET-KEY-1PLANTEDAGEKEY",
		"BENIGN=hello",
	})
	envHas := func(name, pattern string) bool {
		for _, f := range envFindings {
			if f.Path == name && f.Pattern == pattern {
				return true
			}
		}
		return false
	}
	if !envHas("PEM", PatternPrivateKey) || !envHas("PEM", PatternPEMHeader) || !envHas("AGE", PatternAgeSecretKey) {
		t.Errorf("ScanEnv findings = %+v", envFindings)
	}
	envText := fmt.Sprintf("%+v", envFindings)
	if strings.Contains(envText, "BEGIN RSA") || strings.Contains(envText, "AGE-SECRET-KEY-1") {
		t.Errorf("findings leak the matching value: %s", envText)
	}
}
