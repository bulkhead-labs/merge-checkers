package main

// S-72-3: sealed mirror.sops.yaml loading/fail-closed rules, egress refusal, redaction/zeroing and no secret flags.
import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

func TestS_72_3_LoadMirrorS3SourceSealedAndFailClosed(t *testing.T) {
	const access = "MIRROR_ACCESS_CANARY"
	const secret = "MIRROR_SECRET_CANARY_12345"
	const token = "MIRROR_TOKEN_CANARY_67890"

	t.Run("fresh identity sealed mirror file and optional token", func(t *testing.T) {
		for _, withToken := range []bool{false, true} {
			dir := filepath.Join(t.TempDir(), "secrets")
			tok := ""
			if withToken {
				tok = token
			}
			idPath := sealCmdMirrorSecrets(t, dir, access, secret, tok)
			m := settings.Mirror{SecretsDir: dir, AgeIdentityFile: idPath}
			source, destroy, err := loadMirrorS3Source(m)
			if err != nil {
				t.Fatalf("loadMirrorS3Source(token=%v): %v", withToken, err)
			}
			if source == nil || destroy == nil {
				t.Fatal("missing source/destroy")
			}
			creds, err := source.Credentials()
			if err != nil {
				destroy()
				t.Fatalf("Credentials: %v", err)
			}
			for _, formatted := range []string{fmt.Sprint(creds), creds.String(), fmt.Sprintf("%+v", creds), fmt.Sprintf("%#v", creds)} {
				for _, marker := range []string{access, secret, token} {
					if strings.Contains(formatted, marker) {
						t.Errorf("credentials format leaked %q: %s", marker, formatted)
					}
				}
			}
			creds.Clear()
			client, err := s3.New(s3.Config{
				Endpoint: "https://s3.example.invalid", Region: "us-east-1", Bucket: "mirror-bucket",
				Credentials: source,
			})
			if err != nil {
				destroy()
				t.Fatalf("s3.New with sealed mirror source: %v", err)
			}
			_ = client.Close()
			destroy()
			if _, err := source.Credentials(); err == nil {
				t.Error("source returned credentials after bundle Destroy")
			} else {
				for _, marker := range []string{access, secret, token} {
					if strings.Contains(err.Error(), marker) {
						t.Errorf("destroyed source error leaked %q: %v", marker, err)
					}
				}
			}
		}
	})

	t.Run("missing file and missing identity fail closed", func(t *testing.T) {
		id := sopsagetest.NewIdentity(t)
		missingDir := filepath.Join(t.TempDir(), "empty")
		if source, destroy, err := loadMirrorS3Source(settings.Mirror{SecretsDir: missingDir, AgeIdentityFile: id.Path}); err == nil || source != nil || destroy != nil || !errors.Is(err, secrets.ErrNotFound) {
			t.Errorf("missing mirror file: source=%v destroy=%t err=%v, want ErrNotFound", source, destroy != nil, err)
		}
		dir := filepath.Join(t.TempDir(), "secrets")
		sealCmdMirrorSecrets(t, dir, access, secret, "")
		missingID := filepath.Join(t.TempDir(), "missing.agekey")
		if source, destroy, err := loadMirrorS3Source(settings.Mirror{SecretsDir: dir, AgeIdentityFile: missingID}); err == nil || source != nil || destroy != nil || !errors.Is(err, secrets.ErrIdentity) {
			t.Errorf("missing identity: source=%v destroy=%t err=%v, want ErrIdentity", source, destroy != nil, err)
		}
	})

	t.Run("wrong identity is decrypt failure and loose perms fail", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "secrets")
		sealCmdMirrorSecrets(t, dir, access, secret, "")
		wrong := sopsagetest.NewIdentity(t)
		if source, destroy, err := loadMirrorS3Source(settings.Mirror{SecretsDir: dir, AgeIdentityFile: wrong.Path}); err == nil || source != nil || destroy != nil || !errors.Is(err, secrets.ErrDecrypt) {
			t.Errorf("wrong identity: source=%v destroy=%t err=%v, want ErrDecrypt", source, destroy != nil, err)
		}
		right := sopsagetest.NewIdentity(t)
		dir2 := filepath.Join(t.TempDir(), "secrets2")
		sealer := sopsagetest.Sealer(dir2, right)
		if err := sealer.Set(secrets.Mirror, secrets.MirrorS3AccessKeyID, []byte(access)); err != nil {
			t.Fatal(err)
		}
		if err := sealer.Set(secrets.Mirror, secrets.MirrorS3SecretAccessKey, []byte(secret)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(right.Path, 0o644); err != nil {
			t.Fatal(err)
		}
		if source, destroy, err := loadMirrorS3Source(settings.Mirror{SecretsDir: dir2, AgeIdentityFile: right.Path}); err == nil || source != nil || destroy != nil || !errors.Is(err, secrets.ErrIdentity) {
			t.Errorf("loose identity perms: source=%v destroy=%t err=%v, want ErrIdentity", source, destroy != nil, err)
		}
	})

	t.Run("missing credential key fails closed and never reads mirror-read", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "secrets")
		id := sopsagetest.NewIdentity(t)
		if err := sopsagetest.Sealer(dir, id).Set(secrets.Mirror, secrets.MirrorS3AccessKeyID, []byte(access)); err != nil {
			t.Fatal(err)
		}
		if source, destroy, err := loadMirrorS3Source(settings.Mirror{SecretsDir: dir, AgeIdentityFile: id.Path}); err == nil || source != nil || destroy != nil || !errors.Is(err, secrets.ErrMissingKey) {
			t.Errorf("missing secret key: source=%v destroy=%t err=%v, want ErrMissingKey", source, destroy != nil, err)
		} else if strings.Contains(err.Error(), access) {
			t.Errorf("missing key error leaked access key: %v", err)
		}
		// Only mirror-read.sops.yaml exists: the mirror loader must not read it.
		onlyReadDir := filepath.Join(t.TempDir(), "secrets")
		if err := os.MkdirAll(onlyReadDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(onlyReadDir, "mirror-read.sops.yaml"), []byte("mirror-read decoy marker"), 0o600); err != nil {
			t.Fatal(err)
		}
		id2 := sopsagetest.NewIdentity(t)
		if source, destroy, err := loadMirrorS3Source(settings.Mirror{SecretsDir: onlyReadDir, AgeIdentityFile: id2.Path}); err == nil || source != nil || destroy != nil || !errors.Is(err, secrets.ErrNotFound) {
			t.Errorf("mirror-read only dir: source=%v destroy=%t err=%v, want ErrNotFound", source, destroy != nil, err)
		} else if strings.Contains(err.Error(), "mirror-read decoy marker") {
			t.Errorf("error leaked decoy file content: %v", err)
		}
	})
}

func setMirrorEnvForTest(t *testing.T, overrides map[string]string) {
	t.Helper()
	values := map[string]string{
		settings.EnvDatabaseURL:            "host=/nonexistent user=mc_mirror dbname=mirror sslmode=disable",
		settings.EnvSecretsDir:             "",
		settings.EnvAgeIdentityFile:        "",
		settings.EnvMirrorS3Endpoint:       "https://s3.example.invalid",
		settings.EnvMirrorS3Region:         "us-east-1",
		settings.EnvMirrorS3Bucket:         "mirror-bucket",
		settings.EnvMirrorS3Prefix:         "",
		settings.EnvMirrorS3PathStyle:      "true",
		settings.EnvMirrorPollInterval:     "",
		settings.EnvMirrorSegmentMaxEvents: "",
		settings.EnvMirrorSegmentMaxBytes:  "",
		settings.EnvMirrorSegmentMaxOpen:   "",
		settings.EnvMirrorRowGroupMaxRows:  "",
		settings.EnvMirrorRowGroupMaxBytes: "",
		settings.EnvMirrorPartBytes:        "",
		settings.EnvMirrorAlertFailures:    "",
		settings.EnvMirrorAlertLag:         "",
	}
	for k, v := range overrides {
		values[k] = v
	}
	for k, v := range values {
		t.Setenv(k, v)
	}
}

func TestS_72_3_MirrorEgressRulesAndConfigFailClosed(t *testing.T) {
	secretsDir := filepath.Join(t.TempDir(), "secrets")
	idPath := sealCmdMirrorSecrets(t, secretsDir, "EGRESS_ACCESS_CANARY", "EGRESS_SECRET_CANARY", "EGRESS_TOKEN_CANARY")
	base := map[string]string{
		settings.EnvSecretsDir:      secretsDir,
		settings.EnvAgeIdentityFile: idPath,
	}

	t.Run("refuses bad endpoints and bucket before network or DB", func(t *testing.T) {
		cases := []struct {
			name     string
			over     map[string]string
			wantText string
		}{
			{"plain HTTP non-loopback", map[string]string{settings.EnvMirrorS3Endpoint: "http://s3.example.invalid"}, "configure S3 client"},
			{"metadata link-local", map[string]string{settings.EnvMirrorS3Endpoint: "https://169.254.169.254"}, "configure S3 client"},
			{"bad scheme", map[string]string{settings.EnvMirrorS3Endpoint: "ftp://s3.example.invalid"}, "configure S3 client"},
			{"bad bucket", map[string]string{settings.EnvMirrorS3Bucket: "INVALID_BUCKET"}, "configure S3 client"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				over := map[string]string{}
				for k, v := range base {
					over[k] = v
				}
				for k, v := range tc.over {
					over[k] = v
				}
				setMirrorEnvForTest(t, over)
				var stdout, stderr bytes.Buffer
				code := run([]string{"mirror"}, &stdout, &stderr)
				if code != 1 || stdout.Len() != 0 {
					t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
				}
				if !strings.Contains(stderr.String(), tc.wantText) {
					t.Errorf("stderr = %q, want %q", stderr.String(), tc.wantText)
				}
				for _, marker := range []string{"EGRESS_ACCESS_CANARY", "EGRESS_SECRET_CANARY", "EGRESS_TOKEN_CANARY"} {
					if strings.Contains(stderr.String(), marker) {
						t.Errorf("stderr leaked %q: %s", marker, stderr.String())
					}
				}
			})
		}
	})

	t.Run("refuses DSN password without leaking it", func(t *testing.T) {
		over := map[string]string{
			settings.EnvSecretsDir:      base[settings.EnvSecretsDir],
			settings.EnvAgeIdentityFile: base[settings.EnvAgeIdentityFile],
			settings.EnvDatabaseURL:     "postgres://mc_mirror:DSN_PASSWORD_CANARY@localhost/mirror?sslmode=disable",
		}
		setMirrorEnvForTest(t, over)
		var stdout, stderr bytes.Buffer
		code := run([]string{"mirror"}, &stdout, &stderr)
		if code != 1 || stdout.Len() != 0 {
			t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stderr.String(), "must not contain password") {
			t.Errorf("stderr = %q, want password refusal", stderr.String())
		}
		if strings.Contains(stderr.String(), "DSN_PASSWORD_CANARY") {
			t.Errorf("stderr leaked DSN password: %s", stderr.String())
		}
	})

	t.Run("usage help and missing settings are sanitized", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"mirror", "--secrets-dir", "/tmp/should-not-be-a-flag"}, &stdout, &stderr)
		if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "usage: mc mirror") {
			t.Errorf("flag rejection exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		stdout.Reset()
		stderr.Reset()
		code = run([]string{"help"}, &stdout, &stderr)
		if code != 0 || !strings.Contains(stdout.String(), "mirror") {
			t.Errorf("help exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if !isCommand("mirror") {
			t.Error("mirror is not in commands")
		}
		// Clear required mirror settings.
		setMirrorEnvForTest(t, map[string]string{
			settings.EnvMirrorS3Endpoint: "",
			settings.EnvDatabaseURL:      "",
		})
		stdout.Reset()
		stderr.Reset()
		code = run([]string{"mirror"}, &stdout, &stderr)
		if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), settings.EnvMirrorS3Endpoint) {
			t.Errorf("missing settings exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})
}

var _ = context.Background
