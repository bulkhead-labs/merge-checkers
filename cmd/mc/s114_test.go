package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

// S-114-1/S-114-6: sealed mirror-read loading at the cmd/mc boundary.
func TestS_114_1_LoadMirrorReadS3SourceSealedAndFailClosed(t *testing.T) {
	const access = "READ_LOADER_ACCESS_CANARY"
	const secret = "READ_LOADER_SECRET_CANARY"
	const token = "READ_LOADER_TOKEN_CANARY"
	t.Run("sealed mirror-read with token redacted and cleared", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "secrets")
		id := sopsagetest.NewIdentity(t)
		sealer := sopsagetest.Sealer(dir, id)
		for name, value := range map[string]string{
			secrets.MirrorReadS3AccessKeyID:     access,
			secrets.MirrorReadS3SecretAccessKey: secret,
			secrets.MirrorReadS3SessionToken:    token,
		} {
			if err := sealer.Set(secrets.MirrorRead, name, []byte(value)); err != nil {
				t.Fatal(err)
			}
		}
		// A decoy mirror.sops.yaml must never be read.
		if err := os.WriteFile(filepath.Join(dir, "mirror.sops.yaml"), []byte("decoy mirror write creds"), 0o600); err != nil {
			t.Fatal(err)
		}
		source, destroy, err := loadMirrorReadS3Source(dir, id.Path)
		if err != nil || source == nil || destroy == nil {
			t.Fatalf("loadMirrorReadS3Source = sourceNil=%v destroyNil=%v err=%v", source == nil, destroy == nil, err)
		}
		creds, err := source.Credentials()
		if err != nil {
			destroy()
			t.Fatalf("Credentials: %v", err)
		}
		for _, formatted := range []string{fmt.Sprint(creds), creds.String(), fmt.Sprintf("%+v", creds)} {
			for _, marker := range []string{access, secret, token} {
				if strings.Contains(formatted, marker) {
					t.Errorf("credentials leaked %q", marker)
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
			t.Fatalf("s3.New: %v", err)
		}
		_ = client.Close()
		destroy()
		if err := func() error { _, err := source.Credentials(); return err }(); err == nil {
			t.Error("source returned credentials after destroy")
		} else {
			for _, marker := range []string{access, secret, token} {
				if strings.Contains(err.Error(), marker) {
					t.Errorf("destroyed source error leaked %q", marker)
				}
			}
		}
	})

	t.Run("missing/wrong/loose/missing-key fail closed and never read mirror", func(t *testing.T) {
		id := sopsagetest.NewIdentity(t)
		missingDir := filepath.Join(t.TempDir(), "missing")
		if src, destroy, err := loadMirrorReadS3Source(missingDir, id.Path); err == nil || src != nil || destroy != nil || !errors.Is(err, secrets.ErrNotFound) {
			t.Errorf("missing mirror-read: %v %v %v", src, destroy != nil, err)
		}
		missingID := filepath.Join(t.TempDir(), "missing.agekey")
		dir := filepath.Join(t.TempDir(), "secrets")
		id2 := sopsagetest.NewIdentity(t)
		sealer := sopsagetest.Sealer(dir, id2)
		if err := sealer.Set(secrets.MirrorRead, secrets.MirrorReadS3AccessKeyID, []byte(access)); err != nil {
			t.Fatal(err)
		}
		if err := sealer.Set(secrets.MirrorRead, secrets.MirrorReadS3SecretAccessKey, []byte(secret)); err != nil {
			t.Fatal(err)
		}
		if src, destroy, err := loadMirrorReadS3Source(dir, missingID); err == nil || src != nil || destroy != nil || !errors.Is(err, secrets.ErrIdentity) {
			t.Errorf("missing identity: %v %v %v", src, destroy != nil, err)
		}
		wrong := sopsagetest.NewIdentity(t)
		if src, destroy, err := loadMirrorReadS3Source(dir, wrong.Path); err == nil || src != nil || destroy != nil || !errors.Is(err, secrets.ErrDecrypt) {
			t.Errorf("wrong identity: %v %v %v", src, destroy != nil, err)
		}
		looseDir := filepath.Join(t.TempDir(), "secrets")
		looseID := sopsagetest.NewIdentity(t)
		ls := sopsagetest.Sealer(looseDir, looseID)
		if err := ls.Set(secrets.MirrorRead, secrets.MirrorReadS3AccessKeyID, []byte(access)); err != nil {
			t.Fatal(err)
		}
		if err := ls.Set(secrets.MirrorRead, secrets.MirrorReadS3SecretAccessKey, []byte(secret)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(looseID.Path, 0o644); err != nil {
			t.Fatal(err)
		}
		if src, destroy, err := loadMirrorReadS3Source(looseDir, looseID.Path); err == nil || src != nil || destroy != nil || !errors.Is(err, secrets.ErrIdentity) {
			t.Errorf("loose identity: %v %v %v", src, destroy != nil, err)
		}
		// Only mirror.sops.yaml exists: mirror-read loader must never read it.
		onlyDir := filepath.Join(t.TempDir(), "only")
		onlyID := sopsagetest.NewIdentity(t)
		os2 := sopsagetest.Sealer(onlyDir, onlyID)
		if err := os2.Set(secrets.Mirror, secrets.MirrorS3AccessKeyID, []byte(access)); err != nil {
			t.Fatal(err)
		}
		if err := os2.Set(secrets.Mirror, secrets.MirrorS3SecretAccessKey, []byte(secret)); err != nil {
			t.Fatal(err)
		}
		if src, destroy, err := loadMirrorReadS3Source(onlyDir, onlyID.Path); err == nil || src != nil || destroy != nil || !errors.Is(err, secrets.ErrNotFound) {
			t.Errorf("only mirror file: %v %v %v", src, destroy != nil, err)
		}
		// Missing secret key fails closed without echoing access key.
		keyDir := filepath.Join(t.TempDir(), "keys")
		keyID := sopsagetest.NewIdentity(t)
		ks := sopsagetest.Sealer(keyDir, keyID)
		if err := ks.Set(secrets.MirrorRead, secrets.MirrorReadS3AccessKeyID, []byte(access)); err != nil {
			t.Fatal(err)
		}
		if src, destroy, err := loadMirrorReadS3Source(keyDir, keyID.Path); err == nil || src != nil || destroy != nil || !errors.Is(err, secrets.ErrMissingKey) {
			t.Errorf("missing key: %v %v %v", src, destroy != nil, err)
		} else if strings.Contains(err.Error(), access) {
			t.Errorf("missing key error leaked access key")
		}
	})
}

func sealCmdAppSecrets(t *testing.T, extra map[string]string) (string, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "secrets")
	id := sopsagetest.NewIdentity(t)
	sealer := sopsagetest.Sealer(dir, id)
	base := map[string]string{
		secrets.GitHubWebhookSecret:     "APP_WEBHOOK_SECRET_CANARY",
		secrets.GitHubOAuthClientID:     "Iv1.testclient",
		secrets.GitHubOAuthClientSecret: "APP_OAUTH_SECRET_CANARY",
	}
	for k, v := range extra {
		base[k] = v
	}
	for name, value := range base {
		if err := sealer.Set(secrets.App, name, []byte(value)); err != nil {
			t.Fatalf("seal app %s: %v", name, err)
		}
	}
	return dir, id.Path
}

// S-114-5: optional app.sops alert keys load safely; partial disables delivery.
func TestS_114_5_LoadAppSecretsOptionalAlertWebhook(t *testing.T) {
	const hook = "http://127.0.0.1:9/alerts/hook"
	const secret = "ALERT_SECRET_CANARY_4b2f"
	t.Run("both absent log-only", func(t *testing.T) {
		dir, id := sealCmdAppSecrets(t, nil)
		sec, err := loadAppSecrets(settings.Settings{SecretsDir: dir, AgeIdentityFile: id})
		if err != nil {
			t.Fatalf("loadAppSecrets: %v", err)
		}
		defer sec.clear()
		if sec.AlertURL != "" || len(sec.AlertSecret) != 0 || sec.AlertWarning != "" {
			t.Errorf("absent alert config = URL %q secret %d warning %q", sec.AlertURL, len(sec.AlertSecret), sec.AlertWarning)
		}
	})
	t.Run("both present enabled and cleared", func(t *testing.T) {
		dir, id := sealCmdAppSecrets(t, map[string]string{
			secrets.AlertWebhookURL:    hook,
			secrets.AlertWebhookSecret: secret,
		})
		sec, err := loadAppSecrets(settings.Settings{SecretsDir: dir, AgeIdentityFile: id})
		if err != nil {
			t.Fatalf("loadAppSecrets: %v", err)
		}
		if string(sec.OAuthClientSecret) != "APP_OAUTH_SECRET_CANARY" {
			t.Errorf("OAuth client secret = %q", string(sec.OAuthClientSecret))
		}
		if sec.AlertURL != hook || string(sec.AlertSecret) != secret || sec.AlertWarning != "" {
			t.Errorf("alert config = URL %q secretMatch %v warning %q", sec.AlertURL, string(sec.AlertSecret) == secret, sec.AlertWarning)
		}
		sec.clear()
		if sec.AlertURL != "" || sec.AlertSecret != nil {
			t.Errorf("clear did not zero alert config")
		}
	})
	for _, tc := range []struct {
		name  string
		extra map[string]string
	}{
		{"partial url only", map[string]string{secrets.AlertWebhookURL: hook}},
		{"partial secret only", map[string]string{secrets.AlertWebhookSecret: secret}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, id := sealCmdAppSecrets(t, tc.extra)
			sec, err := loadAppSecrets(settings.Settings{SecretsDir: dir, AgeIdentityFile: id})
			if err != nil {
				t.Fatalf("partial alert config must not fail serve: %v", err)
			}
			defer sec.clear()
			if sec.AlertWarning == "" || sec.AlertURL != "" || len(sec.AlertSecret) != 0 {
				t.Errorf("partial alert config = URL %q secret %d warning %q", sec.AlertURL, len(sec.AlertSecret), sec.AlertWarning)
			}
			if strings.Contains(sec.AlertWarning, secret) || strings.Contains(sec.AlertWarning, hook) {
				t.Errorf("warning leaked config values: %q", sec.AlertWarning)
			}
		})
	}
}

// S-114-6: mc doctor no-arg prints core-report usage; --host reports JSON.
func TestS_114_6_MainDoctorHostWiring(t *testing.T) {
	for _, name := range []string{
		settings.EnvMirrorS3Endpoint, settings.EnvMirrorS3Region, settings.EnvMirrorS3Bucket,
		settings.EnvMirrorS3Prefix, settings.EnvMirrorS3PathStyle,
	} {
		t.Setenv(name, "")
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"doctor"}, &stdout, &stderr)
	if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "usage: mc doctor") {
		t.Errorf("mc doctor = code %d stdout %q stderr %q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"doctor", "--host"}, &stdout, &stderr)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("mc doctor --host not configured = code %d stderr %q stdout %q", code, stderr.String(), stdout.String())
	}
	var rep doctor.HostReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("doctor --host output JSON: %v\n%s", err, stdout.String())
	}
	if rep.Schema != "mc-doctor-host-v1" || len(rep.Findings) != 4 {
		t.Errorf("doctor --host report = %+v", rep)
	}
	for _, f := range rep.Findings {
		if f.ID != "BUCKET" && f.ID != "CONFIG" && f.ID != "EGRESS" && f.ID != "REACHABLE" {
			t.Errorf("unexpected finding id %q", f.ID)
		}
	}
	// Missing --mirror flags usage path in main.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"audit", "verify", "--mirror", "--secrets-dir", "x"}, &stdout, &stderr)
	if code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
		t.Errorf("audit mirror partial flags = code %d stdout %q stderr %q", code, stdout.String(), stderr.String())
	}
}

func TestS_114_5_CloneAndClearSecretZeroesTemporary(t *testing.T) {
	raw := []byte("APP_OAUTH_SECRET_CANARY")
	copied := cloneAndClearSecret(raw)
	if string(copied) != "APP_OAUTH_SECRET_CANARY" {
		t.Fatalf("copied secret = %q", string(copied))
	}
	for i, b := range raw {
		if b != 0 {
			t.Fatalf("temporary secret byte %d = %d, want zero", i, b)
		}
	}
	if len(copied) == 0 || copied[0] == 0 {
		t.Fatal("copied secret was cleared too")
	}
}
