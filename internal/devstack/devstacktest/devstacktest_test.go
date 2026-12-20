package devstacktest

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

func TestStackNamesAreUniqueE2ENames(t *testing.T) {
	pattern := regexp.MustCompile(`^e2e-[0-9]+-[0-9a-f]{8}-[0-9]+$`)
	a, b := nextStackName(), nextStackName()
	if a == b {
		t.Fatalf("nextStackName returned duplicate %q", a)
	}
	for _, name := range []string{a, b} {
		if !pattern.MatchString(name) {
			t.Errorf("stack name %q does not match %s", name, pattern)
		}
		if len(name) > 32 {
			t.Errorf("stack name %q is longer than 32 characters", name)
		}
	}
}

func TestSweepStaleE2ESkipsLockedAndRemovesUnlocked(t *testing.T) {
	root := t.TempDir()
	mcDir := filepath.Join(root, ".mc")
	mustMkdir := func(name string) string {
		dir := filepath.Join(mcDir, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	liveDir := mustMkdir("e2e-live")
	deadDir := mustMkdir("e2e-dead")
	otherDir := mustMkdir("devtest-keep")
	nolockDir := mustMkdir("e2e-nolock")
	artifactsDir := mustMkdir("e2e-artifacts")
	_ = artifactsDir
	_ = deadDir
	_ = otherDir
	_ = nolockDir

	liveLock := filepath.Join(liveDir, "stack.lock")
	f, err := os.OpenFile(liveLock, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("hold live stack lock: %v", err)
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	if err := os.WriteFile(filepath.Join(deadDir, "stack.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	var stopped []string
	err = sweepStaleWith(root, func(name string) error {
		stopped = append(stopped, name)
		return os.RemoveAll(filepath.Join(mcDir, name))
	})
	if err != nil {
		t.Fatalf("sweepStaleWith: %v", err)
	}
	got := strings.Join(stopped, ",")
	wantSet := map[string]bool{"e2e-dead": true, "e2e-nolock": true}
	if len(stopped) != len(wantSet) {
		t.Fatalf("stopped %v, want exactly %v", stopped, wantSet)
	}
	for _, name := range stopped {
		if !wantSet[name] {
			t.Errorf("sweep stopped unexpected stack %q (all: %s)", name, got)
		}
	}
	if _, err := os.Stat(liveDir); err != nil {
		t.Errorf("locked stack dir removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(mcDir, "devtest-keep")); err != nil {
		t.Errorf("non-e2e stack dir removed: %v", err)
	}
	if _, err := os.Stat(artifactsDir); err != nil {
		t.Errorf("e2e-artifacts dir removed by stale sweep: %v", err)
	}
	if _, err := os.Stat(deadDir); !os.IsNotExist(err) {
		t.Errorf("unlocked stack dir remains: %v", err)
	}
	if _, err := os.Stat(nolockDir); !os.IsNotExist(err) {
		t.Errorf("unlocked stack dir without lock file remains: %v", err)
	}
}

func TestCaptureArtifactsAllowlistAndRedaction(t *testing.T) {
	stackDir := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(stackDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("logs/serve.log", "serve ok\n")
	write("logs/worker.log", "worker ok\n")
	write("stack.json", `{"version":1}`+"\n")
	write("ghfake/state.json", `{"version":1,"check_runs":{}}`+"\n")
	write("pg/postgres.log", "postgres ok\n")
	write("ghfake/control.token", "control-secret-0123456789\n")
	write("keys/signer.agekey", "AGE-SECRET-KEY-1DO-NOT-COPY\n")
	write("secrets/app.sops.yaml", "ENC[AES256_GCM,data:secret]\n")
	write("pg/data/base/1", "pg data must not be copied\n")

	extras := []artifactFile{
		{name: "sse-transcript.txt", data: []byte("id: 1\ndata: {}\n\n")},
		{name: "http-trace.jsonl", data: []byte(`{"method":"GET","path":"/v1/events","status":200}` + "\n")},
	}
	secrets := []string{"webhook-secret-value-0123456789"}
	dest := filepath.Join(t.TempDir(), "artifacts")
	kept, _, err := saveArtifacts(stackDir, dest, extras, secrets)
	if err != nil {
		t.Fatalf("saveArtifacts: %v", err)
	}
	want := map[string]bool{
		"stack.json":         true,
		"ghfake/state.json":  true,
		"logs/serve.log":     true,
		"logs/worker.log":    true,
		"pg/postgres.log":    true,
		"sse-transcript.txt": true,
		"http-trace.jsonl":   true,
	}
	if len(kept) != len(want) {
		t.Errorf("kept = %v, want %v", kept, want)
	}
	for _, rel := range kept {
		if !want[rel] {
			t.Errorf("unexpected artifact %q copied", rel)
		}
		if info, err := os.Stat(filepath.Join(dest, filepath.FromSlash(rel))); err != nil {
			t.Errorf("missing artifact %q: %v", rel, err)
		} else if info.Mode().Perm() != 0o600 {
			t.Errorf("artifact %q mode = %o, want 0600", rel, info.Mode().Perm())
		}
	}
	for _, forbidden := range []string{
		"keys/signer.agekey",
		"secrets/app.sops.yaml",
		"ghfake/control.token",
		"pg/data/base/1",
	} {
		if _, err := os.Stat(filepath.Join(dest, filepath.FromSlash(forbidden))); !os.IsNotExist(err) {
			t.Errorf("forbidden artifact %q was copied (err=%v)", forbidden, err)
		}
	}
	// No allowed artifact's content includes the control token or secrets.
	for _, rel := range kept {
		data, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("control-secret")) ||
			bytes.Contains(data, []byte("AGE-SECRET-KEY")) ||
			bytes.Contains(data, []byte("ENC[AES256_GCM")) {
			t.Errorf("artifact %q contains forbidden content", rel)
		}
	}

	cases := []struct {
		name    string
		content string
	}{
		{"api token", "Authorization: Bearer mct_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		{"ghfake user token", "token=ghp_" + strings.Repeat("a", 36)},
		{"control token", "bearer control-secret-0123456789"},
		{"webhook secret", "secret webhook-secret-value-0123456789"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			badStack := t.TempDir()
			if err := os.MkdirAll(filepath.Join(badStack, "logs"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(badStack, "ghfake"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(badStack, "ghfake", "control.token"), []byte("control-secret-0123456789\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(badStack, "logs", "serve.log"), []byte(tc.content+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			badDest := filepath.Join(t.TempDir(), "artifacts")
			_, _, err := saveArtifacts(badStack, badDest, nil, secrets)
			if err == nil {
				t.Fatalf("saveArtifacts kept secret material (%s)", tc.name)
			}
			if _, statErr := os.Stat(badDest); !os.IsNotExist(statErr) {
				t.Errorf("artifact directory created despite secret material: %v", statErr)
			}
		})
	}
}
