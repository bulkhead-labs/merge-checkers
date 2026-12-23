package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/play"
)

func TestS_123_1_PlayFlags(t *testing.T) {
	flags, err := parsePlayFlags([]string{"--name", "play-alt", "--fresh", "--no-seed"})
	if err != nil {
		t.Fatalf("parsePlayFlags valid: %v", err)
	}
	if flags.name != "play-alt" || !flags.fresh || !flags.noSeed {
		t.Errorf("flags = %+v, want name play-alt fresh no-seed", flags)
	}
	defaults, err := parsePlayFlags(nil)
	if err != nil {
		t.Fatalf("parsePlayFlags defaults: %v", err)
	}
	if defaults.name != "play" || defaults.fresh || defaults.noSeed {
		t.Errorf("defaults = %+v, want name play fresh=false no-seed=false", defaults)
	}

	cases := []struct {
		name string
		args []string
	}{
		{"unknown flag", []string{"--bogus"}},
		{"keep rejected", []string{"--keep"}},
		{"skip flag rejected", []string{"--skip-auth"}},
		{"insecure flag rejected", []string{"--insecure"}},
		{"extra argument", []string{"extra"}},
		{"bad name", []string{"--name", "Bad_Name"}},
		{"test prefix", []string{"--name", "test-play"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(append([]string{"play"}, tc.args...), &stdout, &stderr)
			if code != 2 {
				t.Errorf("exit code = %d, want 2; stderr=%q", code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
			if !strings.Contains(stderr.String(), "usage: mc play [--name NAME] [--fresh] [--no-seed]") {
				t.Errorf("stderr = %q, want play usage", stderr.String())
			}
		})
	}
}

func TestS_123_1_PlayUIPreflight(t *testing.T) {
	if err := play.CheckUI(fstest.MapFS{}); err == nil {
		t.Fatal("CheckUI accepted an empty embedded UI")
	} else if !strings.Contains(err.Error(), "UI is not built") ||
		!strings.Contains(err.Error(), "make play") || !strings.Contains(err.Error(), "make build") {
		t.Errorf("CheckUI missing-UI error = %q, want make play/make build hint", err)
	}
	if err := play.CheckUI(fstest.MapFS{"index.html": {Data: []byte("<html></html>")}}); err != nil {
		t.Errorf("CheckUI with index.html = %v, want nil", err)
	}

	old := playUICheck
	playUICheck = func() error { return play.CheckUI(fstest.MapFS{}) }
	t.Cleanup(func() { playUICheck = old })

	root, err := findRepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	name := "s123-ui-missing"
	stackDir := filepath.Join(root, ".mc", name)
	_ = os.RemoveAll(stackDir)
	var stdout, stderr bytes.Buffer
	code := run([]string{"play", "--name", name, "--fresh"}, &stdout, &stderr)
	if code != 1 {
		t.Errorf("missing-UI exit = %d, want 1; stderr=%q", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("missing-UI stdout = %q, want empty", stdout.String())
	}
	for _, want := range []string{"UI is not built", "make play", "make build"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("missing-UI stderr = %q, want %q", stderr.String(), want)
		}
	}
	if _, err := os.Stat(stackDir); !os.IsNotExist(err) {
		t.Errorf("missing-UI preflight created or removed the stack dir: %v", err)
	}
}

func TestS_123_1_PlayFreshLifecycle(t *testing.T) {
	root := t.TempDir()
	name := "play"
	stackDir := filepath.Join(root, ".mc", name)
	if err := os.MkdirAll(stackDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(stackDir, "stack.lock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lockFile.Close()
		t.Fatalf("hold stack lock: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stackDir, "supervisor.pid"), []byte(`{"pid":424242}`+"\n"), 0o600); err != nil {
		_ = lockFile.Close()
		t.Fatal(err)
	}

	// Without --fresh a running stack is left alone and is not removed.
	var out bytes.Buffer
	called := false
	stop := func(ctx context.Context, root, name string, remove bool) error {
		called = true
		return devstack.Stop(ctx, root, name, remove)
	}
	if err := preparePlayStack(context.Background(), root, name, false, &out, stop); err != nil {
		t.Fatalf("non-fresh prepare: %v", err)
	}
	if called {
		t.Error("non-fresh prepare called stopRemove")
	}

	// --fresh refuses a running stack and leaves it alone.
	out.Reset()
	err = preparePlayStack(context.Background(), root, name, true, &out, stop)
	_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	_ = lockFile.Close()
	if err == nil {
		t.Fatal("--fresh removed a running stack")
	}
	if called {
		t.Error("--fresh called stopRemove on a running stack")
	}
	for _, want := range []string{"already running", "424242", "mc dev stop --name play"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("busy error = %q, want %q", err.Error(), want)
		}
	}
	if _, statErr := os.Stat(stackDir); statErr != nil {
		t.Fatalf("busy stack dir removed: %v", statErr)
	}

	// With the lock free, --fresh removes the stopped stack through
	// devstack.Stop(..., true) and prints the play removal line.
	if err := os.WriteFile(filepath.Join(stackDir, "old-state.txt"), []byte("leftover\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := preparePlayStack(context.Background(), root, name, true, &out, devstack.Stop); err != nil {
		t.Fatalf("--fresh stale cleanup: %v", err)
	}
	if !strings.Contains(out.String(), "removing previous play stack .mc/play/") {
		t.Errorf("stale cleanup output = %q, want removal line", out.String())
	}
	if _, err := os.Stat(stackDir); !os.IsNotExist(err) {
		t.Errorf("stale stack dir still exists: %v", err)
	}
}
