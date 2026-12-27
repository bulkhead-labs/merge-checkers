package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/play"
)

func TestS_275_4_OldPlaygroundNeedsFresh(t *testing.T) {
	old := playUICheck
	playUICheck = func() error { return nil }
	t.Cleanup(func() { playUICheck = old })

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"seeded", nil},
		{"no-seed", []string{"--no-seed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/tmp\n\ngo 1.27.5\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			t.Chdir(root)
			name := "s275-old"
			stackDir := filepath.Join(root, ".mc", name)
			if err := os.MkdirAll(stackDir, 0o700); err != nil {
				t.Fatal(err)
			}
			oldState := []byte(`{"v":1,"stage":"world","org":"local","repo":"app","world_ready":true}` + "\n")
			statePath := filepath.Join(stackDir, play.StateFileName)
			if err := os.WriteFile(statePath, oldState, 0o600); err != nil {
				t.Fatal(err)
			}
			args := append([]string{"play", "--name", name}, tc.args...)
			var stdout, stderr bytes.Buffer
			code := run(args, &stdout, &stderr)
			if code != 1 {
				t.Errorf("exit code = %d, want 1; stderr=%q", code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty (no stack started)", stdout.String())
			}
			for _, want := range []string{
				"this playground was made by an older version (local/app)",
				"run mc play --name " + name + " --fresh",
			} {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("stderr = %q, want %q", stderr.String(), want)
				}
			}
			got, err := os.ReadFile(statePath)
			if err != nil {
				t.Fatalf("state file removed or unreadable: %v", err)
			}
			if !bytes.Equal(got, oldState) {
				t.Errorf("old state file was modified: %q", got)
			}
			for _, absent := range []string{play.ModelScriptFileName, "stack.json", "stack.lock", "play-work"} {
				if _, err := os.Stat(filepath.Join(stackDir, absent)); !os.IsNotExist(err) {
					t.Errorf("mc play created %s before refusing the old playground: %v", absent, err)
				}
			}
			entries, err := os.ReadDir(stackDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != play.StateFileName {
				t.Errorf("stack dir entries = %v, want only %s", entries, play.StateFileName)
			}
		})
	}
}
