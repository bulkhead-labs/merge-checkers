package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type recordedScanFindings struct {
	messages []string
}

func (r *recordedScanFindings) Errorf(format string, args ...any) {
	r.messages = append(r.messages, fmt.Sprintf(format, args...))
}

func (r *recordedScanFindings) has(path string) bool {
	for _, msg := range r.messages {
		if strings.Contains(msg, path) {
			return true
		}
	}
	return false
}

// TestS_66_1_SecretScanToleratesVanishedFiles checks that the S-22-7 secret
// scan skips only files that vanished, still reports secrets in remaining
// files and in the post-walk ghfake/state.json, and keeps other errors fatal.
func TestS_66_1_SecretScanToleratesVanishedFiles(t *testing.T) {
	mark := []byte("super-secret-webhook-value")
	makeTree := func(t *testing.T) string {
		t.Helper()
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "ghfake"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "ghfake", "state.json"), []byte(`{"apps":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "other.txt"), []byte("nothing here\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "vanished.txt"), []byte("temporary\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return root
	}

	t.Run("vanished_file_is_skipped", func(t *testing.T) {
		root := makeTree(t)
		vanished := filepath.Join(root, "vanished.txt")
		readFile := func(path string) ([]byte, error) {
			if path == vanished {
				return nil, fs.ErrNotExist
			}
			return os.ReadFile(path)
		}
		rep := &recordedScanFindings{}
		if err := scanTreeForSecret(rep, root, mark, readFile); err != nil {
			t.Fatalf("scan error = %v, want nil", err)
		}
		if len(rep.messages) != 0 {
			t.Errorf("findings = %v, want none", rep.messages)
		}
	})

	t.Run("secret_in_other_file_is_reported", func(t *testing.T) {
		root := makeTree(t)
		leak := filepath.Join(root, "leak.txt")
		if err := os.WriteFile(leak, append([]byte("header\n"), mark...), 0o600); err != nil {
			t.Fatal(err)
		}
		vanished := filepath.Join(root, "vanished.txt")
		readFile := func(path string) ([]byte, error) {
			if path == vanished {
				return nil, fs.ErrNotExist
			}
			return os.ReadFile(path)
		}
		rep := &recordedScanFindings{}
		if err := scanTreeForSecret(rep, root, mark, readFile); err != nil {
			t.Fatalf("scan error = %v, want nil", err)
		}
		if !rep.has(leak) {
			t.Errorf("findings = %v, want leak in %s", rep.messages, leak)
		}
	})

	t.Run("secret_in_state_json_after_walk_is_reported", func(t *testing.T) {
		root := makeTree(t)
		statePath := filepath.Join(root, "ghfake", "state.json")
		tempPath := filepath.Join(root, "ghfake", "state.json.tmp-123")
		if err := os.WriteFile(tempPath, []byte("tmp"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Simulate ghfake's atomic rename: during the walk state.json is
		// gone and the temp file vanishes; after the walk state.json holds
		// the secret.
		stateReads := 0
		readFile := func(path string) ([]byte, error) {
			switch path {
			case statePath:
				stateReads++
				if stateReads == 1 {
					return nil, fs.ErrNotExist
				}
				return []byte(`{"leaked":"` + string(mark) + `"}`), nil
			case tempPath:
				return nil, fs.ErrNotExist
			default:
				return os.ReadFile(path)
			}
		}
		rep := &recordedScanFindings{}
		if err := scanTreeForSecret(rep, root, mark, readFile); err != nil {
			t.Fatalf("scan error = %v, want nil", err)
		}
		if !rep.has(statePath) {
			t.Errorf("findings = %v, want secret in %s", rep.messages, statePath)
		}
		if stateReads != 2 {
			t.Errorf("state.json reads = %d, want 2 (walk and post-walk)", stateReads)
		}
	})

	t.Run("permission_error_is_fatal", func(t *testing.T) {
		root := makeTree(t)
		blocked := filepath.Join(root, "other.txt")
		readFile := func(path string) ([]byte, error) {
			if path == blocked {
				return nil, fs.ErrPermission
			}
			return os.ReadFile(path)
		}
		rep := &recordedScanFindings{}
		err := scanTreeForSecret(rep, root, mark, readFile)
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("scan error = %v, want fs.ErrPermission", err)
		}
	})

	t.Run("missing_state_json_is_fatal", func(t *testing.T) {
		root := makeTree(t)
		if err := os.Remove(filepath.Join(root, "ghfake", "state.json")); err != nil {
			t.Fatal(err)
		}
		rep := &recordedScanFindings{}
		if err := scanTreeForSecret(rep, root, mark, nil); err == nil {
			t.Fatal("scan error = nil, want missing state.json to fail")
		}
	})
}
