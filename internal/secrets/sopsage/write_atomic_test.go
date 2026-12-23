package sopsage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAtomicRemovesCreatedTargetOnLateFailure(t *testing.T) {
	oldSync := writeAtomicDirSync
	t.Cleanup(func() { writeAtomicDirSync = oldSync })
	writeAtomicDirSync = func(*os.File) error { return errors.New("injected directory fsync failure") }

	dir := t.TempDir()
	err := writeAtomic(dir, "signer.sops.yaml", []byte("encrypted-value"), false)
	if err == nil {
		t.Fatal("writeAtomic succeeded despite injected directory fsync failure")
	}
	if _, statErr := os.Lstat(filepath.Join(dir, "signer.sops.yaml")); !os.IsNotExist(statErr) {
		t.Errorf("late write failure left target behind: %v", statErr)
	}
	entries, readErr := os.ReadDir(dir)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		t.Errorf("late write failure left temp files behind: %v", entries)
	}
}

func TestWriteAtomicCreateOnlyFailureDoesNotRemoveExistingTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "signer.sops.yaml")
	if err := os.WriteFile(target, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(dir, "signer.sops.yaml", []byte("new-value"), false); err == nil {
		t.Fatal("writeAtomic overwrote an existing target")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "existing" {
		t.Errorf("existing target changed to %q", got)
	}
}
