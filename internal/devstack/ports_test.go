package devstack

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestS_24_1_PortDerivationStableAndInRange(t *testing.T) {
	a := filepath.Join(t.TempDir(), "a")
	b := filepath.Join(t.TempDir(), "b")
	seen := map[string]int{}
	for _, dir := range []string{a, b} {
		for _, service := range []string{"app", "signer", "ghfake"} {
			port, err := DerivePort(dir, service)
			if err != nil {
				t.Fatal(err)
			}
			if port < 20000 || port > 29999 {
				t.Errorf("DerivePort(%s,%s) = %d, want 20000-29999", dir, service, port)
			}
			again, err := DerivePort(dir, service)
			if err != nil || again != port {
				t.Errorf("DerivePort(%s,%s) not stable: %d then %d (%v)", dir, service, port, again, err)
			}
			seen[fmt.Sprintf("%s/%s", dir, service)] = port
		}
	}
	if seen[a+"/app"] == seen[b+"/app"] {
		t.Errorf("derived app ports collide across directories: %d", seen[a+"/app"])
	}
	if seen[a+"/app"] == seen[a+"/signer"] || seen[a+"/app"] == seen[a+"/ghfake"] || seen[a+"/signer"] == seen[a+"/ghfake"] {
		t.Errorf("derived ports collide across services: %v", seen)
	}
}

func TestS_24_1_PortBumpWrapAndNoStackReuse(t *testing.T) {
	used := map[int]bool{20002: true}
	blocked := map[int]bool{29999: true, 20000: true, 20001: true, 20002: true}
	probe := func(port int) error {
		if blocked[port] {
			return fmt.Errorf("port %d busy", port)
		}
		return nil
	}
	port, err := nextFreePort(29999, used, probe)
	if err != nil {
		t.Fatal(err)
	}
	if port != 20003 {
		t.Errorf("nextFreePort wrapped to %d, want 20003 (skip blocked and used)", port)
	}

	// A port already taken by this stack is never reused even when free.
	used2 := map[int]bool{20100: true}
	port, err = nextFreePort(20100, used2, func(int) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if port == 20100 {
		t.Errorf("nextFreePort reused this stack's port %d", port)
	}
}

func TestS_24_1_HeldPortIsBumpedAndRetryMovesOn(t *testing.T) {
	dir := t.TempDir()
	blockedPort, err := DerivePort(dir, "app")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", blockedPort))
	if err != nil {
		t.Skipf("cannot bind derived port %d for the held-port test: %v", blockedPort, err)
	}
	defer ln.Close()

	alloc := newPortAllocator(dir)
	got, err := alloc.alloc("app")
	if err != nil {
		t.Fatal(err)
	}
	if got == blockedPort {
		t.Fatalf("alloc returned held port %d", got)
	}
	if got < 20000 || got > 29999 {
		t.Fatalf("bumped port %d out of range", got)
	}

	// A bind failure before ready retries from the next port and releases the
	// failed one.
	probe := func(port int) error { return nil }
	alloc2 := &portAllocator{stackDir: dir, used: map[int]bool{}, probe: probe}
	first, err := alloc2.allocFrom("app", 25000)
	if err != nil || first != 25000 {
		t.Fatalf("first alloc = %d, %v", first, err)
	}
	second, err := alloc2.retry("app", first)
	if err != nil || second != 25001 {
		t.Fatalf("retry alloc = %d, %v, want 25001", second, err)
	}
	if alloc2.used[first] {
		t.Errorf("failed port %d still marked used", first)
	}
	if !alloc2.used[second] {
		t.Errorf("retry port %d not marked used", second)
	}
}

func TestS_24_1_StackNamesRejectTestPrefixAndTraversal(t *testing.T) {
	good := []string{"dev", "a", "stack-1", "worktree"}
	for _, name := range good {
		if err := validateName(name); err != nil {
			t.Errorf("validateName(%q) = %v, want nil", name, err)
		}
	}
	bad := []string{"test-x", "test-", "../x", "a/b", "A", "", "-a", "has_underscore", "123", string(make([]byte, 33))}
	for _, name := range bad {
		if err := validateName(name); err == nil {
			t.Errorf("validateName(%q) succeeded, want refused", name)
		}
	}
	if _, err := StackDir(t.TempDir(), "test-x"); err == nil {
		t.Error("StackDir accepted test-x")
	}
	if _, err := StackDir(t.TempDir(), "../x"); err == nil {
		t.Error("StackDir accepted ../x")
	}
	root := t.TempDir()
	dir, err := StackDir(root, "dev")
	if err != nil {
		t.Fatal(err)
	}
	if dir != filepath.Join(root, ".mc", "dev") {
		t.Errorf("StackDir = %q", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}
