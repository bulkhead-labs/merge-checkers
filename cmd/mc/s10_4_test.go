package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestS_10_4_DispatchesAuditVerify(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"audit", "verify", "--dsn", "host=/nonexistent-mc-audit user=postgres dbname=x sslmode=disable"}, &stdout, &stderr)
	if code != 2 {
		t.Errorf("mc audit verify unreachable exit code = %d, want 2; stderr=%q", code, stderr.String())
	}
	if strings.Contains(stderr.String(), "not implemented") {
		t.Errorf("mc audit verify reached the not-implemented scaffold: %q", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty", stdout.String())
	}
}
