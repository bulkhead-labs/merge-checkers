package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// TestS_199_13_WorkerRefusesNonWorkerDSN proves mc worker connects only as
// mc_worker: an mc_app (or other runtime role) DSN is refused.
func TestS_199_13_WorkerRefusesNonWorkerDSN(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	if _, err := openRolePool(ctx, db.DSNAs(store.RoleWorker), store.RoleWorker); err != nil {
		t.Fatalf("openRolePool as mc_worker: %v", err)
	}
	for _, role := range []string{store.RoleApp, store.RoleSigner, store.RoleOwner, store.RoleMirror} {
		pool, err := openRolePool(ctx, db.DSNAs(role), store.RoleWorker)
		if err == nil {
			if pool != nil {
				pool.Close()
			}
			t.Errorf("openRolePool accepted %s DSN as mc_worker", role)
			continue
		}
		if !strings.Contains(err.Error(), "want "+store.RoleWorker) {
			t.Errorf("openRolePool(%s) error = %v, want mention want mc_worker", role, err)
		}
	}

	t.Setenv(settings.EnvDatabaseURL, db.DSNAs(store.RoleApp))
	t.Setenv(settings.EnvSecretsDir, "")
	t.Setenv(settings.EnvAgeIdentityFile, "")
	var out, errOut bytes.Buffer
	code := runWorker(nil, &out, &errOut)
	if code != 1 {
		t.Fatalf("mc worker with mc_app DSN exit = %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), `want mc_worker`) {
		t.Errorf("mc worker stderr = %q, want refusal naming want mc_worker", errOut.String())
	}
	if out.Len() != 0 {
		t.Errorf("mc worker stdout = %q, want empty (no ready line)", out.String())
	}
}
