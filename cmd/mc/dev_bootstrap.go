package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// devBootstrap returns the stack's enrollment bootstrap hook: it calls the
// same enrollment bootstrap function as `mc init keys` with the given org,
// rp_id localhost and origin http://localhost:<app port>. mc dev passes
// "local"; mc play passes its acme world org. A fully initialized stack is a
// no-op; partial state fails closed. Before the first key exists, a restart
// closes the old setup code and issues a new one. The one-time setup code and
// link URL are returned in memory for the supervisor's ready line only.
func devBootstrap(org string) func(ctx context.Context, req devstack.BootstrapRequest) (devstack.BootstrapResult, error) {
	return func(ctx context.Context, req devstack.BootstrapRequest) (devstack.BootstrapResult, error) {
		if req.DatabaseURL == "" || req.AppPort <= 0 || req.Origin == "" {
			return devstack.BootstrapResult{}, errors.New("devstack bootstrap request is incomplete")
		}
		if req.Origin != fmt.Sprintf("http://localhost:%d", req.AppPort) {
			return devstack.BootstrapResult{}, errors.New("devstack bootstrap origin is not the localhost app origin")
		}
		if org == "" {
			return devstack.BootstrapResult{}, errors.New("devstack bootstrap org is required")
		}
		pool, err := openRolePool(ctx, req.DatabaseURL, store.RoleApp)
		if err != nil {
			return devstack.BootstrapResult{}, fmt.Errorf("open app database: %w", err)
		}
		defer pool.Close()
		res, err := enroll.Bootstrap(ctx, pool, enroll.BootstrapOptions{
			Org:              org,
			Actor:            "init",
			GitHubLogin:      "alice",
			RPID:             "localhost",
			Origin:           req.Origin,
			Now:              time.Now,
			AllowInitialized: true,
		})
		if err != nil {
			return devstack.BootstrapResult{}, err
		}
		return devstack.BootstrapResult{InviteURL: res.InviteURL, SetupCode: res.Code}, nil
	}
}
