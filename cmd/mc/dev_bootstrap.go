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

// provisionDevBootstrap calls the same enrollment bootstrap function as
// `mc init keys`, with org local, rp_id localhost and origin
// http://localhost:<app port>. A fully initialized stack is a no-op; partial
// state fails closed. Before the first key exists, a restart closes the old
// setup code and issues a new one. The one-time setup code and link URL are
// returned in memory for the supervisor's ready line only.
func provisionDevBootstrap(ctx context.Context, req devstack.BootstrapRequest) (devstack.BootstrapResult, error) {
	if req.DatabaseURL == "" || req.AppPort <= 0 || req.Origin == "" {
		return devstack.BootstrapResult{}, errors.New("devstack bootstrap request is incomplete")
	}
	if req.Origin != fmt.Sprintf("http://localhost:%d", req.AppPort) {
		return devstack.BootstrapResult{}, errors.New("devstack bootstrap origin is not the localhost app origin")
	}
	pool, err := openRolePool(ctx, req.DatabaseURL, store.RoleApp)
	if err != nil {
		return devstack.BootstrapResult{}, fmt.Errorf("open app database: %w", err)
	}
	defer pool.Close()
	res, err := enroll.Bootstrap(ctx, pool, enroll.BootstrapOptions{
		Org:              "local",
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
