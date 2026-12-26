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
// state fails closed. The one-time invite URL is returned in memory for the
// supervisor's ready line only.
func provisionDevBootstrap(ctx context.Context, req devstack.BootstrapRequest) (string, error) {
	if req.DatabaseURL == "" || req.AppPort <= 0 || req.Origin == "" {
		return "", errors.New("devstack bootstrap request is incomplete")
	}
	if req.Origin != fmt.Sprintf("http://localhost:%d", req.AppPort) {
		return "", errors.New("devstack bootstrap origin is not the localhost app origin")
	}
	pool, err := openRolePool(ctx, req.DatabaseURL, store.RoleApp)
	if err != nil {
		return "", fmt.Errorf("open app database: %w", err)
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
		return "", err
	}
	return res.InviteURL, nil
}
