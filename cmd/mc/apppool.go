package main

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// openRolePool connects as role and refuses a superuser, a different session
// user, or membership in mc_owner. Callers pass store.RoleApp for serve/CLI
// tools and store.RoleWorker for the worker.
func openRolePool(ctx context.Context, dsn, role string) (*pgxpool.Pool, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	pingCtx, cancelPing := context.WithTimeout(ctx, 10*time.Second)
	err = pool.Ping(pingCtx)
	cancelPing()
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect database: %w", err)
	}
	var sessionUser string
	var superuser bool
	var ownerMember bool
	if err := pool.QueryRow(ctx, `
		SELECT session_user, r.rolsuper, pg_catalog.pg_has_role(current_user, $1::name, 'MEMBER')
		FROM pg_catalog.pg_roles AS r
		WHERE r.rolname = current_user`, store.RoleOwner).Scan(&sessionUser, &superuser, &ownerMember); err != nil {
		pool.Close()
		return nil, fmt.Errorf("inspect database role: %w", err)
	}
	if sessionUser != role {
		pool.Close()
		return nil, fmt.Errorf("database session_user is %q, want %s", sessionUser, role)
	}
	if superuser {
		pool.Close()
		return nil, fmt.Errorf("database role %s is a superuser; refusing", sessionUser)
	}
	if ownerMember {
		pool.Close()
		return nil, fmt.Errorf("database role %s is a member of %s; refusing", sessionUser, store.RoleOwner)
	}
	return pool, nil
}
