package main

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// openRolePool connects as role and refuses a superuser, a different session
// user, or membership in any other runtime role (including mc_owner).
// Callers pass store.RoleApp for serve/CLI tools and store.RoleWorker for the
// worker.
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
	var ownerMember, appMember, signerMember, mirrorMember, workerMember bool
	if err := pool.QueryRow(ctx, `
		SELECT session_user, r.rolsuper,
		       pg_catalog.pg_has_role(current_user, $1::name, 'MEMBER'),
		       pg_catalog.pg_has_role(current_user, $2::name, 'MEMBER'),
		       pg_catalog.pg_has_role(current_user, $3::name, 'MEMBER'),
		       pg_catalog.pg_has_role(current_user, $4::name, 'MEMBER'),
		       pg_catalog.pg_has_role(current_user, $5::name, 'MEMBER')
		FROM pg_catalog.pg_roles AS r
		WHERE r.rolname = current_user`,
		store.RoleOwner, store.RoleApp, store.RoleSigner, store.RoleMirror, store.RoleWorker,
	).Scan(&sessionUser, &superuser, &ownerMember, &appMember, &signerMember, &mirrorMember, &workerMember); err != nil {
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
	for _, member := range []struct {
		name  string
		value bool
	}{
		{store.RoleOwner, ownerMember},
		{store.RoleApp, appMember},
		{store.RoleSigner, signerMember},
		{store.RoleMirror, mirrorMember},
		{store.RoleWorker, workerMember},
	} {
		if member.name == role {
			continue
		}
		if member.value {
			pool.Close()
			return nil, fmt.Errorf("database role %s is a member of %s; refusing", sessionUser, member.name)
		}
	}
	return pool, nil
}
