// Package storetest wires the Postgres test harness to the real roles and
// migrations for every database-backed package.
package storetest

import (
	"context"
	"fmt"

	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// Options returns the pgtest options shared by database-backed test packages:
// create the roles at cluster bootstrap, then prepare and migrate the template
// database as mc_owner.
func Options() pgtest.Options {
	return pgtest.Options{
		Bootstrap: store.EnsureRoles,
		Migrate: func(ctx context.Context, adminDSN string) error {
			if err := store.PrepareDatabase(ctx, adminDSN); err != nil {
				return err
			}
			ownerDSN, err := store.DSNAs(adminDSN, store.RoleOwner)
			if err != nil {
				return err
			}
			if err := store.Migrate(ctx, ownerDSN); err != nil {
				return fmt.Errorf("migrate template as %s: %w", store.RoleOwner, err)
			}
			return nil
		},
	}
}
