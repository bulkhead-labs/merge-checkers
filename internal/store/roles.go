// Package store owns database roles, migrations and sqlc-generated queries.
package store

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Role names used by the schema. Migrations grant to these names directly, so
// a database without them fails closed.
const (
	RoleOwner  = "mc_owner"
	RoleApp    = "mc_app"
	RoleSigner = "mc_signer"
)

// Roles names the three database roles.
type Roles struct {
	Owner  string
	App    string
	Signer string
}

// DefaultRoles are the roles the migrations expect.
var DefaultRoles = Roles{Owner: RoleOwner, App: RoleApp, Signer: RoleSigner}

// EnsureRoles creates the default roles if missing and fails closed if an
// existing role has dangerous attributes or is a member of mc_owner.
func EnsureRoles(ctx context.Context, conn *pgx.Conn) error {
	return EnsureRolesNamed(ctx, conn, DefaultRoles)
}

// EnsureRolesNamed is EnsureRoles with explicit role names, used by tests on
// a scratch role so the shared cluster is not affected.
func EnsureRolesNamed(ctx context.Context, conn *pgx.Conn, roles Roles) error {
	names := []string{roles.Owner, roles.App, roles.Signer}
	for _, name := range names {
		if name == "" || len(name) > 63 || !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
			return fmt.Errorf("store: invalid role name %q", name)
		}
	}
	if roles.Owner == roles.App || roles.Owner == roles.Signer || roles.App == roles.Signer {
		return fmt.Errorf("store: role names must be distinct: %+v", roles)
	}

	type roleRow struct {
		name       string
		super      bool
		createRole bool
		createDB   bool
		bypassRLS  bool
		canLogin   bool
	}
	existing := map[string]roleRow{}
	rows, err := conn.Query(ctx, `
		SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolcanlogin
		FROM pg_catalog.pg_roles
		WHERE rolname = ANY($1::text[])`, names)
	if err != nil {
		return fmt.Errorf("store: inspect roles: %w", err)
	}
	for rows.Next() {
		var r roleRow
		if err := rows.Scan(&r.name, &r.super, &r.createRole, &r.createDB, &r.bypassRLS, &r.canLogin); err != nil {
			rows.Close()
			return fmt.Errorf("store: scan role: %w", err)
		}
		existing[r.name] = r
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("store: inspect roles: %w", err)
	}
	rows.Close()

	for _, r := range existing {
		switch {
		case r.super:
			return fmt.Errorf("store: role %s has SUPERUSER; refusing", r.name)
		case r.createRole:
			return fmt.Errorf("store: role %s has CREATEROLE; refusing", r.name)
		case r.createDB:
			return fmt.Errorf("store: role %s has CREATEDB; refusing", r.name)
		case r.bypassRLS:
			return fmt.Errorf("store: role %s has BYPASSRLS; refusing", r.name)
		case !r.canLogin:
			return fmt.Errorf("store: role %s is not LOGIN; refusing", r.name)
		}
	}
	for _, name := range []string{roles.App, roles.Signer} {
		if _, ok := existing[name]; !ok {
			continue
		}
		var member bool
		if err := conn.QueryRow(ctx,
			`SELECT pg_catalog.pg_has_role($1::name, $2::name, 'MEMBER')`, name, roles.Owner,
		).Scan(&member); err != nil {
			return fmt.Errorf("store: check membership of %s in %s: %w", name, roles.Owner, err)
		}
		if member {
			return fmt.Errorf("store: role %s is a member of %s; refusing", name, roles.Owner)
		}
	}

	// Create missing roles only after every existing role passed the checks,
	// so a refusal leaves no partial set behind.
	for _, name := range names {
		if _, ok := existing[name]; ok {
			continue
		}
		ident := pgx.Identifier{name}.Sanitize()
		if _, err := conn.Exec(ctx,
			`CREATE ROLE `+ident+` LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`,
		); err != nil {
			return fmt.Errorf("store: create role %s: %w", name, err)
		}
	}
	return nil
}
