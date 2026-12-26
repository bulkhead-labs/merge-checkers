package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/bulkhead-labs/merge-checkers/db/migrations"
)

// PrepareDatabase runs as the database superuser before migrations: it lets
// mc_owner create objects in public and ensures runtime roles cannot.
func PrepareDatabase(ctx context.Context, adminDSN string) error {
	conn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		return fmt.Errorf("store: connect as admin: %w", err)
	}
	defer conn.Close(context.Background())

	if _, err := conn.Exec(ctx, `
		REVOKE CREATE ON SCHEMA public FROM PUBLIC;
		REVOKE CREATE ON SCHEMA public FROM mc_app, mc_signer, mc_mirror, mc_worker;
		GRANT USAGE ON SCHEMA public TO mc_app, mc_signer, mc_mirror, mc_worker;
		GRANT CREATE ON SCHEMA public TO mc_owner;
	`); err != nil {
		return fmt.Errorf("store: prepare public schema: %w", err)
	}
	return nil
}

// DSNAs rewrites the user in a libpq connection string, keeping the host,
// port, database and TLS settings.
func DSNAs(dsn, role string) (string, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return "", fmt.Errorf("store: parse dsn: %w", err)
	}
	parts := []string{
		"host=" + conninfoValue(cfg.Host),
		fmt.Sprintf("port=%d", cfg.Port),
		"user=" + conninfoValue(role),
		"dbname=" + conninfoValue(cfg.Database),
		"sslmode=disable",
	}
	return strings.Join(parts, " "), nil
}

func conninfoValue(v string) string {
	if v == "" || strings.ContainsAny(v, " \t\r\n'\\") {
		v = strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v)
		return "'" + v + "'"
	}
	return v
}

// Migrate runs the embedded goose migrations against dsn, which must connect
// as mc_owner so the tables are owned by it.
func Migrate(ctx context.Context, ownerDSN string) error {
	db, err := sql.Open("pgx", ownerDSN)
	if err != nil {
		return fmt.Errorf("store: open migration database: %w", err)
	}
	defer db.Close()

	sessionLocker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return fmt.Errorf("store: migration session locker: %w", err)
	}
	provider, err := goose.NewProvider(
		goose.DialectPostgres,
		db,
		migrations.FS,
		goose.WithSessionLocker(sessionLocker),
		goose.WithLogger(goose.NopLogger()),
	)
	if err != nil {
		return fmt.Errorf("store: goose provider: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	return nil
}
