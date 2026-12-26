package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/mirror"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func runMirror(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: mc mirror")
		return 2
	}
	m, err := settings.LoadMirror(nil)
	if err != nil {
		fmt.Fprintf(stderr, "mc mirror: %v\n", err)
		return 1
	}
	dsn := os.Getenv(settings.EnvDatabaseURL)
	if dsn == "" {
		fmt.Fprintf(stderr, "mc mirror: %s is required\n", settings.EnvDatabaseURL)
		return 1
	}
	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runMirrorRole(ctx, dsn, m, logger, stdout); err != nil {
		fmt.Fprintf(stderr, "mc mirror: %v\n", err)
		return 1
	}
	return 0
}

// runMirrorRole loads the sealed mirror S3 credentials, builds the validated
// S3 client, connects to Postgres as mc_mirror, and runs the exporter until
// ctx is canceled (clean stop) or the first startup failure.
func runMirrorRole(ctx context.Context, dsn string, m settings.Mirror, logger *slog.Logger, stdout io.Writer) error {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if err := checkMirrorDSNAllowed(dsn); err != nil {
		return err
	}
	source, destroy, err := loadMirrorS3Source(m)
	if err != nil {
		return fmt.Errorf("mirror secrets: %w", err)
	}
	client, newErr := s3.New(s3.Config{
		Endpoint:    m.S3Endpoint,
		Region:      m.S3Region,
		Bucket:      m.S3Bucket,
		Prefix:      m.S3Prefix,
		PathStyle:   m.S3PathStyle,
		Credentials: source,
	})
	destroy()
	if newErr != nil {
		return fmt.Errorf("configure S3 client: %w", newErr)
	}
	defer func() { _ = client.Close() }()

	pool, err := openMirrorPool(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()

	exp, err := mirror.New(mirror.Options{
		Pool:          pool,
		Client:        client,
		Layout:        format.KeyLayout{Prefix: m.S3Prefix},
		Settings:      m,
		WriterVersion: mirror.WriterVersion,
		Logger:        logger,
	})
	if err != nil {
		return err
	}
	line, err := json.Marshal(struct {
		Event string `json:"event"`
	}{Event: "ready"})
	if err != nil {
		return errors.New("encode ready line failed")
	}
	if _, err := fmt.Fprintln(stdout, string(line)); err != nil {
		return errors.New("write ready line failed")
	}
	logger.Info("mirror role started",
		"org_prefix", m.S3Prefix,
		"poll_interval", m.PollInterval.String())
	if err := exp.Run(ctx); err != nil {
		return err
	}
	return nil
}

// openMirrorPool connects as mc_mirror and refuses a superuser, a different
// session user, or membership in another runtime role. Passwords, password
// files and service files are refused in env or DSN; no secret is echoed.
func checkMirrorDSNAllowed(dsn string) error {
	if dsn == "" {
		return fmt.Errorf("%s is required", settings.EnvDatabaseURL)
	}
	for _, name := range []string{"PGPASSWORD", "PGPASSFILE", "PGSERVICE", "PGSERVICEFILE"} {
		if _, set := os.LookupEnv(name); set {
			return fmt.Errorf("%s must not be set; passwords and service files are not allowed in the environment", name)
		}
	}
	key, found, err := store.DSNForbiddenKey(dsn)
	if err != nil {
		return errors.New("invalid database connection string")
	}
	if found {
		return fmt.Errorf("database connection string must not contain %s", key)
	}
	return nil
}

func openMirrorPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	if err := checkMirrorDSNAllowed(dsn); err != nil {
		return nil, err
	}
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid database connection string")
	}
	// pgx reads ~/.pgpass by default during ParseConfig; never use a password.
	poolCfg.ConnConfig.Password = ""
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, errors.New("connect database failed")
	}
	pingCtx, cancelPing := context.WithTimeout(ctx, 10*time.Second)
	err = pool.Ping(pingCtx)
	cancelPing()
	if err != nil {
		pool.Close()
		return nil, errors.New("connect database failed")
	}
	var sessionUser string
	var superuser bool
	var ownerMember, appMember, signerMember, workerMember bool
	if err := pool.QueryRow(ctx, `
		SELECT session_user, r.rolsuper,
		       pg_catalog.pg_has_role(current_user, $1::name, 'MEMBER'),
		       pg_catalog.pg_has_role(current_user, $2::name, 'MEMBER'),
		       pg_catalog.pg_has_role(current_user, $3::name, 'MEMBER'),
		       pg_catalog.pg_has_role(current_user, $4::name, 'MEMBER')
		FROM pg_catalog.pg_roles AS r
		WHERE r.rolname = current_user`,
		store.RoleOwner, store.RoleApp, store.RoleSigner, store.RoleWorker,
	).Scan(&sessionUser, &superuser, &ownerMember, &appMember, &signerMember, &workerMember); err != nil {
		pool.Close()
		return nil, errors.New("inspect database role failed")
	}
	if sessionUser != store.RoleMirror {
		pool.Close()
		return nil, fmt.Errorf("database session_user is %q, want %s", sessionUser, store.RoleMirror)
	}
	if superuser {
		pool.Close()
		return nil, fmt.Errorf("database role %s is a superuser; refusing", sessionUser)
	}
	if ownerMember || appMember || signerMember || workerMember {
		pool.Close()
		return nil, fmt.Errorf("database role %s is a member of another runtime role; refusing", sessionUser)
	}
	return pool, nil
}
