package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/tokenadmin"
)

func writeInitUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc init keys --org ORG --github-login LOGIN --rp-id HOST --origin URL [--dsn CONNINFO]")
	fmt.Fprintln(w, "       mc init github --org ORG --origin URL --secrets-dir DIR [--signer-age-identity-file FILE | --signer-keyslot KIND[:PATH]]... [--app-age-identity-file FILE | --app-keyslot KIND[:PATH]]... [--admin-token-file FILE] [--repo OWNER/REPO]... [--branch B]... [--hint-out FILE] [--manifest-timeout SECONDS] [--install-timeout SECONDS]")
}

func runInit(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeInitUsage(stderr)
		return 2
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		writeInitUsage(stdout)
		return 0
	}
	switch args[0] {
	case "keys":
		return runInitKeys(args[1:], stdout, stderr)
	case "github":
		return runInitGithub(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "mc init: unknown stage %q\n", args[0])
		writeInitUsage(stderr)
		return 2
	}
}

func runInitKeys(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mc init keys", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	org := fs.String("org", "", "org id")
	githubLogin := fs.String("github-login", "", "approved GitHub login of the first admin")
	rpID := fs.String("rp-id", "", "relying party id (the gate's hostname)")
	origin := fs.String("origin", "", "relying party origin (https://host, or http://localhost:port for dev)")
	dsn := fs.String("dsn", "", "libpq connection string (no password; default MC_DATABASE_URL or PG* env)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "mc init keys: %v\n", err)
		writeInitUsage(stderr)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mc init keys: unexpected argument %q\n", fs.Arg(0))
		writeInitUsage(stderr)
		return 2
	}
	if !validTokenOrg(*org) {
		fmt.Fprintln(stderr, "mc init keys: --org is required")
		writeInitUsage(stderr)
		return 2
	}
	if err := facts.ValidateGitHubLogin(*githubLogin); err != nil {
		fmt.Fprintf(stderr, "mc init keys: invalid --github-login: %v\n", err)
		return 2
	}
	if err := facts.ValidateOrigin(*rpID, *origin); err != nil {
		fmt.Fprintf(stderr, "mc init keys: invalid --rp-id/--origin: %v\n", err)
		return 2
	}

	ctx := context.Background()
	pool, code := connectAppDSN(ctx, "mc init keys", *dsn, stderr)
	if pool == nil {
		return code
	}
	defer pool.Close()
	res, err := enroll.Bootstrap(ctx, pool, enroll.BootstrapOptions{
		Org:         *org,
		Actor:       "init",
		GitHubLogin: *githubLogin,
		RPID:        *rpID,
		Origin:      *origin,
		Now:         time.Now,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mc init keys: %v\n", err)
		return 1
	}
	if _, err := fmt.Fprintln(stdout, res.InviteURL); err != nil {
		fmt.Fprintf(stderr, "mc init keys: write invite URL: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "setup code: %s\n", res.Code)
	fmt.Fprintf(stderr, "Open the link above in a browser; it fills in the setup code. The code works once for the named GitHub login and expires in 15 minutes.\n")
	fmt.Fprintf(stderr, "person_id=%s invite_id=%s expires_at=%s (shown once; the code is in the link fragment and is not saved anywhere)\n",
		res.PersonID, res.InviteID, res.ExpiresAt.UTC().Format(time.RFC3339))
	return 0
}

// connectAppDSN resolves the connection string (--dsn, MC_DATABASE_URL, or
// PG* defaults), refuses any password or password source, connects as mc_app
// and returns a ready pool. It is shared by mc token and mc init keys.
func connectAppDSN(ctx context.Context, command, dsnFlag string, stderr io.Writer) (*pgxpool.Pool, int) {
	for _, name := range []string{"PGPASSWORD", "PGPASSFILE", "PGSERVICE", "PGSERVICEFILE"} {
		if _, set := os.LookupEnv(name); set {
			fmt.Fprintf(stderr, "%s: %s must not be set; passwords and service files are not allowed in the environment\n", command, name)
			return nil, 2
		}
	}
	dsn := dsnFlag
	if dsn == "" {
		dsn = os.Getenv("MC_DATABASE_URL")
	}
	if dsn != "" {
		key, found, err := store.DSNForbiddenKey(dsn)
		if err != nil {
			fmt.Fprintf(stderr, "%s: invalid connection string\n", command)
			return nil, 2
		}
		if found {
			fmt.Fprintf(stderr, "%s: connection string must not contain %s\n", command, key)
			return nil, 2
		}
	}
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		fmt.Fprintf(stderr, "%s: invalid connection string: %v\n", command, err)
		return nil, 2
	}
	poolCfg.ConnConfig.Password = ""
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		fmt.Fprintf(stderr, "%s: connect: %v\n", command, err)
		return nil, 1
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		fmt.Fprintf(stderr, "%s: connect: %v\n", command, err)
		return nil, 1
	}
	if err := tokenadmin.RequireAppRole(ctx, pool); err != nil {
		pool.Close()
		fmt.Fprintf(stderr, "%s: %v\n", command, err)
		return nil, 1
	}
	return pool, 0
}
