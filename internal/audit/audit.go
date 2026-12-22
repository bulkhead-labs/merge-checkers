// Package audit implements the `mc audit verify` command.
package audit

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// Run executes `mc audit verify [--org ORG] [--dsn CONNINFO]` and returns the
// process exit code: 0 all orgs OK, 1 any org fails verification, 2 usage or
// connection errors. It never prints event bodies. Without --mirror behavior
// is unchanged; --mirror requires a sealed credential loader supplied by the
// command boundary (see RunWithMirrorLoader).
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return RunWithMirrorLoader(ctx, args, stdout, stderr, nil)
}

// RunWithMirrorLoader is Run with the host-side mirror-read credential loader
// injected by cmd/mc (the only package allowed to link SOPS). Without
// --mirror, loader is never called.
func RunWithMirrorLoader(ctx context.Context, args []string, stdout, stderr io.Writer, loader MirrorReadLoader) int {
	fs := flag.NewFlagSet("mc audit verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	org := fs.String("org", "", "verify only this org")
	dsn := fs.String("dsn", "", "libpq connection string (no password; default reads PG* env)")
	mirror := fs.Bool("mirror", false, "verify the off-host event-log mirror against Postgres")
	secretsDir := fs.String("secrets-dir", "", "directory holding mirror-read.sops.yaml (required with --mirror)")
	ageIdentityFile := fs.String("age-identity-file", "", "path to the age identity file (required with --mirror)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "mc audit verify: %v\n", err)
		writeUsage(stderr)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mc audit verify: unexpected argument %q\n", fs.Arg(0))
		writeUsage(stderr)
		return 2
	}
	if !*mirror && (*secretsDir != "" || *ageIdentityFile != "") {
		fmt.Fprintln(stderr, "mc audit verify: --secrets-dir and --age-identity-file are only valid with --mirror")
		writeUsage(stderr)
		return 2
	}
	if *mirror && ((*secretsDir == "") != (*ageIdentityFile == "")) {
		fmt.Fprintln(stderr, "mc audit verify: --secrets-dir and --age-identity-file must be set together")
		writeUsage(stderr)
		return 2
	}
	if *mirror && (*secretsDir == "" || *ageIdentityFile == "") {
		fmt.Fprintln(stderr, "mc audit verify: --secrets-dir and --age-identity-file are required with --mirror")
		writeUsage(stderr)
		return 2
	}

	for _, name := range []string{"PGPASSWORD", "PGPASSFILE", "PGSERVICE", "PGSERVICEFILE"} {
		if _, set := os.LookupEnv(name); set {
			fmt.Fprintf(stderr, "mc audit verify: %s must not be set; passwords and service files are not allowed in the environment\n", name)
			return 2
		}
	}
	if *dsn != "" {
		key, found, err := store.DSNForbiddenKey(*dsn)
		if err != nil {
			fmt.Fprintln(stderr, "mc audit verify: invalid --dsn")
			return 2
		}
		if found {
			fmt.Fprintf(stderr, "mc audit verify: --dsn must not contain %s\n", key)
			return 2
		}
	}

	if *mirror {
		return runMirrorVerify(ctx, *org, *dsn, *secretsDir, *ageIdentityFile, loader, stdout, stderr)
	}

	poolCfg, err := pgxpool.ParseConfig(*dsn)
	if err != nil {
		fmt.Fprintf(stderr, "mc audit verify: connect: %v\n", err)
		return 2
	}
	// pgx reads ~/.pgpass by default during ParseConfig. Refuse to use any
	// password supplied that way; connections must authenticate without one.
	poolCfg.ConnConfig.Password = ""
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		fmt.Fprintf(stderr, "mc audit verify: connect: %v\n", err)
		return 2
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		fmt.Fprintf(stderr, "mc audit verify: connect: %v\n", err)
		return 2
	}

	reports, err := events.Verify(ctx, pool, *org)
	if err != nil {
		fmt.Fprintf(stderr, "mc audit verify: %v\n", err)
		return 2
	}
	code := 0
	for _, rep := range reports {
		if rep.OK() {
			fmt.Fprintf(stdout, "ok org=%s events=%d head=%x\n", quote(rep.Org), rep.Events, rep.Head)
			continue
		}
		code = 1
		fmt.Fprintf(stdout, "FAIL org=%s first_bad_seq=%d reason=%s\n", quote(rep.Org), rep.FirstBad, rep.Reason)
	}
	return code
}

func quote(s string) string {
	return fmt.Sprintf("%q", s)
}

func writeUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc audit verify [--org ORG] [--dsn CONNINFO] [--mirror --secrets-dir DIR --age-identity-file FILE]")
}
