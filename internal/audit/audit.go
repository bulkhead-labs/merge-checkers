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
// connection errors. It never prints event bodies.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mc audit verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	org := fs.String("org", "", "verify only this org")
	dsn := fs.String("dsn", "", "libpq connection string (no password; default reads PG* env)")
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
	fmt.Fprintln(w, "usage: mc audit verify [--org ORG] [--dsn CONNINFO]")
}
