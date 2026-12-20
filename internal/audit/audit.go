// Package audit implements the `mc audit verify` command.
package audit

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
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
		key, found, err := dsnForbiddenKey(*dsn)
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

// forbiddenDSNKeys are connection string parameters that could supply a
// password or load settings (including a password) from a file.
var forbiddenDSNKeys = map[string]bool{
	"password":    true,
	"passfile":    true,
	"service":     true,
	"servicefile": true,
}

// dsnForbiddenKey reports whether a libpq conninfo or URL contains a password
// or password-source keyword. It inspects the raw string so no environment or
// pgpass defaults can hide a password supplied in the flag.
func dsnForbiddenKey(dsn string) (string, bool, error) {
	trimmed := strings.TrimSpace(dsn)
	if strings.HasPrefix(trimmed, "postgres://") || strings.HasPrefix(trimmed, "postgresql://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", false, err
		}
		if u.User != nil {
			if _, has := u.User.Password(); has {
				return "password", true, nil
			}
		}
		for key := range u.Query() {
			lower := strings.ToLower(key)
			if forbiddenDSNKeys[lower] {
				return lower, true, nil
			}
		}
		return "", false, nil
	}
	return conninfoForbiddenKey(trimmed)
}

func conninfoForbiddenKey(s string) (string, bool, error) {
	i := 0
	for i < len(s) {
		for i < len(s) && isSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			break
		}
		keyStart := i
		for i < len(s) && !isSpace(s[i]) && s[i] != '=' {
			i++
		}
		key := s[keyStart:i]
		if key == "" {
			return "", false, errors.New("empty conninfo key")
		}
		for i < len(s) && isSpace(s[i]) {
			i++
		}
		if i >= len(s) || s[i] != '=' {
			return "", false, errors.New("missing = in conninfo")
		}
		i++
		for i < len(s) && isSpace(s[i]) {
			i++
		}
		if _, err := readConninfoValue(s, &i); err != nil {
			return "", false, err
		}
		lower := strings.ToLower(key)
		if forbiddenDSNKeys[lower] {
			return lower, true, nil
		}
	}
	return "", false, nil
}

func readConninfoValue(s string, i *int) (string, error) {
	var b strings.Builder
	if *i < len(s) && s[*i] == '\'' {
		*i++
		for *i < len(s) {
			c := s[*i]
			if c == '\\' {
				*i++
				if *i >= len(s) {
					return "", errors.New("unterminated escape")
				}
				b.WriteByte(s[*i])
				*i++
				continue
			}
			if c == '\'' {
				*i++
				return b.String(), nil
			}
			b.WriteByte(c)
			*i++
		}
		return "", errors.New("unterminated quote")
	}
	for *i < len(s) && !isSpace(s[*i]) {
		if s[*i] == '\\' {
			*i++
			if *i >= len(s) {
				return "", errors.New("unterminated escape")
			}
		}
		b.WriteByte(s[*i])
		*i++
	}
	return b.String(), nil
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
