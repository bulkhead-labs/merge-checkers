package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/tokenadmin"
)

func writeTokenUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc token create --org ORG --scope read|propose --owner LABEL [--ttl 30d] [--dsn CONNINFO]")
	fmt.Fprintln(w, "       mc token revoke --org ORG TOKEN_ID [--dsn CONNINFO]")
	fmt.Fprintln(w, "       mc token list --org ORG [--json] [--dsn CONNINFO]")
}

func runToken(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeTokenUsage(stderr)
		return 2
	}
	switch args[0] {
	case "create":
		return runTokenCreate(args[1:], stdout, stderr)
	case "revoke":
		return runTokenRevoke(args[1:], stdout, stderr)
	case "list":
		return runTokenList(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		writeTokenUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "mc token: unknown subcommand %q\n", args[0])
		writeTokenUsage(stderr)
		return 2
	}
}

// validTokenOrg accepts a non-empty UTF-8 org up to 255 bytes with no control
// characters.
func validTokenOrg(org string) bool {
	if org == "" || len(org) > 255 || !utf8.ValidString(org) {
		return false
	}
	for _, r := range org {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// validTokenOwner accepts 1-128 bytes of UTF-8 with no control characters.
func validTokenOwner(owner string) bool {
	if len(owner) < 1 || len(owner) > 128 || !utf8.ValidString(owner) {
		return false
	}
	for _, r := range owner {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func parseTokenTTL(raw string) (time.Duration, error) {
	if len(raw) < 2 {
		return 0, fmt.Errorf("invalid --ttl %q", raw)
	}
	unit := raw[len(raw)-1]
	digits := raw[:len(raw)-1]
	if digits == "" {
		return 0, fmt.Errorf("invalid --ttl %q", raw)
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, fmt.Errorf("invalid --ttl %q", raw)
		}
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid --ttl %q", raw)
	}
	var unitDuration time.Duration
	switch unit {
	case 'h':
		unitDuration = time.Hour
	case 'd':
		unitDuration = 24 * time.Hour
	default:
		return 0, fmt.Errorf("invalid --ttl %q (use <n>h or <n>d)", raw)
	}
	maxTTL := 365 * 24 * time.Hour
	if n > int64(maxTTL/unitDuration) {
		return 0, fmt.Errorf("--ttl must be between 1h and 365d")
	}
	d := time.Duration(n) * unitDuration
	if d < time.Hour || d > maxTTL {
		return 0, fmt.Errorf("--ttl must be between 1h and 365d")
	}
	return d, nil
}

// connectToken resolves the connection string (--dsn, MC_DATABASE_URL, or PG*
// defaults), refuses any password or password source, connects as mc_app and
// returns a ready pool. On error it prints to stderr and returns the exit code.
func connectToken(ctx context.Context, dsnFlag string, stderr io.Writer) (*pgxpool.Pool, int) {
	for _, name := range []string{"PGPASSWORD", "PGPASSFILE", "PGSERVICE", "PGSERVICEFILE"} {
		if _, set := os.LookupEnv(name); set {
			fmt.Fprintf(stderr, "mc token: %s must not be set; passwords and service files are not allowed in the environment\n", name)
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
			fmt.Fprintln(stderr, "mc token: invalid connection string")
			return nil, 2
		}
		if found {
			fmt.Fprintf(stderr, "mc token: connection string must not contain %s\n", key)
			return nil, 2
		}
	}
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		fmt.Fprintf(stderr, "mc token: invalid connection string: %v\n", err)
		return nil, 2
	}
	// Never use a password from ~/.pgpass or any other implicit source:
	// connections must authenticate without one.
	poolCfg.ConnConfig.Password = ""
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		fmt.Fprintf(stderr, "mc token: connect: %v\n", err)
		return nil, 1
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		fmt.Fprintf(stderr, "mc token: connect: %v\n", err)
		return nil, 1
	}
	if err := tokenadmin.RequireAppRole(ctx, pool); err != nil {
		pool.Close()
		fmt.Fprintf(stderr, "mc token: %v\n", err)
		return nil, 1
	}
	return pool, 0
}

func runTokenCreate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mc token create", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	org := fs.String("org", "", "org id")
	scopeFlag := fs.String("scope", "", "token scope: read or propose")
	owner := fs.String("owner", "", "token owner label")
	ttlFlag := fs.String("ttl", "30d", "token lifetime: <n>h or <n>d, 1h to 365d")
	dsn := fs.String("dsn", "", "libpq connection string (no password; default MC_DATABASE_URL or PG* env)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "mc token create: %v\n", err)
		writeTokenUsage(stderr)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mc token create: unexpected argument %q\n", fs.Arg(0))
		writeTokenUsage(stderr)
		return 2
	}
	if !validTokenOrg(*org) {
		fmt.Fprintln(stderr, "mc token create: --org is required")
		writeTokenUsage(stderr)
		return 2
	}
	if *scopeFlag == "" {
		fmt.Fprintln(stderr, "mc token create: --scope is required (read or propose)")
		writeTokenUsage(stderr)
		return 2
	}
	scope, err := api.ParseScope(*scopeFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mc token create: invalid --scope %q (read or propose)\n", *scopeFlag)
		return 2
	}
	if *owner == "" {
		fmt.Fprintln(stderr, "mc token create: --owner is required")
		writeTokenUsage(stderr)
		return 2
	}
	if !validTokenOwner(*owner) {
		fmt.Fprintln(stderr, "mc token create: --owner must be 1-128 bytes of UTF-8 with no control characters")
		return 2
	}
	ttl, err := parseTokenTTL(*ttlFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mc token create: %v\n", err)
		return 2
	}

	ctx := context.Background()
	pool, code := connectToken(ctx, *dsn, stderr)
	if pool == nil {
		return code
	}
	defer pool.Close()
	admin, err := tokenadmin.New(pool, tokenadmin.ActorHostCLI)
	if err != nil {
		fmt.Fprintf(stderr, "mc token create: %v\n", err)
		return 1
	}
	issued, err := admin.Issue(ctx, *org, scope, *owner, ttl)
	if err != nil {
		fmt.Fprintf(stderr, "mc token create: %v\n", err)
		return 1
	}
	if _, err := fmt.Fprintln(stdout, issued.Token); err != nil {
		fmt.Fprintf(stderr, "mc token create: write token: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "issued token_id=%s org=%s scope=%s owner=%s expires_at=%s (shown once; it cannot be shown again)\n",
		issued.TokenID, strconv.Quote(issued.Org), issued.Scope, strconv.Quote(issued.Owner), issued.ExpiresAt.UTC().Format(time.RFC3339))
	return 0
}

func runTokenRevoke(args []string, stdout, stderr io.Writer) int {
	var org, dsn, tokenID string
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}
		name, value, hasValue := strings.Cut(arg, "=")
		takeValue := func() (string, bool) {
			if hasValue {
				return value, true
			}
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		switch name {
		case "--org", "-org":
			v, ok := takeValue()
			if !ok {
				fmt.Fprintf(stderr, "mc token revoke: %s requires a value\n", name)
				writeTokenUsage(stderr)
				return 2
			}
			org = v
		case "--dsn", "-dsn":
			v, ok := takeValue()
			if !ok {
				fmt.Fprintf(stderr, "mc token revoke: %s requires a value\n", name)
				writeTokenUsage(stderr)
				return 2
			}
			dsn = v
		default:
			fmt.Fprintf(stderr, "mc token revoke: unknown flag %q\n", name)
			writeTokenUsage(stderr)
			return 2
		}
	}
	if !validTokenOrg(org) {
		fmt.Fprintln(stderr, "mc token revoke: --org is required")
		writeTokenUsage(stderr)
		return 2
	}
	if len(positional) != 1 {
		fmt.Fprintln(stderr, "mc token revoke: exactly one TOKEN_ID is required")
		writeTokenUsage(stderr)
		return 2
	}
	tokenID = positional[0]
	if !tokenadmin.ValidTokenID(tokenID) {
		fmt.Fprintf(stderr, "mc token revoke: invalid token id %q\n", tokenID)
		return 2
	}

	ctx := context.Background()
	pool, code := connectToken(ctx, dsn, stderr)
	if pool == nil {
		return code
	}
	defer pool.Close()
	admin, err := tokenadmin.New(pool, tokenadmin.ActorHostCLI)
	if err != nil {
		fmt.Fprintf(stderr, "mc token revoke: %v\n", err)
		return 1
	}
	already, err := admin.Revoke(ctx, org, tokenID)
	if err != nil {
		if errors.Is(err, tokenadmin.ErrNotFound) {
			fmt.Fprintf(stderr, "mc token revoke: no token %s in org %s\n", tokenID, strconv.Quote(org))
			return 1
		}
		fmt.Fprintf(stderr, "mc token revoke: %v\n", err)
		return 1
	}
	if already {
		fmt.Fprintf(stdout, "already revoked token_id=%s\n", tokenID)
		return 0
	}
	fmt.Fprintf(stdout, "revoked token_id=%s\n", tokenID)
	return 0
}

type tokenListJSON struct {
	TokenID   string  `json:"token_id"`
	Scope     string  `json:"scope"`
	Owner     string  `json:"owner"`
	CreatedAt string  `json:"created_at"`
	ExpiresAt string  `json:"expires_at"`
	RevokedAt *string `json:"revoked_at"`
	Status    string  `json:"status"`
}

func runTokenList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mc token list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	org := fs.String("org", "", "org id")
	jsonOut := fs.Bool("json", false, "print JSON")
	dsn := fs.String("dsn", "", "libpq connection string (no password; default MC_DATABASE_URL or PG* env)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "mc token list: %v\n", err)
		writeTokenUsage(stderr)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mc token list: unexpected argument %q\n", fs.Arg(0))
		writeTokenUsage(stderr)
		return 2
	}
	if !validTokenOrg(*org) {
		fmt.Fprintln(stderr, "mc token list: --org is required")
		writeTokenUsage(stderr)
		return 2
	}

	ctx := context.Background()
	pool, code := connectToken(ctx, *dsn, stderr)
	if pool == nil {
		return code
	}
	defer pool.Close()
	admin, err := tokenadmin.New(pool, tokenadmin.ActorHostCLI)
	if err != nil {
		fmt.Fprintf(stderr, "mc token list: %v\n", err)
		return 1
	}
	tokens, err := admin.List(ctx, *org)
	if err != nil {
		fmt.Fprintf(stderr, "mc token list: %v\n", err)
		return 1
	}
	if *jsonOut {
		out := make([]tokenListJSON, 0, len(tokens))
		for _, t := range tokens {
			item := tokenListJSON{
				TokenID:   t.TokenID,
				Scope:     string(t.Scope),
				Owner:     t.Owner,
				CreatedAt: t.CreatedAt.UTC().Format(time.RFC3339),
				ExpiresAt: t.ExpiresAt.UTC().Format(time.RFC3339),
				Status:    t.Status,
			}
			if t.RevokedAt != nil {
				s := t.RevokedAt.UTC().Format(time.RFC3339)
				item.RevokedAt = &s
			}
			out = append(out, item)
		}
		enc := json.NewEncoder(stdout)
		if err := enc.Encode(out); err != nil {
			fmt.Fprintf(stderr, "mc token list: encode JSON: %v\n", err)
			return 1
		}
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TOKEN_ID\tSCOPE\tOWNER\tCREATED\tEXPIRES\tSTATUS")
	for _, t := range tokens {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			t.TokenID, t.Scope, strconv.Quote(t.Owner),
			t.CreatedAt.UTC().Format(time.RFC3339), t.ExpiresAt.UTC().Format(time.RFC3339), t.Status)
	}
	if err := tw.Flush(); err != nil {
		fmt.Fprintf(stderr, "mc token list: write output: %v\n", err)
		return 1
	}
	return 0
}
