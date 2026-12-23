package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/store/storetest"
	"github.com/bulkhead-labs/merge-checkers/internal/tokenadmin"
)

func TestMain(m *testing.M) {
	sopsagetest.HandleFakePluginArgs()
	pgtest.Main(m, storetest.Options())
}

func unsetTokenEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"PGPASSWORD", "PGPASSFILE", "PGSERVICE", "PGSERVICEFILE", "MC_DATABASE_URL"} {
		old, had := os.LookupEnv(name)
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("unset %s: %v", name, err)
		}
		t.Cleanup(func() {
			if had {
				_ = os.Setenv(name, old)
			} else {
				_ = os.Unsetenv(name)
			}
		})
	}
}

func runTokenCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(append([]string{"token"}, args...), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

type tokenListRow struct {
	TokenID   string  `json:"token_id"`
	Scope     string  `json:"scope"`
	Owner     string  `json:"owner"`
	CreatedAt string  `json:"created_at"`
	ExpiresAt string  `json:"expires_at"`
	RevokedAt *string `json:"revoked_at"`
	Status    string  `json:"status"`
}

func TestS_36_1_CLICreateListRevoke(t *testing.T) {
	unsetTokenEnv(t)
	db := pgtest.NewDB(t)
	adminPool := db.Pool(t)
	appPool := db.PoolAs(t, store.RoleApp)
	appDSN := db.DSNAs(store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// create: stdout is exactly the token and one newline; stderr is the
	// one-time summary naming the token id and expiry.
	code, stdout, stderr := runTokenCLI("create", "--org", "acme", "--scope", "read", "--owner", "ci-bot", "--dsn", appDSN)
	if code != 0 {
		t.Fatalf("create exit = %d, stderr=%q", code, stderr)
	}
	if strings.Count(stdout, "\n") != 1 || !strings.HasSuffix(stdout, "\n") {
		t.Fatalf("create stdout = %q, want one token line", stdout)
	}
	token := strings.TrimSuffix(stdout, "\n")
	if !strings.HasPrefix(token, api.TokenPrefix) {
		t.Fatalf("create token = %q, want mct_ prefix", token)
	}
	if _, err := api.ParseToken(token); err != nil {
		t.Fatalf("ParseToken(created): %v", err)
	}
	if strings.Contains(stderr, token) {
		t.Errorf("create stderr leaked plaintext token: %q", stderr)
	}
	for _, want := range []string{"issued token_id=tok_", `org="acme"`, "scope=read", `owner="ci-bot"`, "expires_at=", "(shown once; it cannot be shown again)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("create stderr = %q, want %q", stderr, want)
		}
	}
	hash := sha256.Sum256([]byte(token))
	var tokenID string
	var storedHash []byte
	var created, expires time.Time
	if err := adminPool.QueryRow(ctx, `
		SELECT token_id, hash, created_at, expires_at FROM public.api_tokens
		WHERE org_id='acme' AND hash=$1`, hash[:]).Scan(&tokenID, &storedHash, &created, &expires); err != nil {
		t.Fatalf("read created token row: %v", err)
	}
	if hex.EncodeToString(storedHash) != hex.EncodeToString(hash[:]) {
		t.Errorf("stored hash != sha256(token)")
	}
	if !strings.Contains(stderr, "token_id="+tokenID) {
		t.Errorf("create stderr = %q, want token_id=%s", stderr, tokenID)
	}
	if d := expires.Sub(created); d < 30*24*time.Hour-2*time.Second || d > 30*24*time.Hour+2*time.Second {
		t.Errorf("default ttl = %v, want 30d", d)
	}
	var actor string
	if err := adminPool.QueryRow(ctx, `SELECT actor FROM public.events WHERE org_id='acme' AND type='api_token.issued' AND subject=$1`, tokenID).Scan(&actor); err != nil {
		t.Fatalf("read issued event: %v", err)
	}
	if actor != tokenadmin.ActorHostCLI {
		t.Errorf("issued actor = %q, want host-cli", actor)
	}
	auth := api.NewAuthenticator(appPool)
	p, err := auth.Authenticate(ctx, token)
	if err != nil {
		t.Fatalf("Authenticate created token: %v", err)
	}
	if p.Org != "acme" || p.TokenID != tokenID || p.Scope != api.ScopeRead {
		t.Errorf("principal = %+v", p)
	}
	// The plaintext appears nowhere in events.
	rows, err := adminPool.Query(ctx, `SELECT body FROM public.events WHERE org_id='acme'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte(token)) || bytes.Contains(body, []byte("mct_")) {
			t.Errorf("event body leaked token plaintext")
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	// create propose with a 2h ttl.
	code, proposeOut, proposeErr := runTokenCLI("create", "--org", "acme", "--scope", "propose", "--owner", "agent", "--ttl", "2h", "--dsn", appDSN)
	if code != 0 {
		t.Fatalf("create propose exit = %d stderr=%q", code, proposeErr)
	}
	proposeToken := strings.TrimSpace(proposeOut)
	if !strings.Contains(proposeErr, "scope=propose") || !strings.Contains(proposeErr, `owner="agent"`) {
		t.Errorf("propose stderr = %q", proposeErr)
	}
	pp, err := auth.Authenticate(ctx, proposeToken)
	if err != nil {
		t.Fatalf("Authenticate propose token: %v", err)
	}
	if pp.Scope != api.ScopePropose {
		t.Errorf("propose principal scope = %q", pp.Scope)
	}
	var proposeExpires time.Time
	var proposeCreated time.Time
	if err := adminPool.QueryRow(ctx, `SELECT created_at, expires_at FROM public.api_tokens WHERE org_id='acme' AND token_id=$1`, pp.TokenID).Scan(&proposeCreated, &proposeExpires); err != nil {
		t.Fatal(err)
	}
	if d := proposeExpires.Sub(proposeCreated); d < 2*time.Hour-2*time.Second || d > 2*time.Hour+2*time.Second {
		t.Errorf("ttl 2h gave %v", d)
	}

	// Add an expired token directly through tokenadmin so list covers active,
	// expired and revoked.
	admin, err := tokenadmin.New(appPool, tokenadmin.ActorHostCLI)
	if err != nil {
		t.Fatal(err)
	}
	expired, err := admin.Issue(ctx, "acme", api.ScopeRead, "old-ci", -time.Minute)
	if err != nil {
		t.Fatalf("issue expired: %v", err)
	}

	// list text shows active and expired, no hash and no plaintext.
	code, listOut, listErr := runTokenCLI("list", "--org", "acme", "--dsn", appDSN)
	if code != 0 {
		t.Fatalf("list exit = %d stderr=%q", code, listErr)
	}
	lines := strings.Split(strings.TrimRight(listOut, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("list lines = %q, want header + 3 rows", listOut)
	}
	if fields := strings.Fields(lines[0]); strings.Join(fields, " ") != "TOKEN_ID SCOPE OWNER CREATED EXPIRES STATUS" {
		t.Errorf("list header = %q", lines[0])
	}
	if !strings.Contains(listOut, tokenID) || !strings.Contains(listOut, expired.TokenID) || !strings.Contains(listOut, " active") || !strings.Contains(listOut, " expired") {
		t.Errorf("list output = %q", listOut)
	}
	if strings.Contains(listOut, token) || strings.Contains(listOut, proposeToken) || strings.Contains(listOut, hex.EncodeToString(hash[:])) {
		t.Errorf("list leaked token or hash")
	}

	// list --json shape and no hash/plaintext.
	code, jsonOut, jsonErr := runTokenCLI("list", "--org", "acme", "--json", "--dsn", appDSN)
	if code != 0 {
		t.Fatalf("list --json exit = %d stderr=%q", code, jsonErr)
	}
	var listed []tokenListRow
	if err := json.Unmarshal([]byte(jsonOut), &listed); err != nil {
		t.Fatalf("decode list --json: %v\n%s", err, jsonOut)
	}
	if len(listed) != 3 {
		t.Fatalf("list --json len = %d, want 3", len(listed))
	}
	if strings.Contains(jsonOut, "hash") || strings.Contains(jsonOut, token) {
		t.Errorf("list --json leaked hash or token: %s", jsonOut)
	}
	statuses := map[string]string{}
	for _, row := range listed {
		statuses[row.TokenID] = row.Status
		if row.Owner == "" || row.CreatedAt == "" || row.ExpiresAt == "" || row.Scope == "" {
			t.Errorf("incomplete JSON row: %+v", row)
		}
	}
	if statuses[tokenID] != "active" || statuses[expired.TokenID] != "expired" {
		t.Errorf("statuses = %v", statuses)
	}

	// revoke accepts flags after the positional token id, is idempotent,
	// writes one event and makes Authenticate fail.
	code, revokeOut, revokeErr := runTokenCLI("revoke", "--org", "acme", tokenID, "--dsn", appDSN)
	if code != 0 || revokeOut != "revoked token_id="+tokenID+"\n" || revokeErr != "" {
		t.Fatalf("revoke = code %d stdout=%q stderr=%q", code, revokeOut, revokeErr)
	}
	if _, err := auth.Authenticate(ctx, token); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("Authenticate after revoke = %v, want ErrUnauthenticated", err)
	}
	var revokedEvents int
	if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type='api_token.revoked' AND subject=$1`, tokenID).Scan(&revokedEvents); err != nil {
		t.Fatal(err)
	}
	if revokedEvents != 1 {
		t.Fatalf("revoked events = %d, want 1", revokedEvents)
	}
	code, revokeOut2, revokeErr2 := runTokenCLI("revoke", "--org", "acme", tokenID, "--dsn", appDSN)
	if code != 0 || revokeOut2 != "already revoked token_id="+tokenID+"\n" || revokeErr2 != "" {
		t.Fatalf("second revoke = code %d stdout=%q stderr=%q", code, revokeOut2, revokeErr2)
	}
	var revokedEvents2 int
	if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type='api_token.revoked' AND subject=$1`, tokenID).Scan(&revokedEvents2); err != nil {
		t.Fatal(err)
	}
	if revokedEvents2 != 1 {
		t.Errorf("second revoke appended event: %d", revokedEvents2)
	}

	// list now shows revoked too.
	code, listRevoked, _ := runTokenCLI("list", "--org", "acme", "--json", "--dsn", appDSN)
	if code != 0 {
		t.Fatalf("list after revoke exit = %d", code)
	}
	if err := json.Unmarshal([]byte(listRevoked), &listed); err != nil {
		t.Fatal(err)
	}
	for _, row := range listed {
		if row.TokenID == tokenID && (row.Status != "revoked" || row.RevokedAt == nil) {
			t.Errorf("revoked row = %+v", row)
		}
	}

	// unknown id exits 1; malformed id exits 2.
	unknownID := "tok_" + strings.Repeat("0", 32)
	code, out, errOut := runTokenCLI("revoke", "--org", "acme", unknownID, "--dsn", appDSN)
	if code != 1 || out != "" || !strings.Contains(errOut, "no token "+unknownID+` in org "acme"`) {
		t.Errorf("revoke unknown = code %d stdout=%q stderr=%q", code, out, errOut)
	}
	code, out, errOut = runTokenCLI("revoke", "--org", "acme", "tok_nothex", "--dsn", appDSN)
	if code != 2 || out != "" || errOut == "" {
		t.Errorf("revoke malformed = code %d stdout=%q stderr=%q", code, out, errOut)
	}
}

func TestS_36_1_CLIValidationPasswordDSNAndRole(t *testing.T) {
	unsetTokenEnv(t)
	db := pgtest.NewDB(t)
	adminPool := db.Pool(t)
	appDSN := db.DSNAs(store.RoleApp)
	ownerDSN := db.DSNAs(store.RoleOwner)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	validCreate := func(extra ...string) []string {
		base := []string{"create", "--org", "acme", "--scope", "read", "--owner", "ci-bot"}
		return append(base, extra...)
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"missing org", []string{"create", "--scope", "read", "--owner", "x", "--dsn", appDSN}, "--org"},
		{"missing scope", []string{"create", "--org", "acme", "--owner", "x", "--dsn", appDSN}, "--scope"},
		{"missing owner", []string{"create", "--org", "acme", "--scope", "read", "--dsn", appDSN}, "--owner"},
		{"bad scope", validCreate("--scope", "write", "--dsn", appDSN), "read or propose"},
		{"ttl 0h", validCreate("--ttl", "0h", "--dsn", appDSN), "--ttl"},
		{"ttl 30m", validCreate("--ttl", "30m", "--dsn", appDSN), "--ttl"},
		{"ttl 366d", validCreate("--ttl", "366d", "--dsn", appDSN), "365d"},
		{"ttl garbage", validCreate("--ttl", "abc", "--dsn", appDSN), "--ttl"},
		{"owner control", validCreate("--owner", "bad\nname", "--dsn", appDSN), "--owner"},
		{"revoke missing org", []string{"revoke", "tok_" + strings.Repeat("a", 32), "--dsn", appDSN}, "--org"},
		{"revoke missing id", []string{"revoke", "--org", "acme", "--dsn", appDSN}, "TOKEN_ID"},
		{"list missing org", []string{"list", "--dsn", appDSN}, "--org"},
		{"unknown subcommand", []string{"bogus"}, "unknown subcommand"},
		{"unknown flag", []string{"create", "--bogus"}, "bogus"},
		{"keyword password dsn", validCreate("--dsn", "host=/nonexistent user=mc_app dbname=x password=secret"), "password"},
		{"url password dsn", validCreate("--dsn", "postgres://mc_app:secret@127.0.0.1:1/db"), "password"},
		{"url query password dsn", validCreate("--dsn", "postgres://mc_app@127.0.0.1:1/db?password=secret"), "password"},
		{"passfile dsn", validCreate("--dsn", "host=/nonexistent user=mc_app dbname=x passfile=/tmp/pgpass"), "passfile"},
		{"service dsn", validCreate("--dsn", "host=/nonexistent user=mc_app dbname=x service=prod"), "service"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runTokenCLI(tc.args...)
			if code != 2 {
				t.Errorf("exit = %d, want 2; stderr=%q", code, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty", stdout)
			}
			if !strings.Contains(strings.ToLower(stderr), strings.ToLower(tc.want)) {
				t.Errorf("stderr = %q, want %q", stderr, tc.want)
			}
		})
	}

	t.Run("PGPASSWORD env refused", func(t *testing.T) {
		t.Setenv("PGPASSWORD", "secret")
		code, stdout, stderr := runTokenCLI(validCreate("--dsn", appDSN)...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "PGPASSWORD") {
			t.Errorf("PGPASSWORD = code %d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
	t.Run("MC_DATABASE_URL used and no-password enforced", func(t *testing.T) {
		unsetTokenEnv(t)
		t.Setenv("MC_DATABASE_URL", appDSN)
		code, stdout, stderr := runTokenCLI("create", "--org", "acme", "--scope", "read", "--owner", "env-ci")
		if code != 0 {
			t.Fatalf("MC_DATABASE_URL create exit = %d stderr=%q", code, stderr)
		}
		if !strings.HasPrefix(strings.TrimSpace(stdout), api.TokenPrefix) {
			t.Errorf("MC_DATABASE_URL stdout = %q", stdout)
		}
		t.Setenv("MC_DATABASE_URL", "postgres://mc_app:secret@127.0.0.1:1/db")
		code, stdout, stderr = runTokenCLI("list", "--org", "acme")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "password") {
			t.Errorf("password MC_DATABASE_URL = code %d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("non mc_app role exits 1 and appends nothing", func(t *testing.T) {
		unsetTokenEnv(t)
		db2 := pgtest.NewDB(t)
		admin2 := db2.Pool(t)
		owner2 := db2.DSNAs(store.RoleOwner)
		for _, args := range [][]string{
			{"create", "--org", "acme", "--scope", "read", "--owner", "x", "--dsn", owner2},
			{"list", "--org", "acme", "--dsn", owner2},
			{"revoke", "--org", "acme", "tok_" + strings.Repeat("a", 32), "--dsn", owner2},
		} {
			code, stdout, stderr := runTokenCLI(args...)
			if code != 1 {
				t.Errorf("%v exit = %d, want 1; stderr=%q", args[0], code, stderr)
			}
			if stdout != "" {
				t.Errorf("%v stdout = %q, want empty", args[0], stdout)
			}
			if !strings.Contains(stderr, `must connect as mc_app (connected as "mc_owner")`) {
				t.Errorf("%v stderr = %q", args[0], stderr)
			}
		}
		var eventCount, tokenCount int
		if err := admin2.QueryRow(ctx, `SELECT count(*) FROM public.events`).Scan(&eventCount); err != nil {
			t.Fatal(err)
		}
		if err := admin2.QueryRow(ctx, `SELECT count(*) FROM public.api_tokens`).Scan(&tokenCount); err != nil {
			t.Fatal(err)
		}
		if eventCount != 0 || tokenCount != 0 {
			t.Errorf("non-mc_app wrote events=%d tokens=%d", eventCount, tokenCount)
		}
	})

	t.Run("owner dsn main db appends nothing", func(t *testing.T) {
		unsetTokenEnv(t)
		var before int
		if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme'`).Scan(&before); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := runTokenCLI("create", "--org", "acme", "--scope", "read", "--owner", "x", "--dsn", ownerDSN)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "mc_app") {
			t.Errorf("owner dsn create = code %d stdout=%q stderr=%q", code, stdout, stderr)
		}
		var after int
		if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme'`).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if after != before {
			t.Errorf("owner-dsn create appended %d events", after-before)
		}
	})
}
