package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func runInitCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(append([]string{"init"}, args...), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestS_54_1_InitKeysCLIIdempotenceHashAndRefusals(t *testing.T) {
	unsetTokenEnv(t)
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	appDSN := db.DSNAs(store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Usage and validation errors exit 2 before touching the database.
	if code, _, _ := runInitCLI("recover"); code != 2 {
		t.Errorf("mc init recover exit = %d, want 2 (no host recovery command exists)", code)
	}
	if code, _, _ := runInitCLI("keys", "--org", "acme", "--github-login", "alice",
		"--rp-id", "gate.example.com", "--origin", "https://other.example.com", "--dsn", appDSN); code != 2 {
		t.Errorf("mismatched RP origin exit = %d, want 2", code)
	}
	if code, _, _ := runInitCLI("keys", "--org", "acme", "--github-login", "alice",
		"--rp-id", "127.0.0.1", "--origin", "http://127.0.0.1:1234", "--dsn", appDSN); code != 2 {
		t.Errorf("IP RP id exit = %d, want 2", code)
	}

	code, stdout, stderr := runInitCLI("keys",
		"--org", "acme", "--github-login", "alice",
		"--rp-id", "gate.example.com", "--origin", "https://gate.example.com", "--dsn", appDSN)
	if code != 0 {
		t.Fatalf("mc init keys exit = %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Count(stdout, "\n") != 1 || !strings.HasSuffix(stdout, "\n") {
		t.Fatalf("stdout = %q, want exactly one invite URL line", stdout)
	}
	link := strings.TrimSuffix(stdout, "\n")
	const prefix = "https://gate.example.com/enroll#token="
	if !strings.HasPrefix(link, prefix) {
		t.Fatalf("invite link = %q, want %s<43-char token>", link, prefix)
	}
	token := strings.TrimPrefix(link, prefix)
	if len(token) != 43 {
		t.Fatalf("token length = %d, want 43", len(token))
	}
	if _, err := base64.RawURLEncoding.DecodeString(token); err != nil {
		t.Fatalf("token not base64url: %v", err)
	}
	if strings.Contains(stderr, token) {
		t.Errorf("stderr leaked plaintext invite token")
	}
	if !strings.Contains(stderr, "person_id=per_") || !strings.Contains(stderr, "invite_id=inv_") ||
		!strings.Contains(stderr, "expires_at=") || !strings.Contains(stderr, "shown once") {
		t.Errorf("stderr = %q, want one-time summary without token", stderr)
	}

	// Only the SHA-256 of the token is stored, and it never appears in events.
	hash := sha256.Sum256([]byte(token))
	var storedHash []byte
	var kind, approved string
	if err := admin.QueryRow(ctx, `SELECT token_hash, kind, approved_github_login FROM public.enroll_invites WHERE org_id='acme'`).Scan(&storedHash, &kind, &approved); err != nil {
		t.Fatalf("load invite: %v", err)
	}
	if !bytes.Equal(storedHash, hash[:]) || kind != "bootstrap" || approved != "alice" {
		t.Errorf("invite row = hash %x kind %q approved %q", storedHash, kind, approved)
	}
	var events int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type=$1`, facts.TypeGateRPConfigured).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Errorf("gate.rp_configured events = %d, want 1", events)
	}
	var leaked int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE convert_from(body,'UTF8') LIKE '%'||$1||'%'`, token).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Errorf("plaintext invite token appears in events")
	}
	var rpID, origin string
	if err := admin.QueryRow(ctx, `SELECT rp_id, origin FROM public.gate_rp WHERE org_id='acme'`).Scan(&rpID, &origin); err != nil {
		t.Fatal(err)
	}
	if rpID != "gate.example.com" || origin != "https://gate.example.com" {
		t.Errorf("gate_rp = %q %q", rpID, origin)
	}

	// A second run refuses existing people/credentials and appends nothing.
	code, out2, err2 := runInitCLI("keys",
		"--org", "acme", "--github-login", "alice",
		"--rp-id", "gate.example.com", "--origin", "https://gate.example.com", "--dsn", appDSN)
	if code != 1 || out2 != "" {
		t.Errorf("second init exit = %d stdout=%q, want 1 and empty", code, out2)
	}
	if strings.Contains(err2, token) {
		t.Errorf("refusal stderr leaked token")
	}
	var invites int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id='acme'`).Scan(&invites); err != nil {
		t.Fatal(err)
	}
	if invites != 1 {
		t.Errorf("second init created invites = %d, want 1", invites)
	}
}

func TestS_54_3_DevStackLocalhostBootstrapInviteOnlyStdoutAndRestart(t *testing.T) {
	st := devstacktest.StartStack(t, devstacktest.Options{Roles: []string{"serve"}})
	invite := st.InviteURL()
	if invite == "" {
		t.Fatal("mc dev ready line has no invite_url on first start")
	}
	u, err := url.Parse(invite)
	if err != nil || u.Scheme != "http" || u.Hostname() != "localhost" || u.Path != "/enroll" ||
		!strings.HasPrefix(u.Fragment, "token=") {
		t.Fatalf("invite URL = %q, want http://localhost:<port>/enroll#token=...", invite)
	}
	port := u.Port()
	token := strings.TrimPrefix(u.Fragment, "token=")
	if len(token) != 43 {
		t.Fatalf("invite token length = %d, want 43", len(token))
	}
	sf := st.File()
	if sf.App == nil {
		t.Fatal("stack.json missing app url")
	}
	appURL, err := url.Parse(sf.App.URL)
	if err != nil || appURL.Hostname() != "127.0.0.1" || appURL.Port() != port {
		t.Fatalf("app url = %q, invite port = %s", sf.App.URL, port)
	}
	// The invite URL/token is absent from stack.json, logs, run pidfiles and
	// child logs; stack.json schema carries no invite field.
	rawStack, err := os.ReadFile(filepath.Join(sf.StackDir, "stack.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawStack, []byte(token)) || bytes.Contains(rawStack, []byte("invite_url")) {
		t.Errorf("stack.json contains invite material or invite_url")
	}
	for _, dir := range []string{"logs", "run"} {
		entries, err := os.ReadDir(filepath.Join(sf.StackDir, dir))
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(sf.StackDir, dir, e.Name()))
			if err != nil {
				t.Fatalf("read %s/%s: %v", dir, e.Name(), err)
			}
			if bytes.Contains(data, []byte(token)) || bytes.Contains(data, []byte(invite)) {
				t.Errorf("%s/%s contains invite token/URL", dir, e.Name())
			}
		}
	}

	// The shared bootstrap ran with rp_id localhost and the localhost origin,
	// org local, first admin alice.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	appDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	var rpID, origin string
	if err := pool.QueryRow(ctx, `SELECT rp_id, origin FROM public.gate_rp WHERE org_id='local'`).Scan(&rpID, &origin); err != nil {
		t.Fatalf("load local gate_rp: %v", err)
	}
	if rpID != "localhost" || origin != "http://localhost:"+port {
		t.Errorf("dev gate_rp = rp_id %q origin %q, want localhost and localhost:%s", rpID, origin, port)
	}
	var people, admins, invites int
	var approved string
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM public.persons WHERE org_id='local' AND roles @> ARRAY['admin']::text[]`).Scan(&admins); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM public.persons WHERE org_id='local'`).Scan(&people); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id='local' AND kind='bootstrap'`).Scan(&invites); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT approved_github_login FROM public.enroll_invites WHERE org_id='local'`).Scan(&approved); err != nil {
		t.Fatal(err)
	}
	if people != 1 || admins != 1 || invites != 1 || approved != "alice" {
		t.Errorf("dev bootstrap state people=%d admins=%d invites=%d approved=%q", people, admins, invites, approved)
	}

	// Restart (after a crash) is a no-op on the fully initialized stack: no
	// new invite URL and no duplicate bootstrap events.
	// Give pg's asynchronous WAL writer (fsync=off, synchronous_commit=off in
	// the dev/test cluster) time to flush the bootstrap commits before the
	// hard kill, as the existing crash-restart e2e tests do.
	pool.Close()
	time.Sleep(800 * time.Millisecond)
	st.Kill9()
	st.Restart(t)
	if again := st.InviteURL(); again != "" {
		t.Errorf("restart printed invite_url %q, want none on initialized stack", again)
	}
	postSF := st.File()
	postCtx, postCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer postCancel()
	postDSN, err := store.DSNAs(postSF.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatal(err)
	}
	postPool, err := pgxpool.New(postCtx, postDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer postPool.Close()
	if err := postPool.QueryRow(postCtx, `SELECT count(*) FROM public.enroll_invites WHERE org_id='local'`).Scan(&invites); err != nil {
		t.Fatal(err)
	}
	if invites != 1 {
		t.Errorf("restart created invites = %d, want 1", invites)
	}
	var rpEvents int
	if err := postPool.QueryRow(postCtx, `SELECT count(*) FROM public.events WHERE org_id='local' AND type=$1`, facts.TypeGateRPConfigured).Scan(&rpEvents); err != nil {
		t.Fatal(err)
	}
	if rpEvents != 1 {
		t.Errorf("restart gate.rp_configured events = %d, want 1", rpEvents)
	}

	// mc dev stop --remove clears the one-time URL and stack directory.
	st.Stop()
	if got := st.InviteURL(); got != "" {
		t.Errorf("InviteURL after stop --remove = %q, want empty", got)
	}
	if _, err := os.Stat(sf.StackDir); !os.IsNotExist(err) {
		t.Errorf("stack dir still exists after stop --remove: %v", err)
	}

	// No environment variable or CLI flag controls enrollment delays; delays
	// come only from policy plus the injected clock.
	for _, path := range []string{
		filepath.Join("..", "..", "internal", "settings", "settings.go"),
		filepath.Join("..", "..", "cmd", "mc", "init.go"),
		filepath.Join("..", "..", "cmd", "mc", "dev.go"),
		filepath.Join("..", "..", "cmd", "mc", "dev_bootstrap.go"),
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		upper := strings.ToUpper(string(data))
		if strings.Contains(upper, "ENROLLMENT_DELAY") || strings.Contains(upper, "ENROLL_DELAY") {
			t.Errorf("%s exposes an enrollment delay env/flag", path)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"init", "keys", "--org", "acme", "--github-login", "alice",
		"--rp-id", "gate.example.com", "--origin", "https://gate.example.com", "--enrollment-delay", "0"}, &stdout, &stderr); code != 2 {
		t.Errorf("mc init keys --enrollment-delay exit = %d, want 2", code)
	}
	if code := run([]string{"dev", "--enrollment-delay", "0"}, &stdout, &stderr); code != 2 {
		t.Errorf("mc dev --enrollment-delay exit = %d, want 2", code)
	}
}
