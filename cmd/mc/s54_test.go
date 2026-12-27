package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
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
	const prefix = "https://gate.example.com/create-organization#code="
	if !strings.HasPrefix(link, prefix) {
		t.Fatalf("setup link = %q, want %s<XXXX-XXXX-XXXX-XXXX-XXXX>", link, prefix)
	}
	codeFormatted := strings.TrimPrefix(link, prefix)
	if len(codeFormatted) != 24 || strings.Count(codeFormatted, "-") != 4 {
		t.Fatalf("setup code in link = %q, want five groups of four", codeFormatted)
	}
	setupCode, ok := enroll.NormalizeSetupCode(codeFormatted)
	if !ok || len(setupCode) != 20 {
		t.Fatalf("setup code %q is invalid", codeFormatted)
	}
	if !strings.Contains(stderr, codeFormatted) {
		t.Errorf("stderr = %q, want the setup code printed", stderr)
	}
	if !strings.Contains(stderr, "person_id=per_") || !strings.Contains(stderr, "invite_id=inv_") ||
		!strings.Contains(stderr, "expires_at=") || !strings.Contains(stderr, "shown once") {
		t.Errorf("stderr = %q, want one-time summary", stderr)
	}

	// Only the SHA-256 of the normalized setup code is stored, and neither
	// the code nor its dashed form appears in events.
	hash := sha256.Sum256([]byte(setupCode))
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
	for _, needle := range []string{setupCode, codeFormatted} {
		var leaked int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE convert_from(body,'UTF8') LIKE '%'||$1||'%'`, needle).Scan(&leaked); err != nil {
			t.Fatal(err)
		}
		if leaked != 0 {
			t.Errorf("plaintext setup code appears in events")
		}
	}
	var rpID, origin string
	if err := admin.QueryRow(ctx, `SELECT rp_id, origin FROM public.gate_rp WHERE org_id='acme'`).Scan(&rpID, &origin); err != nil {
		t.Fatal(err)
	}
	if rpID != "gate.example.com" || origin != "https://gate.example.com" {
		t.Errorf("gate_rp = %q %q", rpID, origin)
	}

	// Another org and a case-only variant are refused with a mismatch error,
	// write nothing and leave the first org's code open.
	var eventsBefore, gateBefore, invitesBefore, openBefore int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events`).Scan(&eventsBefore); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.gate_rp`).Scan(&gateBefore); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.enroll_invites`).Scan(&invitesBefore); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.enroll_invites WHERE consumed_at IS NULL`).Scan(&openBefore); err != nil {
		t.Fatal(err)
	}
	for _, wrongOrg := range []string{"globex", "Acme"} {
		code, out, errOut := runInitCLI("keys",
			"--org", wrongOrg, "--github-login", "alice",
			"--rp-id", "gate.example.com", "--origin", "https://gate.example.com", "--dsn", appDSN)
		if code != 1 {
			t.Fatalf("mc init keys --org %s exit = %d stdout=%q stderr=%q, want 1", wrongOrg, code, out, errOut)
		}
		if out != "" {
			t.Errorf("mc init keys --org %s stdout = %q, want empty", wrongOrg, out)
		}
		if !strings.Contains(errOut, "acme") || !strings.Contains(errOut, wrongOrg) {
			t.Errorf("mc init keys --org %s stderr = %q, want configured org and mismatch named", wrongOrg, errOut)
		}
		var eventsAfter, gateAfter, invitesAfter, openAfter int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events`).Scan(&eventsAfter); err != nil {
			t.Fatal(err)
		}
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.gate_rp`).Scan(&gateAfter); err != nil {
			t.Fatal(err)
		}
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.enroll_invites`).Scan(&invitesAfter); err != nil {
			t.Fatal(err)
		}
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.enroll_invites WHERE consumed_at IS NULL`).Scan(&openAfter); err != nil {
			t.Fatal(err)
		}
		if eventsAfter != eventsBefore || gateAfter != gateBefore || invitesAfter != invitesBefore || openAfter != openBefore {
			t.Errorf("mc init keys --org %s changed state: events %d->%d gate_rp %d->%d invites %d->%d open %d->%d",
				wrongOrg, eventsBefore, eventsAfter, gateBefore, gateAfter, invitesBefore, invitesAfter, openBefore, openAfter)
		}
	}

	// A second run before the first key issues a new code, closes the old one
	// and appends no events.
	code2, out2, err2 := runInitCLI("keys",
		"--org", "acme", "--github-login", "bob",
		"--rp-id", "gate.example.com", "--origin", "https://gate.example.com", "--dsn", appDSN)
	if code2 != 0 {
		t.Fatalf("second init before first key exit = %d stdout=%q stderr=%q", code2, out2, err2)
	}
	link2 := strings.TrimSuffix(out2, "\n")
	if !strings.HasPrefix(link2, prefix) || link2 == link {
		t.Fatalf("second setup link = %q, want a new setup link", link2)
	}
	codeFormatted2 := strings.TrimPrefix(link2, prefix)
	code2Canonical, ok := enroll.NormalizeSetupCode(codeFormatted2)
	if !ok || code2Canonical == setupCode {
		t.Fatalf("second setup code %q invalid or unchanged", codeFormatted2)
	}
	if !strings.Contains(err2, codeFormatted2) {
		t.Errorf("second stderr = %q, want new setup code", err2)
	}
	var invites, open int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id='acme'`).Scan(&invites); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id='acme' AND consumed_at IS NULL`).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if invites != 2 || open != 1 {
		t.Errorf("after second init invites=%d open=%d, want 2 total and 1 open", invites, open)
	}
	var oldClosed int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id='acme' AND token_hash=$1 AND consumed_at IS NOT NULL`, hash[:]).Scan(&oldClosed); err != nil {
		t.Fatal(err)
	}
	if oldClosed != 1 {
		t.Errorf("old setup code was not closed")
	}
	if got := strings.Count(stdout, "\n"); got != 1 {
		t.Errorf("first stdout lines = %d, want 1", got)
	}
}

func TestS_54_3_DevStackLocalhostBootstrapInviteOnlyStdoutAndRestart(t *testing.T) {
	st := devstacktest.StartStack(t, devstacktest.Options{Roles: []string{"serve"}})
	invite := st.InviteURL()
	if invite == "" {
		t.Fatal("mc dev ready line has no invite_url on first start")
	}
	u, err := url.Parse(invite)
	if err != nil || u.Scheme != "http" || u.Hostname() != "localhost" || u.Path != "/create-organization" ||
		!strings.HasPrefix(u.Fragment, "code=") {
		t.Fatalf("setup URL = %q, want http://localhost:<port>/create-organization#code=...", invite)
	}
	port := u.Port()
	token := strings.TrimPrefix(u.Fragment, "code=")
	if len(token) != 24 || strings.Count(token, "-") != 4 {
		t.Fatalf("setup code = %q, want five groups of four", token)
	}
	if st.SetupCode() != token {
		t.Errorf("SetupCode() = %q, want %q", st.SetupCode(), token)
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
	codeNoDash := strings.ReplaceAll(token, "-", "")
	if bytes.Contains(rawStack, []byte(token)) || bytes.Contains(rawStack, []byte(codeNoDash)) ||
		bytes.Contains(rawStack, []byte("invite_url")) || bytes.Contains(rawStack, []byte("setup_code")) {
		t.Errorf("stack.json contains setup material or invite_url")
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
			if bytes.Contains(data, []byte(token)) || bytes.Contains(data, []byte(codeNoDash)) ||
				bytes.Contains(data, []byte(invite)) {
				t.Errorf("%s/%s contains setup code/URL", dir, e.Name())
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

	// Restart (after a crash) before any key exists issues a new setup code,
	// closes the old one and writes no duplicate bootstrap events.
	// Give pg's asynchronous WAL writer (fsync=off, synchronous_commit=off in
	// the dev/test cluster) time to flush the bootstrap commits before the
	// hard kill, as the existing crash-restart e2e tests do.
	pool.Close()
	time.Sleep(800 * time.Millisecond)
	st.Kill9()
	st.Restart(t)
	againURL := st.InviteURL()
	if againURL == "" || againURL == invite {
		t.Errorf("restart invite_url = %q, want a fresh setup link before first key", againURL)
	}
	againParsed, perr := url.Parse(againURL)
	if perr != nil || againParsed.Path != "/create-organization" || againParsed.Fragment == u.Fragment {
		t.Errorf("restart setup URL = %q, want new /create-organization#code=...", againURL)
	}
	againCode := strings.TrimPrefix(againParsed.Fragment, "code=")
	againNoDash := strings.ReplaceAll(againCode, "-", "")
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
	var openInvites int
	if err := postPool.QueryRow(postCtx, `SELECT count(*) FROM public.enroll_invites WHERE org_id='local'`).Scan(&invites); err != nil {
		t.Fatal(err)
	}
	if err := postPool.QueryRow(postCtx, `SELECT count(*) FROM public.enroll_invites WHERE org_id='local' AND consumed_at IS NULL`).Scan(&openInvites); err != nil {
		t.Fatal(err)
	}
	if invites != 2 || openInvites != 1 {
		t.Errorf("restart invites = %d open = %d, want 2 total and 1 open", invites, openInvites)
	}
	oldCodeCanonical := strings.ReplaceAll(token, "-", "")
	oldHash := sha256.Sum256([]byte(oldCodeCanonical))
	var oldClosed int
	if err := postPool.QueryRow(postCtx, `SELECT count(*) FROM public.enroll_invites WHERE org_id='local' AND token_hash=$1 AND consumed_at IS NOT NULL`, oldHash[:]).Scan(&oldClosed); err != nil {
		t.Fatal(err)
	}
	if oldClosed != 1 {
		t.Errorf("old setup code was not closed on restart")
	}
	// The new setup code must not appear in stack.json, logs or run files.
	if raw, err := os.ReadFile(filepath.Join(postSF.StackDir, "stack.json")); err != nil {
		t.Fatal(err)
	} else if bytes.Contains(raw, []byte(againCode)) || bytes.Contains(raw, []byte(againNoDash)) || bytes.Contains(raw, []byte("setup_code")) || bytes.Contains(raw, []byte("invite_url")) {
		t.Errorf("stack.json contains setup material")
	}
	for _, dir := range []string{"logs", "run"} {
		entries, err := os.ReadDir(filepath.Join(postSF.StackDir, dir))
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(postSF.StackDir, dir, e.Name()))
			if err != nil {
				t.Fatalf("read %s/%s: %v", dir, e.Name(), err)
			}
			if bytes.Contains(data, []byte(againCode)) || bytes.Contains(data, []byte(againNoDash)) || bytes.Contains(data, []byte(againURL)) {
				t.Errorf("%s/%s contains setup material", dir, e.Name())
			}
		}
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
