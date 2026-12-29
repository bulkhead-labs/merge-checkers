//go:build e2e

package stack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func runS54Playwright(t *testing.T, appURL, inviteEndpoint string) []string {
	t.Helper()
	webDir := filepath.Join(repoRootDir, "e2e", "web")
	if _, err := os.Stat(filepath.Join(webDir, "node_modules", "playwright")); err != nil {
		t.Fatalf("e2e/web dependencies missing (run make web-e2e-deps): %v", err)
	}
	files, err := browserMatrix.SelectSpecFiles(activeBrowser, []string{
		"s54_enroll.spec.ts",
		"s54_enroll_register.spec.ts",
	})
	if err != nil {
		t.Fatalf("select s54 specs: %v", err)
	}
	if len(files) == 0 {
		t.Fatalf("no s54 spec is listed for browser %s", activeBrowser)
	}
	// The contract half runs before the registration half on the same invite
	// and stack, so each listed file is invoked in order rather than relying
	// on Playwright's file ordering.
	for _, file := range files {
		expectedIDs, err := browserMatrix.ExpectedIDs(activeBrowser, file)
		if err != nil {
			t.Fatalf("expected s54 ids for %s: %v", file, err)
		}
		stdout := newBoundedBuffer(playwrightStdoutLimit)
		stderr := newBoundedBuffer(playwrightStderrLimit)
		ctx, cancel := context.WithTimeout(context.Background(), playwrightTimeout)
		args := []string{"--no-install", "playwright", "test", "tests/" + file, "--reporter=json"}
		cmd := exec.CommandContext(ctx, "npx", args...)
		cmd.Dir = webDir
		env := playwrightSubprocessEnv(appURL)
		env = append(env, "MC_E2E_INVITE_URL="+inviteEndpoint)
		cmd.Env = env
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		err = cmd.Run()
		timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
		cancel()
		if timedOut {
			t.Fatalf("S-54 Playwright %s timed out after %s\nstderr:\n%s", file, playwrightTimeout, scrubTrace(tailString(stderr.String(), playwrightFailureBytes)))
		}
		exitCode := 0
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("run S-54 Playwright %s: %v\nstderr:\n%s", file, err, scrubTrace(tailString(stderr.String(), playwrightFailureBytes)))
			}
			exitCode = exitErr.ExitCode()
		}
		if exitCode != 0 {
			t.Fatalf("S-54 Playwright %s exit = %d%s\nstdout:\n%s\nstderr:\n%s",
				file, exitCode, browserInstallHint(),
				scrubTrace(tailString(stdout.String(), playwrightFailureBytes)),
				scrubTrace(tailString(stderr.String(), playwrightFailureBytes)))
		}
		if stdout.Truncated() {
			t.Fatalf("S-54 Playwright %s JSON report exceeded %d bytes", file, playwrightStdoutLimit)
		}
		var report playwrightReport
		if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
			t.Fatalf("parse S-54 Playwright report for %s: %v\nstdout:\n%s", file, err, scrubTrace(tailString(stdout.String(), playwrightFailureBytes)))
		}
		assertPlaywrightReport(t, report, expectedIDs)
	}
	return files
}

func TestS_54_4_BrowserEnrollmentAndDevStack(t *testing.T) {
	st := devstacktest.StartStack(t, devstacktest.Options{
		Bin:   mcBin,
		Root:  repoRootDir,
		Roles: []string{"serve", "signer"},
	})
	sf := st.File()
	inviteURL := st.InviteURL()
	if inviteURL == "" {
		t.Fatal("dev stack did not print a one-time invite URL")
	}
	parsed, err := url.Parse(inviteURL)
	if err != nil || parsed.Hostname() != "localhost" || parsed.Path != "/create-organization" ||
		!strings.HasPrefix(parsed.Fragment, "code=") {
		t.Fatalf("setup URL = %q", inviteURL)
	}
	codeFormatted := strings.TrimPrefix(parsed.Fragment, "code=")
	if len(codeFormatted) != 24 || strings.Count(codeFormatted, "-") != 4 {
		t.Fatalf("setup code = %q, want five groups of four", codeFormatted)
	}
	token := strings.ReplaceAll(codeFormatted, "-", "")
	if len(token) != 20 {
		t.Fatalf("setup code length = %d, want 20", len(token))
	}
	st.AddRedactSecret(token)
	st.AddRedactSecret(codeFormatted)

	// Create the ghfake persona alice so the OAuth picker can sign in.
	controlTokenBytes, err := os.ReadFile(filepath.Join(sf.StackDir, "ghfake", "control.token"))
	if err != nil {
		t.Fatalf("read ghfake control token: %v", err)
	}
	controlToken := strings.TrimSpace(string(controlTokenBytes))
	st.AddRedactSecret(controlToken)
	controlBase := strings.TrimSuffix(sf.Ghfake.APIURL, "/api/v3/") + "/_ghfake/v1"
	body, _ := json.Marshal(map[string]string{"login": "alice"})
	req, err := http.NewRequest(http.MethodPost, controlBase+"/users", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+controlToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("create ghfake user alice: %v", err)
	}
	userData, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create ghfake user alice status=%d body=%s", resp.StatusCode, userData)
	}
	var alice struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
	}
	if err := json.Unmarshal(userData, &alice); err != nil || alice.ID <= 0 {
		t.Fatalf("decode ghfake user: %v body=%s", err, userData)
	}

	// Hand the invite URL to Playwright from an in-memory loopback endpoint;
	// the URL/token is never passed in env, argv or a file.
	inviteServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/invite" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"invite_url": inviteURL})
	}))
	defer inviteServer.Close()

	ranFiles := runS54Playwright(t, sf.App.URL, inviteServer.URL+"/invite")
	fullRegistration := false
	for _, file := range ranFiles {
		if file == "s54_enroll_register.spec.ts" {
			fullRegistration = true
		}
	}

	// Verify the browser flow left the expected verified state in the dev
	// stack's org local.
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
	defer pool.Close()
	eventCount := func(typ string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='local' AND type=$1`, typ).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", typ, err)
		}
		return n
	}
	if got := eventCount(facts.TypeGateRPConfigured); got != 1 {
		t.Errorf("gate.rp_configured events = %d, want 1", got)
	}
	if got := eventCount(facts.TypePersonGitHubLinked); got != 1 {
		t.Errorf("person.github_linked events = %d, want 1", got)
	}
	wantEnrolled, wantPolicy := 0, 0
	if fullRegistration {
		wantEnrolled, wantPolicy = 1, 1
	}
	if got := eventCount(facts.TypeCredentialEnrolled); got != wantEnrolled {
		t.Errorf("credential.enrolled events = %d, want %d", got, wantEnrolled)
	}
	if got := eventCount(facts.TypePolicyVersion); got != wantPolicy {
		t.Errorf("policy.version events = %d, want %d first policy seeded", got, wantPolicy)
	}
	var rpID, origin string
	if err := pool.QueryRow(ctx, `SELECT rp_id, origin FROM public.gate_rp WHERE org_id='local'`).Scan(&rpID, &origin); err != nil {
		t.Fatal(err)
	}
	if rpID != "localhost" || origin != "http://localhost:"+parsed.Port() {
		t.Errorf("gate_rp = %q %q, want localhost origin", rpID, origin)
	}
	var githubID int64
	var login string
	if err := pool.QueryRow(ctx, `SELECT github_id, github_login FROM public.persons WHERE org_id='local'`).Scan(&githubID, &login); err != nil {
		t.Fatal(err)
	}
	if githubID != alice.ID || login != "alice" {
		t.Errorf("linked person = id %d login %q, want %d alice", githubID, login, alice.ID)
	}
	if fullRegistration {
		var enrolledBody []byte
		if err := pool.QueryRow(ctx, `SELECT body FROM public.events WHERE org_id='local' AND type=$1`, facts.TypeCredentialEnrolled).Scan(&enrolledBody); err != nil {
			t.Fatal(err)
		}
		enrolled, err := facts.DecodeCredentialEnrolled(enrolledBody)
		if err != nil {
			t.Fatal(err)
		}
		var enrolledAt int64
		if err := pool.QueryRow(ctx, `SELECT floor(extract(epoch FROM enrolled_at))::bigint FROM public.credentials WHERE org_id='local' AND credential_id=$1`, enrolled.CredentialID).Scan(&enrolledAt); err != nil {
			t.Fatal(err)
		}
		if enrolled.UsableAfter != enrolledAt {
			t.Errorf("first browser key usable_after=%d enrolled_at=%d, want equal", enrolled.UsableAfter, enrolledAt)
		}
		var policyBody []byte
		if err := pool.QueryRow(ctx, `SELECT body FROM public.events WHERE org_id='local' AND type=$1`, facts.TypePolicyVersion).Scan(&policyBody); err != nil {
			t.Fatal(err)
		}
		var env struct {
			Payload facts.PolicyVersion `json:"payload"`
		}
		if err := json.Unmarshal(policyBody, &env); err != nil {
			t.Fatal(err)
		}
		var personID string
		if err := pool.QueryRow(ctx, `SELECT person_id FROM public.persons WHERE org_id='local'`).Scan(&personID); err != nil {
			t.Fatal(err)
		}
		if len(env.Payload.Policy.Release.Approvers) != 1 || env.Payload.Policy.Release.Approvers[0] != personID ||
			env.Payload.Policy.Governance == nil || len(env.Payload.Policy.Governance.Admins) != 1 ||
			env.Payload.Policy.Governance.Admins[0] != personID || env.Payload.Policy.EnrollmentDelay() != 24*60*60 ||
			!env.Payload.Policy.Release.AllowSyncedPasskeys {
			t.Errorf("first policy = %+v, want approver/admin %s, default 24h delay and synced passkeys allowed", env.Payload.Policy, personID)
		}
	}

	// The invite token is absent from stack.json and logs.
	rawStack, err := os.ReadFile(filepath.Join(sf.StackDir, "stack.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawStack, []byte(token)) || bytes.Contains(rawStack, []byte(codeFormatted)) ||
		bytes.Contains(rawStack, []byte("invite_url")) || bytes.Contains(rawStack, []byte("setup_code")) {
		t.Errorf("stack.json contains setup material")
	}
	for _, name := range []string{"serve.log", "signer.log", "ghfake.log"} {
		data, err := os.ReadFile(filepath.Join(sf.StackDir, "logs", name))
		if err != nil {
			continue
		}
		if bytes.Contains(data, []byte(token)) || bytes.Contains(data, []byte(codeFormatted)) ||
			bytes.Contains(data, []byte(inviteURL)) {
			t.Errorf("logs/%s contains setup material", name)
		}
	}
}
