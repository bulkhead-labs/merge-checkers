package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func s14Git(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func s14PushCommits(t *testing.T, gitURL, token, owner, name string) (base, head string) {
	t.Helper()
	work := filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"HOME=" + home,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.extraHeader",
		"GIT_CONFIG_VALUE_0=Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token)),
	}
	s14Git(t, work, env, "init", "-q", "-b", "main")
	s14Git(t, work, env, "config", "user.name", "alice")
	s14Git(t, work, env, "config", "user.email", "alice@ghfake.local")
	s14Git(t, work, env, "remote", "add", "origin", gitURL+owner+"/"+name+".git")
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s14Git(t, work, env, "add", "-A")
	s14Git(t, work, env, "commit", "-q", "-m", "base")
	s14Git(t, work, env, "push", "-q", "origin", "HEAD:refs/heads/main")
	base = strings.TrimSpace(s14Git(t, work, env, "rev-parse", "HEAD"))
	s14Git(t, work, env, "checkout", "-q", "-b", "feature")
	if err := os.WriteFile(filepath.Join(work, "feature.txt"), []byte("change\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s14Git(t, work, env, "add", "-A")
	s14Git(t, work, env, "commit", "-q", "-m", "feature")
	s14Git(t, work, env, "push", "-q", "origin", "HEAD:refs/heads/feature")
	head = strings.TrimSpace(s14Git(t, work, env, "rev-parse", "HEAD"))
	return base, head
}

func s14RolePIDs(t *testing.T, stackDir string) map[string]int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(stackDir, "run"))
	if err != nil {
		t.Fatalf("read run dir: %v", err)
	}
	out := map[string]int{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pid") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(stackDir, "run", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var rec struct {
			PID int `json:"pid"`
		}
		if err := json.Unmarshal(data, &rec); err != nil || rec.PID <= 0 {
			t.Fatalf("parse pidfile %s: %v", e.Name(), err)
		}
		out[strings.TrimSuffix(e.Name(), ".pid")] = rec.PID
	}
	return out
}

func TestS_14_5_RealSignerProcessLeakScan(t *testing.T) {
	sf := devstacktest.Start(t, devstacktest.Options{Roles: []string{"signer"}})
	if sf.Signer == nil || sf.Signer.URL == "" || sf.AppID == "" {
		t.Fatalf("stack.json missing signer url/app_id: %+v", sf)
	}

	controlTokenBytes, err := os.ReadFile(filepath.Join(sf.StackDir, "ghfake", "control.token"))
	if err != nil {
		t.Fatalf("read control token: %v", err)
	}
	controlToken := strings.TrimSpace(string(controlTokenBytes))
	base := strings.TrimSuffix(sf.Ghfake.APIURL, "/api/v3/")
	drive := func(method, path string, body any, want int) []byte {
		t.Helper()
		status, data := controlCall(t, base, controlToken, method, path, body)
		if status != want {
			t.Fatalf("control %s %s status %d body %s, want %d", method, path, status, data, want)
		}
		return data
	}
	drive(http.MethodPost, "/orgs", map[string]string{"login": "acme"}, http.StatusCreated)
	drive(http.MethodPost, "/users", map[string]string{"login": "alice"}, http.StatusCreated)
	drive(http.MethodPut, "/roles", map[string]string{"user": "alice", "org": "acme", "role": "owner"}, http.StatusOK)
	tokData := drive(http.MethodPost, "/users/alice/token", nil, http.StatusCreated)
	var tokResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokData, &tokResp); err != nil || tokResp.Token == "" {
		t.Fatalf("user token response: %v %s", err, tokData)
	}
	drive(http.MethodPost, "/repos", map[string]any{"owner": "acme", "name": "app", "private": true}, http.StatusCreated)
	baseSHA, headSHA := s14PushCommits(t, sf.Ghfake.GitURL, tokResp.Token, "acme", "app")
	appID, err := strconv.ParseInt(sf.AppID, 10, 64)
	if err != nil {
		t.Fatalf("app id %q: %v", sf.AppID, err)
	}
	drive(http.MethodPost, "/installations", map[string]any{
		"app_id":  appID,
		"account": "acme",
		"repos":   []string{"acme/app"},
	}, http.StatusCreated)

	// Seed app-written facts for an approved decision.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	appDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatal(err)
	}
	adminDSN := sf.DatabaseURL
	adminPool, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(adminPool.Close)
	appPool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(appPool.Close)

	p := engine.DefaultPolicy([]engine.Check{{ID: "review", Mode: engine.ModeRequired}})
	p.Release.Approvers = []string{"alice"}
	ph := engine.HashPolicy(p)
	key := engine.Key{Org: "acme", Repo: "app", Head: headSHA, Base: baseSHA, PolicyHash: ph, BaseRef: "main"}
	id := engine.DecisionID(key)
	tx, err := appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := events.NewLog().Append(ctx, tx, "acme",
		events.Draft{Type: facts.TypePolicyVersion, Actor: "ingest", Subject: ph, Payload: facts.PolicyVersion{Policy: p}},
		events.Draft{Type: facts.TypePRSnapshot, Actor: "ingest", Subject: "app#1", Payload: facts.PRSnapshot{
			Repo: "app", PR: 1, Head: headSHA, Base: baseSHA,
			Entries:            []facts.SnapshotEntry{{Status: "modified", Path: "docs/readme.md"}},
			Links:              []facts.SnapshotLink{},
			Complete:           true,
			Initiators:         []int64{101},
			InitiatorsComplete: true,
			BaseRef:            "main",
		}},
		events.Draft{Type: facts.TypeVerdictRecorded, Actor: "worker", Subject: id, Payload: engine.Verdict{
			Check: "review", Decision: id, Kind: engine.VerdictPass, At: 100, Run: "run-1",
		}},
	); err != nil {
		t.Fatalf("append app facts: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	client, err := signer.NewClient(sf.Signer.URL, nil)
	if err != nil {
		t.Fatalf("signer.NewClient: %v", err)
	}
	mint, err := client.MintReadToken(ctx, signer.MintRequest{Repo: "acme/app", Purpose: "ingest"})
	if err != nil {
		t.Fatalf("signer mint-read-token: %v", err)
	}
	if !strings.HasPrefix(mint.Token, "ghs_") || mint.Permissions["checks"] != "" || mint.Permissions["contents"] != "read" {
		t.Errorf("mint response perms=%v", mint.Permissions)
	}
	resp, err := client.Settle(ctx, signer.SettleRequest{
		Org: "acme", Repo: "app", PR: 1, Head: headSHA, Base: baseSHA, PolicyHash: ph, DecisionID: id,
		BaseRef: "main",
	})
	if err != nil {
		t.Fatalf("real signer settle: %v", err)
	}
	if resp.DecisionID != id || resp.Conclusion != "success" || resp.CheckRunID <= 0 {
		t.Fatalf("settle response = %+v", resp)
	}

	// signer.settled exists as mc_signer and no event body contains a PEM header.
	rows, err := adminPool.Query(ctx, `SELECT seq, body, writer, type FROM public.events WHERE org_id='acme' ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	settled := 0
	for rows.Next() {
		var seq int64
		var body []byte
		var writer, typ string
		if err := rows.Scan(&seq, &body, &writer, &typ); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte("-----BEGIN")) || bytes.Contains(body, []byte("PRIVATE KEY-----")) {
			t.Errorf("event seq %d (%s) body contains a PEM marker", seq, typ)
		}
		if typ == facts.TypeSignerSettled {
			if writer != facts.WriterSigner {
				t.Errorf("signer.settled writer = %q", writer)
			}
			settled++
		}
	}
	rows.Close()
	if settled != 1 {
		t.Errorf("signer.settled events = %d, want 1", settled)
	}

	// The state directory has no PEM or age secret except the age key-file
	// keyslot; the sealed SOPS file is not plaintext.
	findings, err := secrets.ScanDir(sf.StackDir, func(rel, pattern string) bool {
		// The age key-file keyslot is the one allowed secret file. ghfake's
		// state.json holds the dev App's PUBLIC key PEM by design (#24), never
		// a private key; only its public PEM header is allowed.
		return ((rel == "keys/signer.agekey" || rel == "keys/worker.agekey" || rel == "keys/app.agekey") && pattern == secrets.PatternAgeSecretKey) ||
			(rel == "ghfake/state.json" && pattern == secrets.PatternPEMHeader)
	})
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	for _, f := range findings {
		t.Errorf("secret marker in stack dir: %s (%s)", f.Path, f.Pattern)
	}
	sopsPath := filepath.Join(sf.StackDir, "secrets", "signer.sops.yaml")
	sopsData, err := os.ReadFile(sopsPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sopsData, []byte("PRIVATE KEY-----")) {
		t.Error("sealed signer SOPS file contains a plaintext private key marker")
	}
	if !bytes.Contains(sopsData, []byte("ENC[AES256_GCM")) || !bytes.Contains(sopsData, []byte("BEGIN AGE ENCRYPTED FILE")) {
		t.Error("signer SOPS file is not sealed through the age key-file path")
	}
	for _, path := range []string{
		filepath.Join(sf.StackDir, "keys", "signer.agekey"),
		sopsPath,
		filepath.Join(sf.StackDir, "secrets", "signer-app.json"),
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 0600", path, info.Mode().Perm())
		}
	}

	// Every role environment in the real stack is scanned for secret markers.
	pids := s14RolePIDs(t, sf.StackDir)
	if _, ok := pids["signer"]; !ok {
		t.Fatalf("no signer pidfile in %v", pids)
	}
	signerEnv := map[string]string{}
	for name, pid := range pids {
		envData, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "environ"))
		if err != nil {
			t.Fatalf("read environ for %s (%d): %v", name, pid, err)
		}
		entries := strings.Split(strings.TrimSuffix(string(envData), "\x00"), "\x00")
		if len(entries) == 1 && entries[0] == "" {
			entries = nil
		}
		if findings := secrets.ScanEnv(entries); len(findings) != 0 {
			t.Errorf("%s environment has secret markers: %v", name, findings)
		}
		if name == "signer" {
			for _, entry := range entries {
				if k, v, ok := strings.Cut(entry, "="); ok {
					signerEnv[k] = v
				}
			}
		}
	}
	if signerEnv["MC_SECRETS_DIR"] != filepath.Join(sf.StackDir, "secrets") ||
		signerEnv["MC_AGE_IDENTITY_FILE"] != filepath.Join(sf.StackDir, "keys", "signer.agekey") ||
		signerEnv["MC_GITHUB_APP_ID"] != sf.AppID {
		t.Errorf("signer env settings missing: secrets=%q key=%q app=%q", signerEnv["MC_SECRETS_DIR"], signerEnv["MC_AGE_IDENTITY_FILE"], signerEnv["MC_GITHUB_APP_ID"])
	}

	// serve and worker environments carry no secret paths (observed on a stack
	// with fake role processes so both roles stay up).
	root, err := findRepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(t.TempDir(), "fakerole")
	buildFake := exec.Command("go", "build", "-o", fakeBin, "./internal/devstack/testdata/fakerole")
	buildFake.Dir = root
	if out, err := buildFake.CombinedOutput(); err != nil {
		t.Fatalf("build fakerole: %v\n%s", err, out)
	}
	envRoot := tempRootForDev(t)
	runCtx, runCancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	runDone := make(chan error, 1)
	go func() {
		runDone <- devstack.Run(runCtx, devstack.Config{
			Root:           envRoot,
			Name:           "s14-env",
			Roles:          []string{"serve", "worker"},
			Executable:     buildMCS24(t),
			RoleExecutable: fakeBin,
		}, pw, io.Discard)
		_ = pw.Close()
	}()
	readyCh := make(chan string, 1)
	readyErr := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(pr).ReadString('\n')
		if err != nil {
			readyErr <- err
			return
		}
		readyCh <- line
	}()
	var readyLine string
	select {
	case readyLine = <-readyCh:
	case err := <-readyErr:
		runCancel()
		<-runDone
		t.Fatalf("fake role stack exited before ready: %v", err)
	case <-time.After(60 * time.Second):
		runCancel()
		<-runDone
		t.Fatal("timed out waiting for fake role stack ready")
	}
	var ready struct {
		Event string `json:"event"`
		Stack string `json:"stack"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(readyLine)), &ready); err != nil || ready.Event != "ready" {
		runCancel()
		<-runDone
		t.Fatalf("bad ready line %q: %v", readyLine, err)
	}
	envStackDir := filepath.Dir(ready.Stack)
	envPids := s14RolePIDs(t, envStackDir)
	for _, role := range []string{"serve", "worker"} {
		pid, ok := envPids[role]
		if !ok {
			t.Errorf("missing %s pid", role)
			continue
		}
		envData, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "environ"))
		if err != nil {
			t.Errorf("read %s environ: %v", role, err)
			continue
		}
		entries := strings.Split(strings.TrimSuffix(string(envData), "\x00"), "\x00")
		if findings := secrets.ScanEnv(entries); len(findings) != 0 {
			t.Errorf("%s environment has secret markers: %v", role, findings)
		}
		text := string(envData)
		if strings.Contains(text, "MC_GITHUB_APP_ID=") {
			t.Errorf("%s environment carries MC_GITHUB_APP_ID", role)
		}
		if strings.Contains(text, "signer.agekey") {
			t.Errorf("%s environment carries the signer identity path", role)
		}
		if role == "worker" {
			for _, want := range []string{
				"MC_SECRETS_DIR=" + filepath.Join(envStackDir, "secrets"),
				"MC_AGE_IDENTITY_FILE=" + filepath.Join(envStackDir, "keys", "worker.agekey"),
			} {
				if !strings.Contains(text, want) {
					t.Errorf("%s environment missing %s", role, want)
				}
			}
		}
		if role == "serve" {
			for _, want := range []string{
				"MC_SECRETS_DIR=" + filepath.Join(envStackDir, "secrets"),
				"MC_AGE_IDENTITY_FILE=" + filepath.Join(envStackDir, "keys", "app.agekey"),
			} {
				if !strings.Contains(text, want) {
					t.Errorf("%s environment missing %s", role, want)
				}
			}
		}
	}
	runCancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("fake role stack stop: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Error("fake role stack did not stop")
	}

	// The signer refuses to start on an mc_app DSN.
	bin := buildMCS24(t)
	runRefused := func(env []string) (int, string) {
		t.Helper()
		rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer rcancel()
		cmd := exec.CommandContext(rctx, bin, "signer")
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("mc signer succeeded, want refusal; output=%s", out)
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("mc signer run: %v\n%s", err, out)
		}
		return exitErr.ExitCode(), string(out)
	}
	baseEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.Getenv("TMPDIR"),
		"MC_DATABASE_URL=" + appDSN,
		"MC_LISTEN_ADDR=127.0.0.1:0",
		"MC_SECRETS_DIR=" + filepath.Join(sf.StackDir, "secrets"),
		"MC_AGE_IDENTITY_FILE=" + filepath.Join(sf.StackDir, "keys", "signer.agekey"),
		"MC_GITHUB_APP_ID=" + sf.AppID,
	}
	code, out := runRefused(append(append([]string{}, baseEnv...), "MC_GITHUB_API_URL="+sf.Ghfake.APIURL))
	if code == 0 || !strings.Contains(out, "mc_signer") || strings.Contains(out, `"event":"ready"`) {
		t.Errorf("signer on mc_app DSN: code=%d output=%q", code, out)
	}
	if strings.Contains(out, "PRIVATE KEY-----") || strings.Contains(out, "AGE-SECRET-KEY-") {
		t.Error("signer refusal output leaked key material")
	}
	// A role without MC_GITHUB_API_URL fails before listening.
	noURL := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"MC_DATABASE_URL=" + appDSN,
		"MC_LISTEN_ADDR=127.0.0.1:0",
	}
	code, out = runRefused(noURL)
	if code == 0 || !strings.Contains(out, "MC_GITHUB_API_URL") {
		t.Errorf("signer without GitHub URL: code=%d output=%q", code, out)
	}
}
