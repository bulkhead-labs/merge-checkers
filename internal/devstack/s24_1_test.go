package devstack

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_24_1_StackDotMcIsGitignored(t *testing.T) {
	root := testRepoRoot(t)
	cmd := exec.Command("git", "check-ignore", "-q", ".mc/s24-ignore-probe")
	cmd.Dir = root
	if err := cmd.Run(); err != nil {
		t.Fatalf("git check-ignore .mc/s24-ignore-probe: %v", err)
	}
}

func TestS_24_1_FakeRoleURLsComeFromReadyLines(t *testing.T) {
	root := tempWorktreeRoot(t)
	p := startSupervisorConfig(t, helperConfig{
		Root:      root,
		Name:      "s24-ready",
		Roles:     []string{"serve", "worker", "signer"},
		Provision: "fake",
	})
	if p.stack.App == nil || p.stack.App.URL == "" {
		t.Fatal("stack.json has no app url")
	}
	if p.stack.Signer == nil || p.stack.Signer.URL == "" {
		t.Fatal("stack.json has no signer url")
	}
	if p.stack.AppID != "1" {
		t.Errorf("stack.json app_id = %q, want 1", p.stack.AppID)
	}
	ports := map[string]bool{}
	for name, raw := range map[string]string{"app": p.stack.App.URL, "signer": p.stack.Signer.URL} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("%s url parse: %v", name, err)
		}
		if u.Hostname() != "127.0.0.1" {
			t.Errorf("%s url host = %q, want 127.0.0.1", name, u.Hostname())
		}
		port := u.Port()
		if port == "" {
			t.Errorf("%s url missing port", name)
		}
		ports[port] = true
		// The fake role is listening; a TCP dial proves the URL matches a live
		// listener.
		conn, err := net.DialTimeout("tcp", u.Host, 2*time.Second)
		if err != nil {
			t.Errorf("dial %s %s: %v", name, raw, err)
		} else {
			_ = conn.Close()
		}
	}
	if len(ports) != 2 {
		t.Errorf("app and signer share a port: %v", ports)
	}
	if report, err := MeasurePSS(p.stack.StackDir); err != nil {
		t.Errorf("MeasurePSS: %v", err)
	} else {
		t.Logf("stack %s with fake roles PSS = %.1f MiB across %d processes", p.stack.Name, report.MiB(), report.Processes)
	}
	records := readRunPidRecords(t, p.stack.StackDir)
	for _, name := range []string{"serve", "worker", "signer", "ghfake"} {
		rec, ok := records[name]
		if !ok {
			t.Errorf("missing run/%s.pid", name)
			continue
		}
		if rec.PGID != rec.PID {
			t.Errorf("%s pgid %d != pid %d", name, rec.PGID, rec.PID)
		}
	}
}

func TestS_24_1_BindErrorBeforeReadyReprobes(t *testing.T) {
	root := tempWorktreeRoot(t)
	marker := filepath.Join(t.TempDir(), "bind-failed-once")
	p := startSupervisorConfig(t, helperConfig{
		Root:     root,
		Name:     "s24-reprobe",
		Roles:    []string{"serve"},
		RoleArgs: map[string][]string{"serve": {"bind-fail-once=" + marker}},
	})
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("first bind attempt did not run: %v", err)
	}
	u, err := url.Parse(p.stack.App.URL)
	if err != nil {
		t.Fatal(err)
	}
	derived, err := DerivePort(p.stack.StackDir, "app")
	if err != nil {
		t.Fatal(err)
	}
	if u.Port() == itoa(derived) {
		t.Errorf("app URL %s still uses first derived port %d after bind error", p.stack.App.URL, derived)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// TestS_24_4_EnvAllowlistNoSecretsAndSignerSettings runs an in-process
// supervisor with a poisoned parent environment and checks every child's
// /proc environment, command line and the state directory.
func TestS_24_4_EnvAllowlistNoSecretsAndSignerSettings(t *testing.T) {
	const fakePEM = "-----BEGIN PRIVATE KEY-----\nMIIEfakekeymaterial\n-----END PRIVATE KEY-----\n"
	t.Setenv("GH_TOKEN", "ghp_parent_token_should_not_leak")
	t.Setenv("MODEL_API_KEY", "-----BEGIN PRIVATE KEY-----\nparent-secret\n-----END PRIVATE KEY-----")
	t.Setenv("SOPS_AGE_KEY", "AGE-SECRET-KEY-1PARENTSHOULDNOTLEAK")

	root := tempWorktreeRoot(t)
	stackDir, err := StackDir(root, "s24-env")
	if err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(stackDir, "keys", "signer.agekey")
	secretsDir := filepath.Join(stackDir, "secrets")

	var provisioned bool
	provision := func(ctx context.Context, req ProvisionRequest) (string, error) {
		if req.ControlToken == "" || req.GhfakeAPIURL == "" {
			t.Errorf("provision request missing ghfake URL or control token")
		}
		if err := os.MkdirAll(filepath.Dir(identityPath), 0o700); err != nil {
			return "", err
		}
		recipient, err := secrets.GenerateIdentityFile(identityPath)
		if err != nil {
			return "", err
		}
		ids, err := secrets.LoadIdentityFile(identityPath)
		if err != nil {
			return "", err
		}
		sealer := sopsage.Sealer{Dir: secretsDir, Recipients: []string{recipient}, Identities: ids}
		if err := sealer.Set(secrets.Signer, secrets.AppPrivateKey, []byte(fakePEM)); err != nil {
			return "", err
		}
		provisioned = true
		return "7", nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{
			Root:           root,
			Name:           "s24-env",
			Roles:          []string{"serve", "worker", "signer"},
			Provision:      provision,
			Executable:     buildMCForGhfake(t),
			RoleExecutable: buildFakeRole(t),
			StopGrace:      500 * time.Millisecond,
		}, pw, io.Discard)
		_ = pw.Close()
	}()
	readyCh := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		n, _ := pr.Read(buf)
		readyCh <- string(buf[:n])
	}()
	var ready string
	select {
	case ready = <-readyCh:
	case <-time.After(60 * time.Second):
		t.Fatal("timed out waiting for in-process stack ready")
	}
	if !provisioned {
		t.Fatalf("provision hook did not run; ready=%q", ready)
	}
	sf, err := ReadStack(stackDir)
	if err != nil {
		t.Fatalf("ReadStack: %v", err)
	}
	if sf.AppID != "7" {
		t.Errorf("stack app_id = %q, want 7", sf.AppID)
	}

	records := readRunPidRecords(t, stackDir)
	if len(records) != 5 {
		t.Errorf("pidfile children = %d, want 5 (ghfake, model, serve, worker, signer)", len(records))
	}
	allPids := map[string]int{}
	for name, rec := range records {
		allPids[name] = rec.PID
	}
	allPids["postgres"] = readPostgresPID(t, stackDir)

	tokenBytes, err := os.ReadFile(filepath.Join(stackDir, "ghfake", "control.token"))
	if err != nil {
		t.Fatalf("read control token file: %v", err)
	}
	controlToken := string(bytesTrimSpace(tokenBytes))
	if controlToken == "" {
		t.Fatal("control token file is empty")
	}
	if info, err := os.Stat(filepath.Join(stackDir, "ghfake", "control.token")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("control.token mode = %v, %v; want 0600", info, err)
	}
	allowedKeys := map[string]bool{
		"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true,
		"XDG_RUNTIME_DIR": true, "XDG_CACHE_HOME": true,
	}
	for name, pid := range allPids {
		envData, err := os.ReadFile(filepath.Join("/proc", itoa(pid), "environ"))
		if err != nil {
			t.Fatalf("read environ for %s (%d): %v", name, pid, err)
		}
		entries := splitNUL(string(envData))
		for _, key := range []string{"GH_TOKEN", "MODEL_API_KEY", "SOPS_AGE_KEY"} {
			for _, entry := range entries {
				if len(entry) >= len(key) && entry[:len(key)] == key && entry[len(key)] == '=' {
					t.Errorf("%s (%s) inherited parent secret env %s", name, name, key)
				}
			}
		}
		for _, entry := range entries {
			key, _, ok := cutOnce(entry, "=")
			if !ok {
				continue
			}
			if !allowedKeys[key] && !hasPrefix(key, "MC_") {
				t.Errorf("%s has non-allowlisted env key %q", name, key)
			}
		}
		if findings := secrets.ScanEnv(entries); len(findings) != 0 {
			t.Errorf("%s environment has secret markers: %v", name, findings)
		}
		cmdline, err := os.ReadFile(filepath.Join("/proc", itoa(pid), "cmdline"))
		if err != nil {
			t.Fatalf("read cmdline for %s: %v", name, err)
		}
		for _, marker := range []string{controlToken, "-----BEGIN", "AGE-SECRET-KEY-" + "1"} {
			if len(marker) > 0 && contains(string(cmdline), marker) {
				t.Errorf("%s cmdline contains forbidden marker %q", name, marker)
			}
		}
	}

	// Signer settings point at the sealed file and decrypt through the #20
	// loader.
	signerPid := allPids["signer"]
	envData, err := os.ReadFile(filepath.Join("/proc", itoa(signerPid), "environ"))
	if err != nil {
		t.Fatal(err)
	}
	envMap := map[string]string{}
	for _, entry := range splitNUL(string(envData)) {
		if k, v, ok := cutOnce(entry, "="); ok {
			envMap[k] = v
		}
	}
	s := settings.Load(func(k string) string { return envMap[k] })
	if s.SecretsDir != secretsDir || s.AgeIdentityFile != identityPath {
		t.Errorf("signer settings = %+v, want secrets %s and identity %s", s, secretsDir, identityPath)
	}
	ids, err := secrets.LoadIdentityFile(s.AgeIdentityFile)
	if err != nil {
		t.Fatalf("LoadIdentityFile from signer settings: %v", err)
	}
	bundle, err := sopsage.Load(s.SecretsDir, secrets.Signer, ids)
	if err != nil {
		t.Fatalf("load signer SOPS bundle: %v", err)
	}
	defer bundle.Destroy()
	gotKey, err := bundle.Bytes(secrets.AppPrivateKey)
	if err != nil {
		t.Fatalf("bundle Bytes: %v", err)
	}
	if string(gotKey) != fakePEM {
		t.Errorf("decrypted signer key mismatch")
	}
	for name, pid := range allPids {
		envData, _ := os.ReadFile(filepath.Join("/proc", itoa(pid), "environ"))
		text := string(envData)
		var dbEnv string
		for _, entry := range splitNUL(text) {
			if k, v, ok := cutOnce(entry, "="); ok && k == settings.EnvDatabaseURL {
				dbEnv = v
			}
		}
		switch name {
		case "serve":
			if !contains(dbEnv, "user="+store.RoleApp) {
				t.Errorf("serve database URL role = %q, want %s", dbEnv, store.RoleApp)
			}
		case "worker":
			if !contains(dbEnv, "user="+store.RoleWorker) {
				t.Errorf("worker database URL role = %q, want %s", dbEnv, store.RoleWorker)
			}
		case "signer":
			if !contains(dbEnv, "user="+store.RoleSigner) {
				t.Errorf("signer database URL role = %q, want %s", dbEnv, store.RoleSigner)
			}
		}
		if name == "signer" {
			continue
		}
		if name == "serve" {
			if !contains(text, "MC_AGE_IDENTITY_FILE="+filepath.Join(stackDir, "keys", "app.agekey")) {
				t.Errorf("serve missing its app age identity setting")
			}
			if contains(text, "signer.agekey") {
				t.Errorf("serve received signer identity")
			}
			continue
		}
		if name == "worker" {
			if !contains(text, "MC_AGE_IDENTITY_FILE="+filepath.Join(stackDir, "keys", "worker.agekey")) {
				t.Errorf("worker missing its worker age identity setting")
			}
			if contains(text, "signer.agekey") || contains(text, "app.agekey") {
				t.Errorf("worker received another role's identity")
			}
			continue
		}
		if contains(text, "MC_AGE_IDENTITY_FILE=") {
			t.Errorf("%s received MC_AGE_IDENTITY_FILE; only serve, worker and signer should", name)
		}
	}

	// The state directory holds no secret markers except the allow-listed
	// age identity file, which is mode 0600.
	findings, err := secrets.ScanDir(stackDir, func(rel, pattern string) bool {
		return (rel == "keys/signer.agekey" || rel == "keys/worker.agekey") && pattern == secrets.PatternAgeSecretKey
	})
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	for _, f := range findings {
		if (f.Path == "keys/signer.agekey" || f.Path == "keys/worker.agekey") && f.Pattern == secrets.PatternAgeSecretKey {
			continue
		}
		t.Errorf("secret marker in state dir: %s (%s)", f.Path, f.Pattern)
	}
	info, err := os.Stat(identityPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("identity file mode = %o, want 0600", info.Mode().Perm())
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error on clean cancel: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not stop after cancel")
	}
}

func TestS_24_5_FakeRoleFailBeforeReadyTidiesUp(t *testing.T) {
	root := tempWorktreeRoot(t)
	hc := helperConfig{
		Root:           root,
		Name:           "s24-fail",
		Roles:          []string{"serve"},
		RoleArgs:       map[string][]string{"serve": {"fail-before-ready"}},
		Executable:     buildMCForGhfake(t),
		RoleExecutable: buildFakeRole(t),
	}
	cfgPath := filepath.Join(t.TempDir(), "supervisor.json")
	data, _ := json.Marshal(hc)
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDevstackSupervisorHelper$")
	cmd.Env = append(os.Environ(), helperConfigEnv+"="+cfgPath)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("supervisor succeeded, want failure; output: %s", out)
	}
	text := string(out)
	if !contains(text, "serve exited before ready (exit 1)") || !contains(text, "failing before ready") {
		t.Errorf("failure output = %q, want clear serve failure", text)
	}
	stackDir, _ := StackDir(root, "s24-fail")
	if _, err := os.Stat(StackFilePath(stackDir)); !os.IsNotExist(err) {
		t.Errorf("stack.json exists after failure: %v", err)
	}
	if entries, err := os.ReadDir(filepath.Join(stackDir, runDirName)); err == nil && len(entries) > 0 {
		t.Errorf("run dir not cleaned after failure: %v", entries)
	}
	if _, err := os.Stat(filepath.Join(stackDir, supervisorPIDName)); !os.IsNotExist(err) {
		t.Errorf("supervisor.pid remains after failure")
	}
	// Postgres and ghfake are gone: no live pid in the stack's postmaster.pid
	// and no ghfake process.
	if data, err := os.ReadFile(filepath.Join(stackDir, "pg", "data", "postmaster.pid")); err == nil {
		_ = data
		// A clean Postgres stop leaves no postmaster.pid; if one remains its
		// pid must not be alive.
		t.Errorf("postmaster.pid remains after failed startup")
	}
}

func splitNUL(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == 0 {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func bytesTrimSpace(b []byte) []byte {
	start, end := 0, len(b)
	for start < end && (b[start] == ' ' || b[start] == '\n' || b[start] == '\r' || b[start] == '\t') {
		start++
	}
	for end > start && (b[end-1] == ' ' || b[end-1] == '\n' || b[end-1] == '\r' || b[end-1] == '\t') {
		end--
	}
	return b[start:end]
}

func cutOnce(s, sep string) (string, string, bool) {
	for i := 0; i+len(sep) <= len(s); i++ {
		if s[i:i+len(sep)] == sep {
			return s[:i], s[i+len(sep):], true
		}
	}
	return s, "", false
}

func hasPrefix(s, prefix string) bool { return len(s) >= len(prefix) && s[:len(prefix)] == prefix }
func contains(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
