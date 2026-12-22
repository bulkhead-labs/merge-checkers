package main

// S-72-1: mc mirror process end-to-end against loopback S3 with sealed mirror.sops.yaml and pgtest.
// S-72-2: failure sanitization, gate unaffected and clean signal stop.
import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

const (
	cmdMirrorBucket = "mirror-bucket"
	cmdMirrorRegion = "us-east-1"
	cmdMirrorKey    = "CMD_MIRROR_KEY"
	cmdMirrorSecret = "CMD_MIRROR_SECRET_CANARY"
	cmdMirrorToken  = "CMD_MIRROR_TOKEN_CANARY"
	cmdAdminKey     = "CMD_ADMIN_KEY"
	cmdAdminSecret  = "CMD_ADMIN_SECRET"
)

type cmdMirrorFixture struct {
	db         *pgtest.DB
	admin      *pgxpool.Pool
	app        *pgxpool.Pool
	fake       *s3fake.Server
	secretsDir string
	identity   string
	prefix     string
	env        map[string]string
}

func sealCmdMirrorSecrets(t *testing.T, dir, access, secret, token string) string {
	t.Helper()
	id := sopsagetest.NewIdentity(t)
	sealer := sopsagetest.Sealer(dir, id)
	if err := sealer.Set(secrets.Mirror, secrets.MirrorS3AccessKeyID, []byte(access)); err != nil {
		t.Fatalf("seal access key: %v", err)
	}
	if err := sealer.Set(secrets.Mirror, secrets.MirrorS3SecretAccessKey, []byte(secret)); err != nil {
		t.Fatalf("seal secret key: %v", err)
	}
	if token != "" {
		if err := sealer.Set(secrets.Mirror, secrets.MirrorS3SessionToken, []byte(token)); err != nil {
			t.Fatalf("seal session token: %v", err)
		}
	}
	return id.Path
}

func newCmdMirrorFixture(t *testing.T, prefix string, withToken bool) *cmdMirrorFixture {
	t.Helper()
	db := pgtest.NewDB(t)
	fake, err := s3fake.NewServer(s3fake.Config{
		Region: cmdMirrorRegion,
		Buckets: []s3fake.Bucket{{
			Name: cmdMirrorBucket, Versioning: true, ObjectLock: true,
			DefaultRetention: &s3fake.Retention{Mode: "COMPLIANCE", Days: 365},
		}},
		Identities: []s3fake.Identity{
			{AccessKeyID: cmdMirrorKey, SecretAccessKey: cmdMirrorSecret, SessionToken: func() string {
				if withToken {
					return cmdMirrorToken
				}
				return ""
			}(), Role: s3fake.RoleMirror, Prefix: prefix},
			{AccessKeyID: cmdAdminKey, SecretAccessKey: cmdAdminSecret, Role: s3fake.RoleAdmin},
		},
	})
	if err != nil {
		t.Fatalf("s3fake.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = fake.Close() })
	secretsDir := filepath.Join(t.TempDir(), "secrets")
	token := ""
	if withToken {
		token = cmdMirrorToken
	}
	idPath := sealCmdMirrorSecrets(t, secretsDir, cmdMirrorKey, cmdMirrorSecret, token)
	// A decoy mirror-read file with a plain marker must never be read by the
	// mirror role; a mirror process succeeds even though it is unreadable as
	// SOPS. (The marker is a test-only decoy, not a real secret.)
	if err := os.WriteFile(filepath.Join(secretsDir, "mirror-read.sops.yaml"), []byte("decoy mirror-read only"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"PATH":                             os.Getenv("PATH"),
		"TMPDIR":                           os.Getenv("TMPDIR"),
		settings.EnvDatabaseURL:            db.DSNAs(store.RoleMirror),
		settings.EnvSecretsDir:             secretsDir,
		settings.EnvAgeIdentityFile:        idPath,
		settings.EnvMirrorS3Endpoint:       fake.URL(),
		settings.EnvMirrorS3Region:         cmdMirrorRegion,
		settings.EnvMirrorS3Bucket:         cmdMirrorBucket,
		settings.EnvMirrorS3Prefix:         prefix,
		settings.EnvMirrorS3PathStyle:      "true",
		settings.EnvMirrorPollInterval:     "1s",
		settings.EnvMirrorSegmentMaxEvents: "2",
		settings.EnvMirrorPartBytes:        "8388608",
	}
	return &cmdMirrorFixture{
		db: db, admin: db.Pool(t), app: db.PoolAs(t, store.RoleApp),
		fake: fake, secretsDir: secretsDir, identity: idPath, prefix: prefix, env: env,
	}
}

func (f *cmdMirrorFixture) appendEvents(t *testing.T, ctx context.Context, org string, n int) []events.Event {
	t.Helper()
	start := time.Date(2026, 12, 22, 12, 0, 0, 123456000, time.UTC)
	drafts := make([]events.Draft, n)
	for i := range drafts {
		drafts[i] = events.Draft{
			Type: "fixture.added", Actor: "tester", Subject: fmt.Sprintf("s-%d", i+1),
			Payload: map[string]any{"i": i + 1, "note": "cmd-event-body-CANARY-9b2e"},
			At:      start.Add(time.Duration(i) * time.Microsecond),
		}
	}
	tx, err := f.app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	log := events.NewLog()
	log.Clock = func() time.Time { return start }
	evs, err := log.Append(ctx, tx, org, drafts...)
	if err != nil {
		t.Fatalf("append events: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return evs
}

func (f *cmdMirrorFixture) adminS3Client(t *testing.T) *s3.Client {
	t.Helper()
	c, err := s3.New(s3.Config{
		Endpoint: f.fake.URL(), Region: cmdMirrorRegion, Bucket: cmdMirrorBucket, PathStyle: true,
		Credentials: s3.CredentialsFunc(func() (s3.Credentials, error) {
			return s3.NewCredentials(cmdAdminKey, []byte(cmdAdminSecret), nil), nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (f *cmdMirrorFixture) state(t *testing.T, ctx context.Context, org string) (lastSeq int64, lastHash []byte, manifestKey, anchorKey, lastError string, failures int) {
	t.Helper()
	var mkey, akey, lerr *string
	err := f.admin.QueryRow(ctx, `
		SELECT last_seq, last_hash, last_manifest_key, last_anchor_key, last_error, consecutive_failures
		FROM public.mirror_state WHERE org_id = $1`, org).
		Scan(&lastSeq, &lastHash, &mkey, &akey, &lerr, &failures)
	if err != nil {
		t.Fatalf("read mirror_state: %v", err)
	}
	if mkey != nil {
		manifestKey = *mkey
	}
	if akey != nil {
		anchorKey = *akey
	}
	if lerr != nil {
		lastError = *lerr
	}
	return
}

type mirrorProcess struct {
	cmd    *exec.Cmd
	stdout *bufio.Reader
	stderr *bytes.Buffer
	ready  map[string]string
}

func startMirrorProcess(t *testing.T, bin string, env map[string]string) *mirrorProcess {
	t.Helper()
	cmd := exec.Command(bin, "mirror")
	envList := make([]string, 0, len(env))
	for k, v := range env {
		envList = append(envList, k+"="+v)
	}
	cmd.Env = envList
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start mc mirror: %v", err)
	}
	reader := bufio.NewReader(stdoutPipe)
	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		line, err := reader.ReadString('\n')
		if err != nil {
			errCh <- err
			return
		}
		readyCh <- line
	}()
	select {
	case line := <-readyCh:
		var ready map[string]string
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &ready); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("ready line not JSON: %q; stderr=%s", line, stderr.String())
		}
		return &mirrorProcess{cmd: cmd, stdout: reader, stderr: stderr, ready: ready}
	case err := <-errCh:
		_ = cmd.Wait()
		t.Fatalf("mirror exited before ready: %v; stderr=%s", err, stderr.String())
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("timed out waiting for mirror ready; stderr=%s", stderr.String())
	}
	return nil
}

func (p *mirrorProcess) stop(t *testing.T, sig syscall.Signal) (int, string) {
	t.Helper()
	if err := p.cmd.Process.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("signal mirror: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-time.After(10 * time.Second):
		_ = p.cmd.Process.Kill()
		t.Fatal("mirror did not stop after signal")
	}
	rest, _ := io.ReadAll(p.stdout)
	code := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("wait mirror: %v", waitErr)
		}
	}
	return code, string(rest)
}

func waitCmd(t *testing.T, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		if fn() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func mirrorStateSeq(t *testing.T, f *cmdMirrorFixture, org string) (int64, int) {
	t.Helper()
	var seq int64
	var failures int
	err := f.admin.QueryRow(context.Background(), `SELECT last_seq, consecutive_failures FROM public.mirror_state WHERE org_id=$1`, org).Scan(&seq, &failures)
	if err != nil {
		return 0, 0
	}
	return seq, failures
}

func TestS_72_1_MirrorProcessEndToEnd(t *testing.T) {
	bin := buildMC(t)
	fx := newCmdMirrorFixture(t, "mirror-root", true)
	ctx := context.Background()
	evs := fx.appendEvents(t, ctx, "acme", 5)
	proc := startMirrorProcess(t, bin, fx.env)
	if proc.ready["event"] != "ready" || len(proc.ready) != 1 {
		t.Errorf("ready line = %v, want only event=ready (no inbound URL/listener)", proc.ready)
	}
	waitCmd(t, "mirror export caught up", func() bool {
		seq, failures := mirrorStateSeq(t, fx, "acme")
		return seq == 5 && failures == 0
	})
	lastSeq, lastHash, manifestKey, anchorKey, lastErr, failures := fx.state(t, ctx, "acme")
	if lastSeq != 5 || !bytes.Equal(lastHash, evs[4].Hash[:]) || failures != 0 || lastErr != "" {
		t.Fatalf("state seq=%d hash=%x manifest=%q anchor=%q err=%q failures=%d", lastSeq, lastHash, manifestKey, anchorKey, lastErr, failures)
	}
	if manifestKey == "" || anchorKey == "" || !strings.HasPrefix(manifestKey, "mirror-root/v1/orgs/") {
		t.Fatalf("state keys manifest=%q anchor=%q", manifestKey, anchorKey)
	}
	adminS3 := fx.adminS3Client(t)
	manifestVer, ok := fx.fake.Latest(manifestKey)
	if !ok {
		t.Fatalf("manifest %s missing from fake S3", manifestKey)
	}
	mf, err := format.DecodeManifest(manifestVer.Data, "mirror-root")
	if err != nil {
		t.Fatalf("DecodeManifest: %v", err)
	}
	anchorVer, ok := fx.fake.Latest(anchorKey)
	if !ok {
		t.Fatalf("anchor %s missing", anchorKey)
	}
	anchor, err := format.DecodeAnchor(anchorVer.Data, "mirror-root")
	if err != nil {
		t.Fatalf("DecodeAnchor: %v", err)
	}
	if err := anchor.MatchesManifest(mf, "mirror-root"); err != nil {
		t.Fatalf("anchor mismatch: %v", err)
	}
	dataVer, ok := fx.fake.Latest(mf.ObjectKey)
	if !ok {
		t.Fatalf("data object %s missing", mf.ObjectKey)
	}
	summary, err := format.VerifySegment(bytes.NewReader(dataVer.Data), int64(len(dataVer.Data)), format.Limits{SegmentMaxEvents: 2})
	if err != nil || summary.LastSeq != mf.LastSeq {
		t.Fatalf("VerifySegment: %+v err=%v", summary, err)
	}
	// Sanity-check the admin client still works and the data object is readable.
	obj, err := adminS3.GetObject(ctx, mf.ObjectKey, int64(len(dataVer.Data)))
	if err != nil {
		t.Fatalf("GetObject data: %v", err)
	}
	_, _ = io.Copy(io.Discard, obj.Body)
	_ = obj.Body.Close()

	code, rest := proc.stop(t, syscall.SIGTERM)
	if code != 0 {
		t.Errorf("mirror exit code after SIGTERM = %d, want 0; stderr=%s", code, proc.stderr.String())
	}
	if rest != "" {
		t.Errorf("mirror wrote extra stdout: %q", rest)
	}
	stdoutAll := string(must(json.Marshal(proc.ready)))
	stderrAll := proc.stderr.String()
	for _, forbidden := range []string{cmdMirrorSecret, cmdMirrorKey, cmdMirrorToken, "cmd-event-body-CANARY", "decoy mirror-read only"} {
		if strings.Contains(stdoutAll, forbidden) || strings.Contains(stderrAll, forbidden) {
			t.Errorf("mirror output leaked %q", forbidden)
		}
	}
	if !strings.Contains(stderrAll, "mirror segment committed") {
		t.Errorf("mirror logs missing sanitized segment commit line: %s", stderrAll)
	}
	// The decoy mirror-read file must remain untouched.
	if data, err := os.ReadFile(filepath.Join(fx.secretsDir, "mirror-read.sops.yaml")); err != nil || string(data) != "decoy mirror-read only" {
		t.Errorf("mirror-read decoy changed: %q %v", data, err)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
