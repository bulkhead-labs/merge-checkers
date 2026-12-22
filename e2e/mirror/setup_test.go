//go:build mirrore2e

package mirror

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
)

var runIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,22}$`)

type runEnv struct {
	t   *testing.T
	ctx context.Context

	root    string
	runID   string
	runDir  string
	project string
	stack   string
	port    int

	composeFile    string
	composeEnv     []string
	composeUp      bool
	composeDownRan bool
	composeDownErr error
	imagesPulled   map[string]bool

	bucket string
	prefix string
	org    string
	orgSHA string

	caCertPath  string
	caPool      *x509.CertPool
	adminCreds  testCreds
	mirrorCreds testCreds
	readCreds   testCreds
	canary      string

	secretsDir    string
	keysDir       string
	mirrorKeyPath string
	readKeyPath   string
	configDir     string
	adminEnvFile  string
	secrets       []string

	raw       *rawClient
	admin     *bucketAdmin
	mirrorS3  *s3.Client
	readS3    *s3.Client
	mirrorDSN string
	ownerDSN  string

	ev          *evidence
	mirrorStop  func()
	forwardStop func()
	forwardAddr string
}

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return hex.EncodeToString(b)
}

func newRunEnv(t *testing.T) *runEnv {
	t.Helper()
	runID := strings.TrimSpace(os.Getenv("MC_MIRROR_E2E_RUN_ID"))
	if runID == "" {
		runID = strings.ToLower(time.Now().UTC().Format("20060102T150405")) + "-" + randHex(t, 2)
	}
	if !runIDRe.MatchString(runID) {
		t.Fatalf("invalid MC_MIRROR_E2E_RUN_ID %q", runID)
	}
	r := &runEnv{
		t:           t,
		ctx:         context.Background(),
		root:        repoRootDir,
		runID:       runID,
		runDir:      filepath.Join(repoRootDir, ".mc", "mirror-e2e", runID),
		project:     "mc-mirror-e2e-" + runID,
		stack:       "mirror-" + runID,
		bucket:      "mc-mirror-e2e-" + runID,
		prefix:      "mirror-e2e",
		org:         "acme",
		composeFile: filepath.Join(repoRootDir, "deploy", "compose", "compose.mirror.yaml"),
	}
	r.secretsDir = filepath.Join(r.runDir, "secrets")
	r.keysDir = filepath.Join(r.runDir, "keys")
	r.configDir = filepath.Join(r.runDir, "clickhouse", "config.d")
	r.adminEnvFile = filepath.Join(r.runDir, "admin.env")
	r.mirrorKeyPath = filepath.Join(r.keysDir, "mirror.agekey")
	r.readKeyPath = filepath.Join(r.keysDir, "mirror-read.agekey")

	// Per-run state lives only under .mc/mirror-e2e/<run> (mode 0700), never
	// /tmp. Cleanup removes it after compose down and evidence capture.
	if err := os.RemoveAll(r.runDir); err != nil {
		t.Fatalf("reset run dir: %v", err)
	}
	for _, dir := range []string{r.runDir, r.keysDir, r.secretsDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatalf("chmod %s: %v", dir, err)
		}
	}
	for _, dir := range []string{filepath.Join(r.runDir, "certs"), filepath.Join(r.runDir, "clickhouse"), r.configDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("chmod %s: %v", dir, err)
		}
	}
	t.Cleanup(func() { _ = os.RemoveAll(r.runDir) })

	// Pick a free loopback port for the store's only host edge.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	r.port = ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	r.adminCreds = testCreds{access: "mcadmin" + randHex(t, 6), secret: randHex(t, 24)}
	r.mirrorCreds = testCreds{access: "mcmirror" + randHex(t, 4), secret: randHex(t, 24)}
	r.readCreds = testCreds{access: "mcread" + randHex(t, 4), secret: randHex(t, 24)}
	r.canary = "mc-mirror-body-canary-" + randHex(t, 8)
	r.secrets = append(r.secrets, r.adminCreds.access, r.adminCreds.secret,
		r.mirrorCreds.access, r.mirrorCreds.secret, r.readCreds.access, r.readCreds.secret, r.canary)

	orgSHA, err := format.OrgSHA256(r.org)
	if err != nil {
		t.Fatalf("org sha: %v", err)
	}
	r.orgSHA = orgSHA

	if err := r.generateCerts(); err != nil {
		t.Fatalf("generate certs: %v", err)
	}
	if err := os.WriteFile(r.adminEnvFile, []byte("MINIO_ROOT_USER="+r.adminCreds.access+"\nMINIO_ROOT_PASSWORD="+r.adminCreds.secret+"\n"), 0o600); err != nil {
		t.Fatalf("write admin env file: %v", err)
	}
	if err := r.sealMirrorSecrets(); err != nil {
		t.Fatalf("seal mirror secrets: %v", err)
	}
	if err := r.writeClickHouseConfig(); err != nil {
		t.Fatalf("write clickhouse config: %v", err)
	}
	if err := r.chownContainerFiles(); err != nil {
		t.Fatalf("chown container files: %v", err)
	}

	r.composeEnv = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.Getenv("TMPDIR"),
		"MC_MIRROR_E2E_RUN_DIR=" + r.runDir,
		"MC_MIRROR_E2E_STORE_PORT=" + strconv.Itoa(r.port),
		"MC_MIRROR_E2E_ADMIN_ENV_FILE=" + r.adminEnvFile,
		// Inactive mirror-profile variables: compose interpolates and
		// validates the whole file before profile filtering. Non-secret test
		// placeholders let the mirror-e2e profile start; the production
		// profile is validated separately with these same placeholders.
		"MC_IMAGE=example.invalid/mc@sha256:0000000000000000000000000000000000000000000000000000000000000000",
		"MC_DATABASE_URL=host=127.0.0.1 user=mc_mirror dbname=mc",
		"MC_MIRROR_S3_ENDPOINT=https://example.invalid",
		"MC_MIRROR_S3_REGION=us-east-1",
		"MC_MIRROR_S3_BUCKET=example",
		"MC_MIRROR_S3_PREFIX=mirror-e2e",
		"MC_MIRROR_SECRETS_DIR=" + r.secretsDir,
		"MC_MIRROR_AGE_IDENTITY_FILE=" + r.mirrorKeyPath,
		"MC_MIRROR_CA_BUNDLE=" + r.caCertPath,
	}
	for _, name := range []string{"DOCKER_HOST", "DOCKER_CONFIG", "XDG_RUNTIME_DIR"} {
		if v, ok := os.LookupEnv(name); ok {
			r.composeEnv = append(r.composeEnv, name+"="+v)
		}
	}
	t.Cleanup(func() {
		if r.composeUp {
			if err := r.composeDown(); err != nil {
				t.Errorf("compose down: %v", err)
			}
		}
	})

	host := "127.0.0.1:" + strconv.Itoa(r.port)
	r.raw = newRawClient("https", host, "us-east-1", r.caPool)
	r.admin = &bucketAdmin{raw: r.raw, root: r.adminCreds}

	r.ev = newEvidence(r)
	t.Cleanup(func() { r.ev.finalize(t) })

	mirrorS3, err := s3.New(s3.Config{
		Endpoint:  "https://" + host,
		Region:    "us-east-1",
		Bucket:    r.bucket,
		Prefix:    r.prefix,
		PathStyle: true,
		Credentials: s3.CredentialsFunc(func() (s3.Credentials, error) {
			return s3.NewCredentials(r.mirrorCreds.access, []byte(r.mirrorCreds.secret), nil), nil
		}),
		RootCAs: r.caPool,
	})
	if err != nil {
		t.Fatalf("mirror s3 client: %v", err)
	}
	r.mirrorS3 = mirrorS3
	t.Cleanup(func() { _ = mirrorS3.Close() })
	readS3, err := s3.New(s3.Config{
		Endpoint:  "https://" + host,
		Region:    "us-east-1",
		Bucket:    r.bucket,
		Prefix:    r.prefix,
		PathStyle: true,
		Credentials: s3.CredentialsFunc(func() (s3.Credentials, error) {
			return s3.NewCredentials(r.readCreds.access, []byte(r.readCreds.secret), nil), nil
		}),
		RootCAs: r.caPool,
	})
	if err != nil {
		t.Fatalf("mirror-read s3 client: %v", err)
	}
	r.readS3 = readS3
	t.Cleanup(func() { _ = readS3.Close() })
	return r
}

// generateCerts creates a fresh test CA and a server certificate for the
// store with SANs silo, localhost, 127.0.0.1 and ::1. The CA private key is
// never written to disk.
func (r *runEnv) generateCerts() error {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mc mirror-e2e test CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("parse test CA")
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serverTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "silo"},
		DNSNames:     []string{"silo", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTmpl, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	clearServerKey, err := x509.MarshalECPrivateKey(serverKey)
	if err != nil {
		return err
	}
	defer clear(clearServerKey)
	serverKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: clearServerKey})
	defer clear(serverKeyPEM)
	serverCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})

	certsDir := filepath.Join(r.runDir, "certs")
	r.caCertPath = filepath.Join(certsDir, "ca.crt")
	if err := os.WriteFile(r.caCertPath, caPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(certsDir, "public.crt"), serverCertPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(certsDir, "private.key"), serverKeyPEM, 0o600); err != nil {
		return err
	}
	r.caPool = pool
	return nil
}

func (r *runEnv) sealMirrorSecrets() error {
	mirrorRecipient, err := secrets.GenerateIdentityFile(r.mirrorKeyPath)
	if err != nil {
		return err
	}
	readRecipient, err := secrets.GenerateIdentityFile(r.readKeyPath)
	if err != nil {
		return err
	}
	for _, path := range []string{r.mirrorKeyPath, r.readKeyPath} {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		r.secrets = append(r.secrets, strings.TrimSpace(string(data)))
		clear(data)
	}
	sealer := sopsage.Sealer{Dir: r.secretsDir, Recipients: []string{mirrorRecipient}}
	if err := sealer.Replace(secrets.Mirror, map[string][]byte{
		secrets.MirrorS3AccessKeyID:     []byte(r.mirrorCreds.access),
		secrets.MirrorS3SecretAccessKey: []byte(r.mirrorCreds.secret),
	}); err != nil {
		return err
	}
	sealer = sopsage.Sealer{Dir: r.secretsDir, Recipients: []string{readRecipient}}
	if err := sealer.Replace(secrets.MirrorRead, map[string][]byte{
		secrets.MirrorReadS3AccessKeyID:     []byte(r.readCreds.access),
		secrets.MirrorReadS3SecretAccessKey: []byte(r.readCreds.secret),
	}); err != nil {
		return err
	}
	return nil
}

func (r *runEnv) writeClickHouseConfig() error {
	url := fmt.Sprintf("https://silo:9000/%s/%s/v1/orgs/%s/segments/date=*/*.parquet", r.bucket, r.prefix, r.orgSHA)
	named := fmt.Sprintf(`<clickhouse>
  <named_collections>
    <mc_mirror_read>
      <url>%s</url>
      <access_key_id>%s</access_key_id>
      <secret_access_key>%s</secret_access_key>
    </mc_mirror_read>
  </named_collections>
</clickhouse>
`, url, r.readCreds.access, r.readCreds.secret)
	openssl := `<clickhouse>
  <openSSL>
    <client>
      <caConfig>/certs/ca.crt</caConfig>
      <loadDefaultCAFile>false</loadDefaultCAFile>
      <verificationMode>strict</verificationMode>
      <cacheSessions>true</cacheSessions>
      <disableProtocols>sslv2,sslv3,tlsv10,tlsv11</disableProtocols>
      <preferServerCiphers>true</preferServerCiphers>
    </client>
  </openSSL>
</clickhouse>
`
	memory := `<clickhouse>
  <max_server_memory_usage>805306368</max_server_memory_usage>
</clickhouse>
`
	files := map[string]string{
		"90-mc-named-collections.xml": named,
		"91-mc-openssl.xml":           openssl,
		"92-mc-memory.xml":            memory,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(r.configDir, name), []byte(content), 0o600); err != nil {
			return err
		}
		if err := os.Chmod(filepath.Join(r.configDir, name), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// chownContainerFiles adjusts mounted file ownership so the unprivileged
// container users can read their mode-0600 files after the host wrote them.
// The ClickHouse image is already pinned/pulled and only used as a one-shot
// chown helper; it is not a compose service.
func (r *runEnv) chownContainerFiles() error {
	certsDir := filepath.Join(r.runDir, "certs")
	args := []string{
		"run", "--rm",
		"--entrypoint", "/bin/sh",
		"-v", certsDir + ":/certs",
		"-v", r.configDir + ":/config",
		pinnedClickHouseImage,
		"-c",
		"chown 0:0 /certs/private.key && chmod 0600 /certs/private.key && chmod 0644 /certs/ca.crt /certs/public.crt && chown 101:101 /config/*.xml && chmod 0600 /config/*.xml",
	}
	cmd := exec.Command("docker", args...)
	cmd.Env = r.composeEnv
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("chown helper: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (r *runEnv) compose(args ...string) (string, error) {
	full := append([]string{"compose", "-f", r.composeFile, "--profile", "mirror-e2e", "-p", r.project}, args...)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", full...)
	cmd.Dir = r.root
	cmd.Env = r.composeEnv
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func (r *runEnv) mustCompose(args ...string) string {
	r.t.Helper()
	out, err := r.compose(args...)
	if err != nil {
		r.t.Fatalf("docker compose %s: %v\n%s", strings.Join(args, " "), err, boundedLog(out))
	}
	return out
}

func (r *runEnv) composeDown() error {
	if r.forwardStop != nil {
		r.forwardStop()
		r.forwardStop = nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	full := []string{"compose", "-f", r.composeFile, "--profile", "mirror-e2e", "-p", r.project, "down", "--volumes", "--remove-orphans"}
	cmd := exec.CommandContext(ctx, "docker", full...)
	cmd.Dir = r.root
	cmd.Env = r.composeEnv
	out, err := cmd.CombinedOutput()
	r.composeDownRan = true
	r.composeUp = false
	if err != nil {
		r.composeDownErr = fmt.Errorf("docker compose down: %v: %s", err, boundedLog(string(out)))
		return r.composeDownErr
	}
	r.composeDownErr = nil
	return nil
}

func (r *runEnv) composeDownOK() bool {
	return r.composeDownRan && r.composeDownErr == nil
}

func (r *runEnv) dockerOut(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Dir = r.root
	cmd.Env = r.composeEnv
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (r *runEnv) startCompose() {
	r.t.Helper()
	// Validate the compose file itself with both profiles before starting.
	out, err := r.compose("config", "--services")
	if err != nil {
		r.t.Fatalf("docker compose config --services: %v\n%s", err, boundedLog(out))
	}
	if strings.Contains(out, "mirror") {
		r.t.Fatalf("mirror-e2e profile unexpectedly includes mirror service: %s", boundedLog(out))
	}
	r.mustCompose("up", "-d")
	r.composeUp = true
	// Docker does not publish ports from an internal-only network, so the
	// e2e test opens an explicit loopback-only host forwarder to the store's
	// internal container address for host `mc mirror`/verify/doctor. No
	// container port is published to the host.
	id := r.containerID("object-store")
	info := r.dockerInspect(id)
	var containerIP string
	for _, raw := range info.NetworkSettings.Networks {
		var n struct {
			IPAddress string `json:"IPAddress"`
		}
		if err := json.Unmarshal(raw, &n); err == nil && n.IPAddress != "" {
			containerIP = n.IPAddress
		}
	}
	if containerIP == "" {
		r.t.Fatalf("object-store container has no internal IP address")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(r.port))
	if err != nil {
		r.t.Fatalf("listen loopback test edge: %v", err)
	}
	r.forwardAddr = ln.Addr().String()
	r.forwardStop = func() { _ = ln.Close() }
	r.t.Cleanup(r.forwardStop)
	if r.forwardAddr != "127.0.0.1:"+strconv.Itoa(r.port) {
		r.t.Fatalf("test edge bound to %q, want loopback 127.0.0.1:%d", r.forwardAddr, r.port)
	}
	target := net.JoinHostPort(containerIP, "9000")
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
				if err != nil {
					return
				}
				defer upstream.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(upstream, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, upstream); done <- struct{}{} }()
				<-done
			}(conn)
		}
	}()
}

func (r *runEnv) waitStoreReady() {
	r.t.Helper()
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: r.caPool},
		},
	}
	url := "https://127.0.0.1:" + strconv.Itoa(r.port) + "/minio/health/live"
	deadline := time.Now().Add(90 * time.Second)
	var last string
	for {
		resp, err := client.Get(url)
		if err == nil {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			last = fmt.Sprintf("status=%d body=%s", resp.StatusCode, strings.TrimSpace(string(data)))
		} else {
			last = err.Error()
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("object store not ready within 90s: %s\n%s", last, r.boundedComposeLogs())
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func (r *runEnv) waitClickHouseReady() {
	r.t.Helper()
	deadline := time.Now().Add(120 * time.Second)
	var last string
	for {
		out, err := r.compose("exec", "-T", "clickhouse", "clickhouse-client", "--query", "SELECT 1")
		if err == nil && strings.TrimSpace(out) == "1" {
			return
		}
		if err != nil {
			last = err.Error() + ": " + boundedLog(out)
		} else {
			last = "output=" + boundedLog(out)
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("clickhouse not ready within 120s: %s\n%s", last, r.boundedComposeLogs())
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (r *runEnv) clickhouseQuery(sql string) string {
	r.t.Helper()
	out, err := r.compose("exec", "-T", "clickhouse", "clickhouse-client", "--multiquery", "--query", sql)
	if err != nil {
		r.t.Fatalf("clickhouse query failed: %v\nsql: %.200s\n%s", err, sql, boundedLog(out))
	}
	return strings.TrimRight(out, "\n")
}

func (r *runEnv) boundedComposeLogs() string {
	out, _ := r.compose("logs", "--no-color", "--tail", "60")
	return boundedLog(out)
}

func boundedLog(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > 40 {
		lines = lines[len(lines)-40:]
	}
	out := strings.Join(lines, "\n")
	if len(out) > 6000 {
		out = out[len(out)-6000:]
	}
	return out
}

type dockerInspect struct {
	NetworkSettings struct {
		Networks map[string]json.RawMessage `json:"Networks"`
		Ports    map[string]json.RawMessage `json:"Ports"`
	} `json:"NetworkSettings"`
	HostConfig struct {
		PortBindings map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"PortBindings"`
	} `json:"HostConfig"`
	Config struct {
		Labels map[string]string `json:"Labels"`
		User   string            `json:"User"`
	} `json:"Config"`
}

type dockerNetwork struct {
	Name     string `json:"Name"`
	Internal bool   `json:"Internal"`
}

func (r *runEnv) dockerInspect(target string) dockerInspect {
	r.t.Helper()
	cmd := exec.Command("docker", "inspect", target)
	cmd.Env = r.composeEnv
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("docker inspect %s: %v: %s", target, err, boundedLog(string(out)))
	}
	var arr []dockerInspect
	if err := json.Unmarshal(out, &arr); err != nil || len(arr) != 1 {
		r.t.Fatalf("parse docker inspect %s: %v", target, err)
	}
	return arr[0]
}

func (r *runEnv) dockerNetworkInspect(name string) dockerNetwork {
	r.t.Helper()
	cmd := exec.Command("docker", "network", "inspect", name)
	cmd.Env = r.composeEnv
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("docker network inspect %s: %v: %s", name, err, boundedLog(string(out)))
	}
	var arr []dockerNetwork
	if err := json.Unmarshal(out, &arr); err != nil || len(arr) != 1 {
		r.t.Fatalf("parse docker network inspect %s: %v", name, err)
	}
	return arr[0]
}

func (r *runEnv) containerID(service string) string {
	r.t.Helper()
	out, err := r.compose("ps", "-q", service)
	if err != nil {
		r.t.Fatalf("compose ps %s: %v\n%s", service, err, boundedLog(out))
	}
	id := strings.TrimSpace(out)
	if id == "" || strings.Contains(id, "\n") {
		r.t.Fatalf("compose ps %s returned %q", service, out)
	}
	return id
}

func (r *runEnv) assertInternalNetworkAndPorts() {
	r.t.Helper()
	netName := r.project + "_mirror-e2e-internal"
	net := r.dockerNetworkInspect(netName)
	if !net.Internal {
		r.t.Fatalf("network %s is not Internal", netName)
	}
	storeID := r.containerID("object-store")
	chID := r.containerID("clickhouse")
	for _, tc := range []struct {
		service string
		id      string
	}{{"object-store", storeID}, {"clickhouse", chID}} {
		info := r.dockerInspect(tc.id)
		if len(info.NetworkSettings.Networks) != 1 {
			r.t.Fatalf("%s attached to %d networks, want only %s", tc.service, len(info.NetworkSettings.Networks), netName)
		}
		if _, ok := info.NetworkSettings.Networks[netName]; !ok {
			r.t.Fatalf("%s not attached to %s", tc.service, netName)
		}
		if info.Config.Labels["com.docker.compose.project"] != r.project {
			r.t.Fatalf("%s compose project label = %q, want %q", tc.service, info.Config.Labels["com.docker.compose.project"], r.project)
		}
	}
	for _, tc := range []struct {
		service string
		id      string
	}{{"object-store", storeID}, {"clickhouse", chID}} {
		info := r.dockerInspect(tc.id)
		for proto, binds := range info.HostConfig.PortBindings {
			if len(binds) > 0 {
				r.t.Fatalf("%s publishes port %s: %+v (internal-only services must publish none)", tc.service, proto, binds)
			}
		}
		if len(info.NetworkSettings.Ports) > 0 {
			r.t.Fatalf("%s has published ports: %+v", tc.service, info.NetworkSettings.Ports)
		}
	}
	if r.forwardAddr != "127.0.0.1:"+strconv.Itoa(r.port) {
		r.t.Fatalf("loopback test edge bound to %q, want 127.0.0.1:%d", r.forwardAddr, r.port)
	}
}

func (r *runEnv) inspectRepoDigests(ref string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{json .RepoDigests}}", ref)
	cmd.Env = r.composeEnv
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// assertImagePins ensures every pinned image, including the bucket-init mcli
// image that is not a compose service, is present on the host before checking
// its RepoDigests. On a fresh host/CI runner the local image cache is empty,
// so a missing image (or missing pinned digest) is pulled by exact tag@digest
// first; a non-matching pulled digest still fails the assertion.
func (r *runEnv) assertImagePins() {
	r.t.Helper()
	r.imagesPulled = map[string]bool{}
	for _, ref := range []string{pinnedSiloImage, pinnedMcliImage, pinnedClickHouseImage} {
		at := strings.LastIndex(ref, "@")
		digest := ref[at+1:]
		name := strings.SplitN(ref[:at], ":", 2)[0]
		want := name + "@" + digest
		out, err := r.inspectRepoDigests(ref)
		if err != nil || !strings.Contains(out, want) {
			r.t.Logf("mirror e2e: pulling pinned image %s (not cached or RepoDigests missing)", ref)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			pull := exec.CommandContext(ctx, "docker", "pull", ref)
			pull.Env = r.composeEnv
			pullOut, pullErr := pull.CombinedOutput()
			cancel()
			if pullErr != nil {
				r.t.Fatalf("docker pull %s: %v: %s (inspect err: %v %s)", ref, pullErr, boundedLog(string(pullOut)), err, out)
			}
			r.imagesPulled[ref] = true
			out, err = r.inspectRepoDigests(ref)
			if err != nil {
				r.t.Fatalf("image inspect %s after pull: %v: %s", ref, err, boundedLog(out))
			}
		}
		if !strings.Contains(out, want) {
			r.t.Fatalf("image %s RepoDigests %s missing %s", ref, out, want)
		}
	}
}

func (r *runEnv) execMC(env []string, args ...string) (int, string) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, mcBin, args...)
	cmd.Dir = r.root
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errorsAs(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			r.t.Fatalf("mc %s: %v\n%s", strings.Join(args, " "), err, boundedLog(string(out)))
		}
	}
	return code, string(out)
}

// errorsAs is a tiny indirection so this file does not need errors in every
// call site's imports.
func errorsAs(err error, target **exec.ExitError) bool {
	if e, ok := err.(*exec.ExitError); ok {
		*target = e
		return true
	}
	return false
}

func sha256HexOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
