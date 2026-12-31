//go:build e2e

package stack

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// gateChildEnv builds the allowlisted child environment used for the test's
// helper processes (mc init keys and mc serve): only non-secret parent
// variables plus the given settings entries.
func gateChildEnv(extra []string) []string {
	var env []string
	for _, name := range []string{"PATH", "HOME", "TMPDIR", "LANG", "XDG_RUNTIME_DIR", "XDG_CACHE_HOME"} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return append(env, extra...)
}

// tlsFront is an HTTPS front for a loopback HTTP app. It uses httptest's
// self-signed certificate, keeps the inbound Host, Origin, Cookie and
// Set-Cookie exactly as they are, adds no forwarding headers, and flushes
// every write at once so event streams arrive before a response ends.
type tlsFront struct {
	server *httptest.Server
	proxy  atomic.Pointer[httputil.ReverseProxy]
	once   sync.Once
}

func newTLSFront(t *testing.T) *tlsFront {
	t.Helper()
	f := &tlsFront{}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := f.proxy.Load()
		if p == nil {
			http.Error(w, "front has no upstream yet", http.StatusBadGateway)
			return
		}
		p.ServeHTTP(w, r)
	}))
	f.server.StartTLS()
	t.Cleanup(f.close)
	return f
}

func (f *tlsFront) setTarget(target *url.URL) {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			// Only the destination changes: Host, Origin, Cookie and every
			// other end-to-end header stay the browser's own.
			pr.Out.URL.Scheme = target.Scheme
			pr.Out.URL.Host = target.Host
			pr.Out.Host = pr.In.Host
		},
		FlushInterval: -1,
	}
	f.proxy.Store(proxy)
}

func (f *tlsFront) close() {
	f.once.Do(func() {
		f.server.CloseClientConnections()
		f.server.Close()
	})
}

func (f *tlsFront) port() int {
	addr, ok := f.server.Listener.Addr().(*net.TCPAddr)
	if !ok || addr.Port <= 0 {
		panic("tls front has no TCP port")
	}
	return addr.Port
}

func (f *tlsFront) origin() string {
	return fmt.Sprintf("https://localhost:%d", f.port())
}

// httpsGate is a real gate whose relying party is https://localhost:<port>.
// It runs mc dev with --roles worker,signer, creates the app secrets and
// bootstraps the gate the way a real install does with `mc init keys --origin
// https://...`, starts `mc serve` by hand on plain loopback HTTP, and puts the
// test's TLS front in front of it. It changes no product setting or cookie.
type httpsGate struct {
	stack *devstacktest.Stack
	sf    *devstack.StackFile
	front *tlsFront

	origin      string
	serveURL    string
	inviteURL   string
	appDSN      string
	webhook     string
	controlTok  string
	controlBase string

	serveCmd  *exec.Cmd
	serveDone chan error
	serveLog  *os.File

	stopOnce sync.Once
}

func startHTTPSGate(t *testing.T) *httpsGate {
	t.Helper()
	st := devstacktest.StartStack(t, devstacktest.Options{
		Bin:      mcBin,
		Root:     repoRootDir,
		AuditOrg: m2Org,
		Roles:    []string{"worker", "signer"},
	})
	g := &httpsGate{stack: st, sf: st.File()}
	g.front = newTLSFront(t)
	// Registered after the front and the stack so it runs first: serve and the
	// front stop before mc dev removes the stack directory.
	t.Cleanup(g.stop)

	if g.sf.App != nil {
		t.Fatal("HTTPS gate stack unexpectedly runs serve")
	}
	if g.sf.Signer == nil || g.sf.Signer.URL == "" {
		t.Fatal("HTTPS gate stack has no signer URL")
	}
	if g.sf.AppID == "" {
		t.Fatal("HTTPS gate stack has no dev App id")
	}
	const apiSuffix = "/api/v3/"
	if !strings.HasSuffix(g.sf.Ghfake.APIURL, apiSuffix) {
		t.Fatalf("HTTPS gate ghfake API URL is not %s-shaped", apiSuffix)
	}
	g.controlBase = strings.TrimSuffix(g.sf.Ghfake.APIURL, apiSuffix) + "/_ghfake/v1"
	controlBytes, err := os.ReadFile(filepath.Join(g.sf.StackDir, "ghfake", "control.token"))
	if err != nil {
		t.Fatalf("read ghfake control token: %v", err)
	}
	g.controlTok = strings.TrimSpace(string(controlBytes))
	if g.controlTok == "" {
		t.Fatal("HTTPS gate ghfake control token is empty")
	}
	st.AddRedactSecret(g.controlTok)
	g.origin = g.front.origin()

	if err := g.createAppSecrets(); err != nil {
		t.Fatalf("HTTPS gate app secrets: %v", err)
	}
	if err := g.bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := g.startServe(); err != nil {
		t.Fatal(err)
	}
	if err := g.configureWebhook(); err != nil {
		t.Fatalf("HTTPS gate webhook: %v", err)
	}
	return g
}

func (g *httpsGate) addSecret(value string) {
	if value != "" {
		g.stack.AddRedactSecret(value)
	}
}

func (g *httpsGate) ghfakeCall(method, path string, body any, want int, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, g.controlBase+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.controlTok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read %s %s: %w", method, path, err)
	}
	if resp.StatusCode != want {
		return fmt.Errorf("%s %s status %d, want %d", method, path, resp.StatusCode, want)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode %s %s: %w", method, path, err)
		}
	}
	return nil
}

func (g *httpsGate) createAppSecrets() error {
	secretsDir := filepath.Join(g.sf.StackDir, "secrets")
	keyPath := filepath.Join(g.sf.StackDir, "keys", "app.agekey")
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	recipient, err := secrets.GenerateIdentityFile(keyPath)
	if err != nil {
		return fmt.Errorf("create app age identity: %w", err)
	}

	var oauth struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := g.ghfakeCall(http.MethodPut, "/apps/"+g.sf.AppID+"/oauth", map[string]any{
		"callback_urls": []string{g.origin + "/enroll/github/callback"},
	}, http.StatusOK, &oauth); err != nil {
		return err
	}
	if oauth.ClientID == "" || oauth.ClientSecret == "" {
		return errors.New("ghfake OAuth configuration returned no client credentials")
	}
	g.addSecret(oauth.ClientSecret)
	clientSecret := []byte(oauth.ClientSecret)
	defer clear(clientSecret)

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Errorf("generate webhook secret: %w", err)
	}
	g.webhook = hex.EncodeToString(raw)
	clear(raw)
	g.addSecret(g.webhook)

	sealer := sopsage.Sealer{Dir: secretsDir, Recipients: []string{recipient}}
	if err := sealer.Replace(secrets.App, map[string][]byte{
		secrets.GitHubWebhookSecret:     []byte(g.webhook),
		secrets.GitHubOAuthClientID:     []byte(oauth.ClientID),
		secrets.GitHubOAuthClientSecret: clientSecret,
	}); err != nil {
		return fmt.Errorf("seal app secrets: %w", err)
	}
	return nil
}

var setupCodeLine = regexp.MustCompile(`(?m)(setup code: )\S+`)

func redactSetupCode(s string) string {
	return setupCodeLine.ReplaceAllString(s, "${1}[REDACTED]")
}

func (g *httpsGate) bootstrap() error {
	appDSN, err := store.DSNAs(g.sf.DatabaseURL, store.RoleApp)
	if err != nil {
		return fmt.Errorf("derive mc_app DSN: %w", err)
	}
	g.appDSN = appDSN
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, mcBin, "init", "keys",
		"--org", m2Org,
		"--github-login", "alice",
		"--rp-id", "localhost",
		"--origin", g.origin,
		"--dsn", appDSN,
	)
	cmd.Dir = repoRootDir
	cmd.Env = gateChildEnv(nil)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	// Register any setup link or code for redaction before anything can report.
	inviteURL := strings.TrimSpace(stdout.String())
	if inviteURL != "" {
		g.addSecret(inviteURL)
		if parsed, perr := url.Parse(inviteURL); perr == nil {
			if code, ok := strings.CutPrefix(parsed.Fragment, "code="); ok && code != "" {
				g.addSecret(code)
				g.addSecret(strings.ReplaceAll(code, "-", ""))
			}
		}
	}
	if ctx.Err() != nil {
		return fmt.Errorf("mc init keys timed out: %v", ctx.Err())
	}
	if runErr != nil {
		return fmt.Errorf("mc init keys: %v: %s", runErr, redactSetupCode(tailString(stderr.String(), 512)))
	}
	parsed, err := url.Parse(inviteURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() != "localhost" ||
		parsed.Port() != strconv.Itoa(g.front.port()) || parsed.Path != "/create-organization" ||
		!strings.HasPrefix(parsed.Fragment, "code=") {
		return fmt.Errorf("mc init keys returned an unexpected setup link for %s", g.origin)
	}
	code := strings.TrimPrefix(parsed.Fragment, "code=")
	if len(strings.ReplaceAll(code, "-", "")) != 20 {
		return fmt.Errorf("mc init keys setup code has the wrong length")
	}
	g.inviteURL = inviteURL
	return nil
}

func (g *httpsGate) startServe() error {
	logsDir := filepath.Join(g.sf.StackDir, "logs")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		return fmt.Errorf("create logs directory: %w", err)
	}
	logFile, err := os.OpenFile(filepath.Join(logsDir, "serve.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open serve log: %w", err)
	}
	g.serveLog = logFile
	s := settings.Settings{
		DatabaseURL:     g.appDSN,
		ListenAddr:      "127.0.0.1:0",
		GitHubAPIURL:    g.sf.Ghfake.APIURL,
		GitHubWebURL:    strings.TrimSuffix(g.sf.Ghfake.APIURL, "/api/v3/"),
		GitHubAppID:     g.sf.AppID,
		SignerURL:       g.sf.Signer.URL,
		SecretsDir:      filepath.Join(g.sf.StackDir, "secrets"),
		AgeIdentityFile: filepath.Join(g.sf.StackDir, "keys", "app.agekey"),
		MDS3Metadata:    os.Getenv(settings.EnvMDS3Metadata),
	}
	cmd := exec.Command(mcBin, "serve")
	cmd.Dir = repoRootDir
	cmd.Env = gateChildEnv(s.Environ())
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("mc serve stdout: %w", err)
	}
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start mc serve: %w", err)
	}
	g.serveCmd = cmd
	done := make(chan error, 1)
	g.serveDone = done
	go func() { done <- cmd.Wait() }()

	readyCh := make(chan string, 1)
	readErr := make(chan error, 1)
	reader := bufio.NewReader(stdout)
	go func() {
		line, err := reader.ReadString('\n')
		if err != nil {
			readErr <- err
			return
		}
		readyCh <- line
		_, _ = io.Copy(io.Discard, reader)
	}()
	select {
	case line := <-readyCh:
		var ready struct {
			Event string `json:"event"`
			URL   string `json:"url"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &ready); err != nil || ready.Event != "ready" || ready.URL == "" {
			return errors.New("mc serve printed an unexpected ready line")
		}
		target, err := url.Parse(ready.URL)
		if err != nil || target.Scheme != "http" || target.Hostname() != "127.0.0.1" || target.Port() == "" || target.Path != "" {
			return errors.New("mc serve ready URL is not plain loopback HTTP")
		}
		g.serveURL = strings.TrimRight(ready.URL, "/")
		g.front.setTarget(target)
		return nil
	case err := <-readErr:
		return fmt.Errorf("mc serve exited before ready: %v", err)
	case <-time.After(60 * time.Second):
		return errors.New("timed out waiting for mc serve ready line")
	}
}

func (g *httpsGate) configureWebhook() error {
	body := map[string]string{
		"url":    g.serveURL + "/webhooks/github",
		"secret": g.webhook,
	}
	return g.ghfakeCall(http.MethodPatch, "/apps/"+g.sf.AppID+"/hook-config", body, http.StatusOK, nil)
}

func (g *httpsGate) stop() {
	g.stopOnce.Do(func() {
		if g.serveCmd != nil && g.serveCmd.Process != nil {
			_ = g.serveCmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-g.serveDone:
			case <-time.After(10 * time.Second):
				_ = g.serveCmd.Process.Kill()
				select {
				case <-g.serveDone:
				case <-time.After(5 * time.Second):
				}
			}
		}
		if g.serveLog != nil {
			_ = g.serveLog.Close()
			g.serveLog = nil
		}
		if g.front != nil {
			g.front.close()
		}
		g.inviteURL = ""
		g.webhook = ""
	})
}

// TestS_361_3_HTTPSFrontChangesNothing checks the HTTPS front against a
// loopback upstream: Host, Origin, Cookie and Set-Cookie pass through
// unchanged, no forwarding header is added, and the first event arrives before
// the response ends. It runs in the browser-free suite.
func TestS_361_3_HTTPSFrontChangesNothing(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseUpstream := func() { releaseOnce.Do(func() { close(release) }) }

	var mu sync.Mutex
	var gotHost, gotURI string
	var gotHeader http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotHost = r.Host
		gotURI = r.URL.RequestURI()
		gotHeader = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Add("Set-Cookie", "a=1; Path=/; Secure; HttpOnly")
		w.Header().Add("Set-Cookie", "__Host-mc_session=s3cr3t; Path=/; Secure; HttpOnly; SameSite=Lax")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = fmt.Fprint(w, "data: second\n\n")
		w.(http.Flusher).Flush()
	}))
	defer upstream.Close()
	defer releaseUpstream()

	front := newTLSFront(t)
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	front.setTarget(target)

	req, err := http.NewRequest(http.MethodPost,
		fmt.Sprintf("https://127.0.0.1:%d/v1/events?after=7", front.port()),
		strings.NewReader(`{"x":1}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "localhost:4443"
	req.Header.Set("Origin", "https://localhost:4443")
	req.Header.Set("Cookie", "__Host-mc_session=abc; other=z")
	req.Header.Set("Content-Type", "application/json")
	resp, err := front.server.Client().Do(req)
	if err != nil {
		t.Fatalf("request through HTTPS front: %v", err)
	}
	defer resp.Body.Close()

	reader := bufio.NewReader(resp.Body)
	first, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read first event: %v", err)
	}
	if first != "data: first\n" {
		t.Fatalf("first event = %q, want %q", first, "data: first\n")
	}
	// The response has not ended yet: the upstream is still waiting on release.
	releaseUpstream()
	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read rest: %v", err)
	}
	if string(rest) != "\ndata: second\n\n" {
		t.Errorf("rest after first line = %q, want %q", rest, "\ndata: second\n\n")
	}

	cookies := resp.Header.Values("Set-Cookie")
	wantCookies := []string{
		"a=1; Path=/; Secure; HttpOnly",
		"__Host-mc_session=s3cr3t; Path=/; Secure; HttpOnly; SameSite=Lax",
	}
	if len(cookies) != len(wantCookies) {
		t.Errorf("Set-Cookie = %q, want %q", cookies, wantCookies)
	} else {
		for i := range wantCookies {
			if cookies[i] != wantCookies[i] {
				t.Errorf("Set-Cookie[%d] = %q, want %q", i, cookies[i], wantCookies[i])
			}
		}
	}

	mu.Lock()
	host, uri, header := gotHost, gotURI, gotHeader.Clone()
	mu.Unlock()
	if host != "localhost:4443" {
		t.Errorf("upstream Host = %q, want localhost:4443", host)
	}
	if uri != "/v1/events?after=7" {
		t.Errorf("upstream request URI = %q, want /v1/events?after=7", uri)
	}
	if got := header.Get("Origin"); got != "https://localhost:4443" {
		t.Errorf("upstream Origin = %q, want https://localhost:4443", got)
	}
	if got := header.Get("Cookie"); got != "__Host-mc_session=abc; other=z" {
		t.Errorf("upstream Cookie = %q, want the browser's cookie header unchanged", got)
	}
	for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if got := header.Get(name); got != "" {
			t.Errorf("upstream received an added %s header %q", name, got)
		}
	}
}
