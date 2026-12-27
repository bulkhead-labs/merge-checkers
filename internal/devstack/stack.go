package devstack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/pgcluster"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// ProvisionRequest is passed to the injected Provision hooks after ghfake is
// ready and before the signer role starts.
type ProvisionRequest struct {
	StackDir     string
	GhfakeAPIURL string
	ControlToken string
	AppID        string
	// AppPort is the pre-allocated loopback port serve will listen on when the
	// serve role runs, so the serve hook knows the localhost origin.
	AppPort int
	// ModelURL is the loopback URL of the dev fake model when the worker role
	// runs. The worker secrets hook seals its host:port as the model key host
	// binding.
	ModelURL string
}

// AfterServeRequest is passed to the injected AfterServe hook once serve is
// ready.
type AfterServeRequest struct {
	StackDir     string
	GhfakeAPIURL string
	ControlToken string
	AppID        string
	AppURL       string
}

// BootstrapRequest is passed to the injected Bootstrap hook once the database
// and ghfake are ready. It calls the same internal/enroll bootstrap function
// as mc init keys with the localhost origin.
type BootstrapRequest struct {
	StackDir     string
	DatabaseURL  string // mc_app DSN
	GhfakeAPIURL string
	ControlToken string
	AppID        string
	AppPort      int
	Origin       string
}

// BootstrapResult is the one-time setup code and link returned by the
// Bootstrap hook. Both are printed once on the ready line, held in memory
// only, and never written to stack.json or logs.
type BootstrapResult struct {
	InviteURL string
	SetupCode string
}

// ProvisionFunc ensures the stack's dev signer key exists (sealed through the
// SOPS age key-file path), registers the App public key with ghfake on first
// start, and returns the non-secret dev App id. devstack never imports SOPS;
// cmd/mc supplies the hook.
type ProvisionFunc func(ctx context.Context, req ProvisionRequest) (appID string, err error)

// Config configures one stack run.
type Config struct {
	Root string
	Name string
	// Roles is any subset of serve, worker and signer. Empty runs Postgres
	// and ghfake only.
	Roles []string
	// Provision is required when Roles includes signer.
	Provision ProvisionFunc
	// ProvisionServe, when set and Roles includes serve, seals a fresh app
	// webhook secret before serve starts.
	ProvisionServe func(ctx context.Context, req ProvisionRequest) error
	// ProvisionWorker, when set and Roles includes worker, seals a fresh
	// worker model key and age identity before the worker starts.
	ProvisionWorker func(ctx context.Context, req ProvisionRequest) error
	// ModelScript, when set, is passed to the fake model child as --script.
	ModelScript string
	// AfterServe, when set and Roles includes serve, runs after serve is ready
	// (mc dev points ghfake's App hook at serve here).
	AfterServe func(ctx context.Context, req AfterServeRequest) error
	// Bootstrap, when set and Roles includes serve, provisions the keys stage
	// through the shared bootstrap function and returns the one-time setup
	// code and invite URL (both empty on a fully initialized stack). They are
	// printed once on the ready line and never written to stack.json or logs.
	Bootstrap func(ctx context.Context, req BootstrapRequest) (BootstrapResult, error)
	// OnReady, when set, runs after stack.json is written and the ready line is
	// printed. It may run for the life of the stack (mc demo runs its
	// walkthrough here); its context is canceled when the stack is stopping.
	// Returning an error shuts the stack down and returns that error unless it
	// is context.Canceled/DeadlineExceeded after ctx was canceled.
	OnReady func(ctx context.Context, sf *StackFile) error
	// Executable is the mc binary used for ghfake and roles. It defaults to
	// the current executable.
	Executable string
	// RoleExecutable overrides Executable for role children (tests use a fake
	// role binary).
	RoleExecutable string
	// RoleArgs appends test-only arguments after <role> for a role child.
	RoleArgs map[string][]string
	// StopGrace overrides the SIGTERM-to-SIGKILL grace period for children.
	StopGrace time.Duration
}

var stackNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// validateName checks a stack name. Names starting with "test-" are refused
// because pgtest sweeps dead .mc/test-* directories.
func validateName(name string) error {
	if !stackNamePattern.MatchString(name) {
		return fmt.Errorf("invalid stack name %q: must match ^[a-z][a-z0-9-]{0,31}$", name)
	}
	if strings.HasPrefix(name, "test-") {
		return fmt.Errorf("invalid stack name %q: names may not start with test-", name)
	}
	return nil
}

// StackDir returns <root>/.mc/<name> after validating name and root.
func StackDir(root, name string) (string, error) {
	if err := validateName(name); err != nil {
		return "", err
	}
	if root == "" {
		return "", errors.New("devstack: root directory is required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve root: %w", err)
	}
	return filepath.Join(filepath.Clean(abs), ".mc", name), nil
}

var roleOrder = []string{"signer", "worker", "serve"}

func canonicalRoles(roles []string) ([]string, error) {
	seen := map[string]bool{}
	for _, role := range roles {
		switch role {
		case "serve", "worker", "signer":
			seen[role] = true
		default:
			return nil, fmt.Errorf("unknown role %q (known roles: serve, worker, signer)", role)
		}
	}
	out := make([]string, 0, len(seen))
	for _, role := range roleOrder {
		if seen[role] {
			out = append(out, role)
		}
	}
	return out, nil
}

func hasRole(roles []string, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

// Run starts one stack in the foreground, prints one ready line when all
// children are ready, waits until ctx is canceled or a child exits, and then
// stops everything in reverse order. It returns nil on a clean stop.
func Run(ctx context.Context, cfg Config, stdout, stderr io.Writer) (err error) {
	if !platformSupported() {
		return errors.New("mc dev: Linux only for now")
	}
	if err := validateName(cfg.Name); err != nil {
		return err
	}
	roles, err := canonicalRoles(cfg.Roles)
	if err != nil {
		return err
	}
	stackDir, err := StackDir(cfg.Root, cfg.Name)
	if err != nil {
		return err
	}
	exe := cfg.Executable
	if exe == "" {
		exe, err = os.Executable()
		if err != nil {
			return fmt.Errorf("resolve mc executable: %w", err)
		}
	}
	if abs, absErr := filepath.Abs(exe); absErr == nil {
		exe = abs
	}
	roleExe := exe
	if cfg.RoleExecutable != "" {
		roleExe = cfg.RoleExecutable
		if abs, absErr := filepath.Abs(roleExe); absErr == nil {
			roleExe = abs
		}
	}
	grace := cfg.StopGrace
	if grace <= 0 {
		grace = defaultStopGrace
	}

	if err := prepareStackDir(cfg.Root, stackDir); err != nil {
		return err
	}
	lockPath := filepath.Join(stackDir, stackLockName)
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open stack lock: %w", err)
	}
	defer lockFile.Close()
	if err := platformLock(lockFile); err != nil {
		if isLockBusy(err) {
			pid := 0
			if rec, rerr := readProcessRecord(filepath.Join(stackDir, supervisorPIDName)); rerr == nil {
				pid = rec.PID
			}
			if pid > 0 {
				return fmt.Errorf("stack %s is already running (pid %d)", cfg.Name, pid)
			}
			return fmt.Errorf("stack %s is already running", cfg.Name)
		}
		return fmt.Errorf("lock stack: %w", err)
	}
	defer func() { _ = platformUnlock(lockFile) }()

	supRec, err := currentProcessRecord(os.Getpid(), "", os.Args)
	if err != nil {
		return fmt.Errorf("inspect supervisor process: %w", err)
	}
	if err := writeProcessRecord(filepath.Join(stackDir, supervisorPIDName), supRec); err != nil {
		return fmt.Errorf("write supervisor pidfile: %w", err)
	}
	_ = os.Remove(StackFilePath(stackDir))
	if err := reclaimStack(stackDir, grace); err != nil {
		return err
	}

	parentEnv := os.Environ()
	base := baseEnv(parentEnv)
	for _, dir := range []string{logsDir(stackDir), ghfakeDirName} {
		path := filepath.Join(stackDir, dir)
		if err := os.MkdirAll(path, 0o700); err != nil {
			return fmt.Errorf("create %s directory: %w", path, err)
		}
	}

	var cluster *pgcluster.Cluster
	var started []*child
	stopped := false
	shutdown := func() error {
		if stopped {
			return nil
		}
		stopped = true
		var errs []error
		for i := len(started) - 1; i >= 0; i-- {
			if serr := stopChild(started[i], grace); serr != nil {
				errs = append(errs, fmt.Errorf("stop %s: %w", started[i].name, serr))
			}
		}
		if cluster != nil {
			stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if serr := cluster.Stop(stopCtx); serr != nil {
				errs = append(errs, fmt.Errorf("stop postgres: %w", serr))
			}
			cancel()
		}
		if cerr := cleanupTemporary(stackDir); cerr != nil {
			errs = append(errs, cerr)
		}
		return errors.Join(errs...)
	}
	defer func() {
		if !stopped {
			if serr := shutdown(); serr != nil {
				if err == nil {
					err = serr
				} else {
					err = errors.Join(err, serr)
				}
			}
		}
	}()

	pgCtx, cancelPG := context.WithTimeout(ctx, postgresTimeout)
	cluster, err = pgcluster.Start(pgCtx, pgcluster.Config{
		StateDir: stackDir,
		Env:      base,
		Bootstrap: func(ctx context.Context, conn *pgx.Conn) error {
			_, err := conn.Exec(ctx, "CREATE DATABASE mc")
			return err
		},
	})
	cancelPG()
	if err != nil {
		return fmt.Errorf("start postgres: %w", err)
	}
	databaseURL := cluster.DSN("mc")
	postgresDSN := cluster.DSN("postgres")
	if err := prepareDevDatabase(ctx, databaseURL); err != nil {
		return err
	}
	appDatabaseURL, err := store.DSNAs(databaseURL, store.RoleApp)
	if err != nil {
		return err
	}
	signerDatabaseURL, err := store.DSNAs(databaseURL, store.RoleSigner)
	if err != nil {
		return err
	}
	workerDatabaseURL, err := store.DSNAs(databaseURL, store.RoleWorker)
	if err != nil {
		return err
	}

	alloc := newPortAllocator(stackDir)

	// ghfake: loopback listener, state under <stack>/ghfake, fresh control
	// token on stdin.
	ghPort, err := alloc.alloc("ghfake")
	if err != nil {
		return err
	}
	tokenBytes, err := generateControlToken()
	if err != nil {
		return err
	}
	token := string(tokenBytes)
	ghSpec := childSpec{
		name:      "ghfake",
		service:   "ghfake",
		exe:       exe,
		needsPort: true,
		port:      ghPort,
		argsForPort: func(port int) []string {
			return []string{"dev", "ghfake", "--addr", fmt.Sprintf("127.0.0.1:%d", port), "--state-dir", filepath.Join(stackDir, ghfakeDirName)}
		},
		envForPort: func(int) []string { return base },
		env:        base,
		stdin:      append([]byte(nil), tokenBytes...),
		timeout:    defaultStartTimeout,
		ghfake:     true,
	}
	clear(tokenBytes)
	gh, err := startChild(ctx, stackDir, ghSpec, alloc, grace)
	if err != nil {
		token = ""
		return err
	}
	started = append(started, gh)
	if err := writeFileAtomic(filepath.Join(stackDir, ghfakeDirName, "control.token"), []byte(token+"\n"), 0o600); err != nil {
		token = ""
		return fmt.Errorf("write ghfake control token file: %w", err)
	}

	var modelInfo *ServiceInfo
	if hasRole(roles, "worker") {
		modelPort, perr := alloc.alloc("model")
		if perr != nil {
			token = ""
			return perr
		}
		modelSpec := childSpec{
			name:      "model",
			service:   "model",
			exe:       exe,
			needsPort: true,
			port:      modelPort,
			argsForPort: func(port int) []string {
				args := []string{"dev", "model", "--addr", fmt.Sprintf("127.0.0.1:%d", port)}
				if cfg.ModelScript != "" {
					args = append(args, "--script", cfg.ModelScript)
				}
				return args
			},
			envForPort: func(int) []string { return base },
			env:        base,
			timeout:    defaultStartTimeout,
			listen:     true,
		}
		mc, merr := startChild(ctx, stackDir, modelSpec, alloc, grace)
		if merr != nil {
			token = ""
			return merr
		}
		started = append(started, mc)
		modelInfo = &ServiceInfo{URL: mc.ready.URL}
	}
	modelURL := ""
	if modelInfo != nil {
		modelURL = modelInfo.URL
	}

	var appID string
	if hasRole(roles, "signer") {
		if cfg.Provision == nil {
			token = ""
			return errors.New("signer key provisioning is not configured")
		}
		appID, err = cfg.Provision(ctx, ProvisionRequest{
			StackDir:     stackDir,
			GhfakeAPIURL: gh.ready.APIURL,
			ControlToken: token,
			ModelURL:     modelURL,
		})
		if err != nil {
			token = ""
			return fmt.Errorf("provision signer key: %w", err)
		}
	}
	appPort := 0
	if hasRole(roles, "serve") {
		appPort, err = alloc.alloc("app")
		if err != nil {
			token = ""
			return err
		}
	}
	if hasRole(roles, "worker") && cfg.ProvisionWorker != nil {
		if err := cfg.ProvisionWorker(ctx, ProvisionRequest{
			StackDir:     stackDir,
			GhfakeAPIURL: gh.ready.APIURL,
			ControlToken: token,
			AppID:        appID,
			ModelURL:     modelURL,
		}); err != nil {
			token = ""
			return fmt.Errorf("provision worker secrets: %w", err)
		}
	}

	if hasRole(roles, "serve") && cfg.ProvisionServe != nil {
		if err := cfg.ProvisionServe(ctx, ProvisionRequest{
			StackDir:     stackDir,
			GhfakeAPIURL: gh.ready.APIURL,
			ControlToken: token,
			AppID:        appID,
			AppPort:      appPort,
			ModelURL:     modelURL,
		}); err != nil {
			token = ""
			return fmt.Errorf("provision serve secrets: %w", err)
		}
	}

	var appInfo, signerInfo *ServiceInfo
	signerURL := ""
	var appURL string
	for _, role := range roles {
		s := settings.Settings{GitHubAPIURL: gh.ready.APIURL}
		switch role {
		case "signer":
			s.DatabaseURL = signerDatabaseURL
			s.SecretsDir = filepath.Join(stackDir, secretsDirName)
			s.AgeIdentityFile = filepath.Join(stackDir, keysDirName, "signer.agekey")
			s.GitHubAppID = appID
		case "worker":
			s.DatabaseURL = workerDatabaseURL
			s.SecretsDir = filepath.Join(stackDir, secretsDirName)
			s.AgeIdentityFile = filepath.Join(stackDir, keysDirName, "worker.agekey")
		default:
			s.DatabaseURL = appDatabaseURL
		}
		if role == "serve" {
			s.SecretsDir = filepath.Join(stackDir, secretsDirName)
			s.AgeIdentityFile = filepath.Join(stackDir, keysDirName, "app.agekey")
			s.GitHubWebURL = strings.TrimSuffix(gh.ready.APIURL, "/api/v3/")
			s.MDS3Metadata = os.Getenv(settings.EnvMDS3Metadata)
			// serve runs the doctor API and needs the App id (non-secret) to
			// pin the required check; worker never gets it.
			s.GitHubAppID = appID
			s.ListenAddr = fmt.Sprintf("127.0.0.1:%d", appPort)
		}
		s.SignerURL = signerURL
		needsPort := role == "serve" || role == "signer"
		service := role
		if role == "serve" {
			service = "app"
		}
		port := 0
		if needsPort {
			if role == "serve" {
				port = appPort
			} else {
				port, err = alloc.alloc(service)
				if err != nil {
					token = ""
					return err
				}
			}
			s.ListenAddr = fmt.Sprintf("127.0.0.1:%d", port)
		}
		args := []string{role}
		if cfg.RoleArgs != nil {
			args = append(args, cfg.RoleArgs[role]...)
		}
		roleSettings := s
		spec := childSpec{
			name:      role,
			service:   service,
			exe:       roleExe,
			args:      args,
			env:       roleEnv(parentEnv, role, s),
			needsPort: needsPort,
			port:      port,
			timeout:   defaultStartTimeout,
			listen:    needsPort,
		}
		if needsPort {
			spec.argsForPort = func(int) []string { return append([]string(nil), args...) }
			spec.envForPort = func(p int) []string {
				rs := roleSettings
				rs.ListenAddr = fmt.Sprintf("127.0.0.1:%d", p)
				return roleEnv(parentEnv, role, rs)
			}
		}
		c, err := startChild(ctx, stackDir, spec, alloc, grace)
		if err != nil {
			token = ""
			return err
		}
		started = append(started, c)
		switch role {
		case "signer":
			signerURL = c.ready.URL
			signerInfo = &ServiceInfo{URL: c.ready.URL}
		case "serve":
			appURL = c.ready.URL
			appInfo = &ServiceInfo{URL: c.ready.URL}
		}
	}
	if hasRole(roles, "serve") && cfg.AfterServe != nil {
		if err := cfg.AfterServe(ctx, AfterServeRequest{
			StackDir:     stackDir,
			GhfakeAPIURL: gh.ready.APIURL,
			ControlToken: token,
			AppID:        appID,
			AppURL:       appURL,
		}); err != nil {
			token = ""
			return fmt.Errorf("after serve ready: %w", err)
		}
	}
	var bootstrapRes BootstrapResult
	if hasRole(roles, "serve") && cfg.Bootstrap != nil {
		bootstrapRes, err = cfg.Bootstrap(ctx, BootstrapRequest{
			StackDir:     stackDir,
			DatabaseURL:  appDatabaseURL,
			GhfakeAPIURL: gh.ready.APIURL,
			ControlToken: token,
			AppID:        appID,
			AppPort:      appPort,
			Origin:       "http://localhost:" + strconv.Itoa(appPort),
		})
		if err != nil {
			token = ""
			return fmt.Errorf("bootstrap enrollment: %w", err)
		}
	}
	token = ""

	sf := &StackFile{
		Version:     StackFileVersion,
		Name:        cfg.Name,
		StackDir:    stackDir,
		Roles:       append([]string{}, roles...),
		DatabaseURL: databaseURL,
		PostgresDSN: postgresDSN,
		Ghfake: GhfakeInfo{
			APIURL: gh.ready.APIURL,
			GitURL: gh.ready.GitURL,
		},
		App:    appInfo,
		Signer: signerInfo,
		Model:  modelInfo,
		AppID:  appID,
	}
	if err := writeStack(stackDir, sf); err != nil {
		return fmt.Errorf("write stack.json: %w", err)
	}

	events := make(chan childExit, len(started)+2)
	for _, c := range started {
		c := c
		go func() {
			events <- <-c.exitCh
		}()
	}
	go func() {
		<-cluster.Done()
		events <- childExit{name: "postgres", code: 1, postgres: true}
	}()

	readyMsg, err := json.Marshal(struct {
		Event     string `json:"event"`
		Stack     string `json:"stack"`
		InviteURL string `json:"invite_url,omitempty"`
		SetupCode string `json:"setup_code,omitempty"`
	}{Event: "ready", Stack: StackFilePath(stackDir), InviteURL: bootstrapRes.InviteURL, SetupCode: bootstrapRes.SetupCode})
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(stdout, string(readyMsg)); err != nil {
		return fmt.Errorf("write ready line: %w", err)
	}

	if cfg.OnReady == nil {
		select {
		case <-ctx.Done():
			if serr := shutdown(); serr != nil {
				return serr
			}
			return nil
		case ex := <-events:
			serr := shutdown()
			msg := fmt.Errorf("%s exited after ready", ex.name)
			if serr != nil {
				return errors.Join(msg, serr)
			}
			return msg
		}
	}

	onReadyCtx, cancelOnReady := context.WithCancel(ctx)
	defer cancelOnReady()
	onReadyCh := make(chan error, 1)
	go func() {
		onReadyCh <- cfg.OnReady(onReadyCtx, sf)
	}()

	select {
	case err := <-onReadyCh:
		cancelOnReady()
		serr := shutdown()
		if err != nil {
			if serr != nil {
				return errors.Join(err, serr)
			}
			return err
		}
		return serr
	case <-ctx.Done():
		cancelOnReady()
		var onErr error
		select {
		case onErr = <-onReadyCh:
		case <-time.After(15 * time.Second):
		}
		serr := shutdown()
		if onErr != nil && !errors.Is(onErr, context.Canceled) && !errors.Is(onErr, context.DeadlineExceeded) {
			if serr != nil {
				return errors.Join(onErr, serr)
			}
			return onErr
		}
		if serr != nil {
			return serr
		}
		return nil
	case ex := <-events:
		cancelOnReady()
		select {
		case <-onReadyCh:
		case <-time.After(5 * time.Second):
		}
		serr := shutdown()
		msg := fmt.Errorf("%s exited after ready", ex.name)
		if serr != nil {
			return errors.Join(msg, serr)
		}
		return msg
	}
}

func prepareDevDatabase(ctx context.Context, adminDSN string) error {
	dbCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := pgx.Connect(dbCtx, adminDSN)
	if err != nil {
		return fmt.Errorf("connect dev database: %w", err)
	}
	if err := store.EnsureRoles(dbCtx, conn); err != nil {
		_ = conn.Close(context.Background())
		return err
	}
	if err := conn.Close(context.Background()); err != nil {
		return fmt.Errorf("close dev admin connection: %w", err)
	}
	if err := store.PrepareDatabase(dbCtx, adminDSN); err != nil {
		return err
	}
	ownerDSN, err := store.DSNAs(adminDSN, store.RoleOwner)
	if err != nil {
		return err
	}
	if err := store.Migrate(dbCtx, ownerDSN); err != nil {
		return fmt.Errorf("migrate dev database as %s: %w", store.RoleOwner, err)
	}
	return nil
}

func prepareStackDir(root, stackDir string) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return fmt.Errorf("resolve root: %w", err)
	}
	absRoot = filepath.Clean(absRoot)
	mcDir := filepath.Join(absRoot, ".mc")
	if info, err := os.Lstat(mcDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("%s is not a directory", mcDir)
		}
	} else if os.IsNotExist(err) {
		if err := os.Mkdir(mcDir, 0o700); err != nil {
			return fmt.Errorf("create .mc directory: %w", err)
		}
	} else {
		return fmt.Errorf("inspect .mc directory: %w", err)
	}
	if info, err := os.Lstat(stackDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("stack directory %s is not a directory", stackDir)
		}
	} else if os.IsNotExist(err) {
		if err := os.Mkdir(stackDir, 0o700); err != nil {
			return fmt.Errorf("create stack directory: %w", err)
		}
	} else {
		return fmt.Errorf("inspect stack directory: %w", err)
	}
	if err := os.Chmod(stackDir, 0o700); err != nil {
		return fmt.Errorf("set stack directory mode: %w", err)
	}
	return nil
}
