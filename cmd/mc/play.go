package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/demo"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/play"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/tokenadmin"
	"github.com/bulkhead-labs/merge-checkers/internal/webui"
)

func writePlayUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc play [--name NAME] [--fresh] [--no-seed]")
	fmt.Fprintln(w, "Runs the local playground; mc play follows your browser through the demo steps.")
}

type playFlags struct {
	name   string
	fresh  bool
	noSeed bool
}

func parsePlayFlags(args []string) (playFlags, error) {
	fs := flag.NewFlagSet("mc play", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	out := playFlags{}
	fs.StringVar(&out.name, "name", "play", "stack name under .mc/")
	fs.BoolVar(&out.fresh, "fresh", false, "stop and reset a stopped stack before starting")
	fs.BoolVar(&out.noSeed, "no-seed", false, "start only the stack and bootstrap invite (no ghfake world or PRs)")
	if err := fs.Parse(args); err != nil {
		return playFlags{}, err
	}
	if fs.NArg() != 0 {
		return playFlags{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if err := demo.ValidateName(out.name); err != nil {
		return playFlags{}, err
	}
	return out, nil
}

// playUICheck verifies the embedded Vite build is present. Tests replace it
// to exercise the missing-UI message regardless of the local assets.
var playUICheck = func() error { return play.CheckUI(webui.EmbeddedFS()) }

// readyCaptureWriter forwards devstack supervisor output to dst while
// remembering the one-time bootstrap invite URL from the ready line in memory
// only. The ready line itself is never printed to the person.
type readyCaptureWriter struct {
	dst io.Writer

	mu        sync.Mutex
	buf       []byte
	invite    string
	setupCode string
}

func (w *readyCaptureWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		idx := bytes.IndexByte(w.buf, '\n')
		if idx < 0 {
			break
		}
		line := w.buf[:idx]
		w.parseReadyLine(line)
		w.buf = w.buf[idx+1:]
	}
	if len(w.buf) > 1<<20 {
		w.buf = nil
	}
	return n, err
}

func (w *readyCaptureWriter) parseReadyLine(line []byte) {
	var ready struct {
		Event     string `json:"event"`
		Stack     string `json:"stack"`
		InviteURL string `json:"invite_url"`
		SetupCode string `json:"setup_code"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(line), &ready); err != nil {
		return
	}
	if ready.Event == "ready" && (ready.InviteURL != "" || ready.SetupCode != "") {
		w.invite = ready.InviteURL
		w.setupCode = ready.SetupCode
	}
}

func (w *readyCaptureWriter) InviteURL() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.invite
}

func (w *readyCaptureWriter) SetupCode() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.setupCode
}

// preparePlayStack enforces --fresh semantics: without --fresh it does
// nothing (resume); with --fresh it refuses a running stack and removes a
// stopped one through devstack.Stop(..., true).
func preparePlayStack(ctx context.Context, root, name string, fresh bool, out io.Writer, stopRemove func(ctx context.Context, root, name string, remove bool) error) error {
	if !fresh {
		return nil
	}
	return demo.PrepareStackFor(ctx, root, name, "play", out, stopRemove)
}

func issuePlayTokens(ctx context.Context, databaseURL string) (readToken, proposeToken string, err error) {
	appDSN, err := store.DSNAs(databaseURL, store.RoleApp)
	if err != nil {
		return "", "", fmt.Errorf("derive mc_app DSN: %w", err)
	}
	pool, err := openRolePool(ctx, appDSN, store.RoleApp)
	if err != nil {
		return "", "", fmt.Errorf("open app database: %w", err)
	}
	defer pool.Close()
	admin, err := tokenadmin.New(pool, tokenadmin.ActorHostCLI)
	if err != nil {
		return "", "", err
	}
	read, err := admin.Issue(ctx, play.Org, api.ScopeRead, "play", 24*time.Hour)
	if err != nil {
		return "", "", fmt.Errorf("issue read token: %w", err)
	}
	propose, err := admin.Issue(ctx, play.Org, api.ScopePropose, "play", 24*time.Hour)
	if err != nil {
		return "", "", fmt.Errorf("issue propose token: %w", err)
	}
	return read.Token, propose.Token, nil
}

func runPlay(args []string, stdout, stderr io.Writer) int {
	flags, err := parsePlayFlags(args)
	if err != nil {
		fmt.Fprintf(stderr, "mc play: %v\n", err)
		writePlayUsage(stderr)
		return 2
	}
	if runtime.GOOS != "linux" {
		fmt.Fprintln(stderr, "mc play: Linux only for now")
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := demo.CheckGitFor(ctx, "mc play"); err != nil {
		fmt.Fprintf(stderr, "mc play: %v\n", err)
		return 1
	}
	root, err := findRepoRoot(".")
	if err != nil {
		fmt.Fprintf(stderr, "mc play: %v\n", err)
		return 1
	}
	if err := playUICheck(); err != nil {
		fmt.Fprintf(stderr, "mc play: %v\n", err)
		return 1
	}
	if err := preparePlayStack(ctx, root, flags.name, flags.fresh, stdout, devstack.Stop); err != nil {
		fmt.Fprintf(stderr, "mc play: %v\n", err)
		return 1
	}
	stackDir, err := devstack.StackDir(root, flags.name)
	if err != nil {
		fmt.Fprintf(stderr, "mc play: %v\n", err)
		return 1
	}
	// A playground state file from an older world (version 1 local/app, or
	// another org/repo) is refused before anything is written or started;
	// --fresh resets it. A stack with no state file is refused by bootstrap
	// instead, with the same --fresh hint.
	if _, err := play.LoadState(stackDir); err != nil {
		if errors.Is(err, play.ErrOldState) {
			label := play.Org + "/" + play.Repo
			var old *play.OldStateError
			if errors.As(err, &old) {
				label = old.Org + "/" + old.Repo
			}
			fmt.Fprintf(stderr, "mc play: this playground was made by an older version (%s); run mc play --name %s --fresh\n", label, flags.name)
			return 1
		}
		if !errors.Is(err, play.ErrNoState) {
			fmt.Fprintf(stderr, "mc play: %v\n", err)
			return 1
		}
	}
	scriptPath, err := play.WriteModelScript(stackDir)
	if err != nil {
		fmt.Fprintf(stderr, "mc play: %v\n", err)
		return 1
	}

	var supervisor boundedBuffer
	ready := &readyCaptureWriter{dst: &supervisor}
	secrets := demo.NewSecretSet()
	cfg := devstack.Config{
		Root:            root,
		Name:            flags.name,
		Roles:           []string{"serve", "worker", "signer"},
		Provision:       provisionDevSigner,
		ProvisionServe:  provisionDevAppSecret,
		ProvisionWorker: provisionDevWorkerSecret,
		AfterServe:      afterServeReady,
		Bootstrap:       devBootstrap(play.Org),
		ModelScript:     scriptPath,
		OnReady: func(runCtx context.Context, sf *devstack.StackFile) error {
			inviteURL := ready.InviteURL()
			setupCode := ready.SetupCode()
			_ = play.RegisterInviteSecrets(secrets, inviteURL)
			play.AddSetupCodeSecrets(secrets, setupCode)
			controlToken, err := demo.ReadControlToken(sf.StackDir)
			if err != nil {
				failure := &demo.Failure{
					Program:       "mc play",
					Step:          "read ghfake control token",
					Err:           err,
					StackDir:      sf.StackDir,
					SupervisorLog: string(supervisor.Bytes()),
					Secrets:       secrets.Values(),
				}
				failure.Print(stderr)
				return failure
			}
			secrets.Add(controlToken)
			var readToken, proposeToken string
			if !flags.noSeed {
				readToken, proposeToken, err = issuePlayTokens(runCtx, sf.DatabaseURL)
				if err != nil {
					failure := &demo.Failure{
						Program:       "mc play",
						Step:          "issue API tokens",
						Err:           err,
						StackDir:      sf.StackDir,
						SupervisorLog: string(supervisor.Bytes()),
						Secrets:       secrets.Values(),
					}
					failure.Print(stderr)
					return failure
				}
				secrets.Add(readToken)
				secrets.Add(proposeToken)
			}
			appURL := ""
			if sf.App != nil {
				appURL = sf.App.URL
			}
			modelURL := ""
			if sf.Model != nil {
				modelURL = sf.Model.URL
			}
			opts := play.Options{
				Stack: play.Stack{
					Name:         flags.name,
					Dir:          sf.StackDir,
					GhfakeAPIURL: sf.Ghfake.APIURL,
					GhfakeGitURL: sf.Ghfake.GitURL,
					AppURL:       appURL,
					AppID:        sf.AppID,
					ModelURL:     modelURL,
				},
				ControlToken:    controlToken,
				InviteURL:       inviteURL,
				SetupCode:       setupCode,
				ReadToken:       readToken,
				ProposeToken:    proposeToken,
				ModelScriptPath: scriptPath,
				Stdout:          stdout,
				Stderr:          stderr,
				Secrets:         secrets,
				SupervisorLog:   func() []byte { return supervisor.Bytes() },
			}
			if flags.noSeed {
				return play.RunNoSeed(runCtx, opts)
			}
			return play.Run(runCtx, opts)
		},
	}
	err = devstack.Run(ctx, cfg, ready, &supervisor)
	if err != nil {
		if errors.Is(err, enroll.ErrBootstrapConflict) {
			err = fmt.Errorf("%w; if this playground was made by an older version, run mc play --name %s --fresh", err, flags.name)
		}
		var failure *demo.Failure
		if !errors.As(err, &failure) {
			// The ready line may carry the invite URL even when a step failed
			// before the OnReady callback registered it.
			_ = play.RegisterInviteSecrets(secrets, ready.InviteURL())
			play.AddSetupCodeSecrets(secrets, ready.SetupCode())
			stackDir, _ := devstack.StackDir(root, flags.name)
			if tok, rerr := demo.ReadControlToken(stackDir); rerr == nil {
				secrets.Add(tok)
			}
			failure = &demo.Failure{
				Program:       "mc play",
				Step:          "start stack",
				Err:           err,
				StackDir:      stackDir,
				SupervisorLog: string(supervisor.Bytes()),
				Secrets:       secrets.Values(),
			}
			failure.Print(stderr)
		}
		return failure.ExitCode()
	}
	return 0
}
