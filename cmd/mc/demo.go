package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/demo"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/tokenadmin"
)

func writeDemoUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc demo [--keep] [--name NAME]")
}

// boundedBuffer keeps the last max bytes written to it (the devstack
// supervisor's stdout/stderr) for failure diagnostics only.
type boundedBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		b.max = 64 << 10
	}
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.max {
		b.buf = append([]byte(nil), b.buf[len(b.buf)-b.max:]...)
	}
	return len(p), nil
}

func (b *boundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf...)
}

func issueDemoToken(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	admin, err := tokenadmin.New(pool, tokenadmin.ActorHostCLI)
	if err != nil {
		return "", err
	}
	issued, err := admin.Issue(ctx, demo.Org, api.ScopeRead, "demo", 24*time.Hour)
	if err != nil {
		return "", err
	}
	return issued.Token, nil
}

func runDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mc demo", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	keep := fs.Bool("keep", false, "keep the stack running after the walkthrough")
	name := fs.String("name", "demo", "stack name under .mc/")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "mc demo: %v\n", err)
		writeDemoUsage(stderr)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mc demo: unexpected argument %q\n", fs.Arg(0))
		writeDemoUsage(stderr)
		return 2
	}
	if err := demo.ValidateName(*name); err != nil {
		fmt.Fprintf(stderr, "mc demo: %v\n", err)
		writeDemoUsage(stderr)
		return 2
	}
	if err := demo.CheckPlatform(); err != nil {
		fmt.Fprintf(stderr, "mc demo: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := demo.CheckGit(ctx); err != nil {
		fmt.Fprintf(stderr, "mc demo: %v\n", err)
		return 1
	}
	root, err := findRepoRoot(".")
	if err != nil {
		fmt.Fprintf(stderr, "mc demo: %v\n", err)
		return 1
	}
	if err := demo.PrepareStack(ctx, root, *name, stdout, devstack.Stop); err != nil {
		fmt.Fprintf(stderr, "mc demo: %v\n", err)
		return 1
	}

	var supervisor boundedBuffer
	cfg := devstack.Config{
		Root:            root,
		Name:            *name,
		Roles:           []string{"serve", "worker", "signer"},
		Provision:       provisionDevSigner,
		ProvisionServe:  provisionDevAppSecret,
		ProvisionWorker: provisionDevWorkerSecret,
		AfterServe:      afterServeReady,
		OnReady: func(runCtx context.Context, sf *devstack.StackFile) error {
			controlToken, err := demo.ReadControlToken(sf.StackDir)
			if err != nil {
				failure := &demo.Failure{
					Step:          "read ghfake control token",
					Err:           err,
					StackDir:      sf.StackDir,
					SupervisorLog: string(supervisor.Bytes()),
				}
				failure.Print(stderr)
				return failure
			}
			appURL := ""
			if sf.App != nil {
				appURL = sf.App.URL
			}
			return demo.Run(runCtx, demo.Options{
				Stack: demo.Stack{
					Name:         *name,
					Dir:          sf.StackDir,
					DatabaseURL:  sf.DatabaseURL,
					GhfakeAPIURL: sf.Ghfake.APIURL,
					GhfakeGitURL: sf.Ghfake.GitURL,
					AppURL:       appURL,
					AppID:        sf.AppID,
				},
				ControlToken:  controlToken,
				IssueToken:    issueDemoToken,
				Stdout:        stdout,
				Stderr:        stderr,
				Keep:          *keep,
				SupervisorLog: func() []byte { return supervisor.Bytes() },
			})
		},
	}
	err = devstack.Run(ctx, cfg, &supervisor, &supervisor)
	if err != nil {
		var failure *demo.Failure
		if !errors.As(err, &failure) {
			stackDir, _ := devstack.StackDir(root, *name)
			secrets := []string{}
			if tok, rerr := demo.ReadControlToken(stackDir); rerr == nil {
				secrets = append(secrets, tok)
			}
			failure = &demo.Failure{
				Step:          "start stack",
				Err:           err,
				StackDir:      stackDir,
				SupervisorLog: string(supervisor.Bytes()),
				Secrets:       secrets,
			}
			failure.Print(stderr)
		}
		if !*keep {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			cerr := devstack.Stop(cleanupCtx, root, *name, true)
			cancel()
			if cerr != nil {
				fmt.Fprintf(stderr, "mc demo: cleanup: %v\n", cerr)
			}
		}
		return failure.ExitCode()
	}
	if *keep {
		return 0
	}
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	err = devstack.Stop(cleanupCtx, root, *name, true)
	cancel()
	if err != nil {
		fmt.Fprintf(stderr, "mc demo: cleanup: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "Stack removed. Run mc demo --keep to explore it.")
	return 0
}
