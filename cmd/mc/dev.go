package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
)

const defaultDevRoles = "serve,worker,signer"

func runDev(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "stop" {
		return runDevStop(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("mc dev", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "dev", "stack name under .mc/")
	rolesFlag := fs.String("roles", defaultDevRoles, "comma-separated roles: serve,worker,signer or none")
	modelScript := fs.String("model-script", "", "fakemodel-script-v1 JSON file for the dev fake model")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "mc dev: unexpected arguments")
		return 2
	}
	roles, err := parseRoles(*rolesFlag)
	if err != nil {
		fmt.Fprintf(stderr, "mc dev: %v\n", err)
		return 2
	}
	root, err := findRepoRoot(".")
	if err != nil {
		fmt.Fprintf(stderr, "mc dev: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg := devstack.Config{
		Root:            root,
		Name:            *name,
		Roles:           roles,
		Provision:       provisionDevSigner,
		ProvisionServe:  provisionDevAppSecret,
		ProvisionWorker: provisionDevWorkerSecret,
		AfterServe:      afterServeReady,
		Bootstrap:       provisionDevBootstrap,
		ModelScript:     *modelScript,
		Executable:      "",
	}
	if err := devstack.Run(ctx, cfg, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "mc dev: %v\n", err)
		return 1
	}
	return 0
}

func runDevStop(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mc dev stop", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "dev", "stack name under .mc/")
	remove := fs.Bool("remove", false, "remove the stack directory after stopping")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "mc dev stop: unexpected arguments")
		return 2
	}
	root, err := findRepoRoot(".")
	if err != nil {
		fmt.Fprintf(stderr, "mc dev stop: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := devstack.Stop(ctx, root, *name, *remove); err != nil {
		fmt.Fprintf(stderr, "mc dev stop: %v\n", err)
		return 1
	}
	return 0
}

func parseRoles(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "none" {
		return nil, nil
	}
	if raw == "" {
		return nil, errors.New("--roles requires serve,worker,signer or none")
	}
	seen := map[string]bool{}
	var roles []string
	for _, part := range strings.Split(raw, ",") {
		role := strings.TrimSpace(part)
		switch role {
		case "serve", "worker", "signer":
		default:
			return nil, fmt.Errorf("unknown role %q (known roles: serve, worker, signer or none)", role)
		}
		if !seen[role] {
			seen[role] = true
			roles = append(roles, role)
		}
	}
	return roles, nil
}

// findRepoRoot walks up from start to the directory holding go.mod, the same
// way pgtest locates the worktree.
func findRepoRoot(start string) (string, error) {
	dir, err := filepath.Abs(start)
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("cannot find go.mod above the working directory")
		}
		dir = parent
	}
}
