// Command mc is Merge Checkers' single binary: its servers and CLI.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/audit"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
)

// commands are the roles and commands listed in the technical design's
// "Stack and repo layout" section. serve, worker, signer, mirror, audit verify,
// token, eval, models probe, enforce, mcp, demo, dev, play and version are
// built so far.
var commands = []string{
	"serve",
	"worker",
	"signer",
	"mirror",
	"egress",
	"init",
	"enforce",
	"doctor",
	"eval",
	"models",
	"mcp",
	"unseal",
	"secrets",
	"migrate",
	"backup",
	"audit",
	"token",
	"demo",
	"dev",
	"play",
	"version",
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeUsage(stderr)
		return 2
	}

	switch args[0] {
	case "help", "-h":
		writeUsage(stdout)
		return 0
	case "dev":
		if len(args) >= 2 && args[1] == "ghfake" {
			return ghfake.Run(args[2:], os.Stdin, os.Stdout, os.Stderr)
		}
		if len(args) >= 2 && args[1] == "model" {
			return runDevModel(args[2:], stdout, stderr)
		}
		return runDev(args[1:], stdout, stderr)
	case "signer":
		return runSigner(args[1:], os.Stdout, os.Stderr)
	case "serve":
		return runServe(args[1:], os.Stdout, os.Stderr)
	case "mcp":
		return runMCP(args[1:], os.Stdin, stdout, stderr)
	case "worker":
		return runWorker(args[1:], os.Stdout, os.Stderr)
	case "mirror":
		return runMirror(args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(context.Background(), args[1:], stdout, stderr)
	case "enforce":
		return runEnforce(context.Background(), args[1:], stdout, stderr)
	case "audit":
		if len(args) >= 2 && args[1] == "verify" {
			return audit.RunWithMirrorLoader(context.Background(), args[2:], stdout, stderr, loadMirrorReadS3Source)
		}
		fmt.Fprintln(stderr, "usage: mc audit verify [--org ORG] [--dsn CONNINFO] [--mirror --secrets-dir DIR --age-identity-file FILE]")
		return 2
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "secrets":
		return runSecrets(args[1:], stdout, stderr)
	case "token":
		return runToken(args[1:], stdout, stderr)
	case "eval":
		return runEval(args[1:], stdout, stderr)
	case "models":
		return runModels(args[1:], stdout, stderr)
	case "demo":
		return runDemo(args[1:], stdout, stderr)
	case "play":
		return runPlay(args[1:], stdout, stderr)
	case "version":
		return runVersion(args[1:], stdout, stderr)
	}

	if isCommand(args[0]) {
		fmt.Fprintf(stderr, "mc %s: not implemented\n", args[0])
		return 1
	}

	fmt.Fprintf(stderr, "mc: unknown command %q\n", args[0])
	writeUsage(stderr)
	return 2
}

func isCommand(name string) bool {
	for _, command := range commands {
		if name == command {
			return true
		}
	}
	return false
}

func writeUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc <command> [args...]")
	fmt.Fprintf(w, "commands: %s\n", strings.Join(commands, ", "))
}
