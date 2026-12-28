// Command e2escope decides whether the browser tests are needed for a pull
// request on GitHub's merge commit ref (HEAD^1 the base tip, HEAD^2 the PR
// head). It runs from the base checkout so its code and path list are the base
// branch's, not the PR's. It prints only `skip` or `run` on stdout and the
// matched paths or the error on stderr; any error prints `run` and exits 0 so
// the workflow falls back to running the browser tests.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/bulkhead-labs/merge-checkers/internal/prready"
)

func main() {
	fs := flag.NewFlagSet("e2escope", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	repo := fs.String("repo", "", "path to the PR checkout")
	head := fs.String("head", "", "pull request head SHA")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: e2escope --repo <path> --head <sha>")
		fs.PrintDefaults()
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "e2escope:", err)
		fmt.Println("run")
		return
	}
	if fs.NArg() != 0 || *repo == "" || *head == "" {
		fmt.Fprintln(os.Stderr, "e2escope: --repo and --head are required and no arguments may follow them")
		fmt.Println("run")
		return
	}
	matches, err := prready.E2EScope(context.Background(), *repo, *head, prready.E2EWorkflowPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2escope: %v\n", err)
		fmt.Println("run")
		return
	}
	for _, match := range matches {
		fmt.Fprintf(os.Stderr, "e2escope: changed path %s matches %s in %s\n", match.Path, match.Pattern, prready.E2EWorkflowPath)
	}
	if len(matches) == 0 {
		fmt.Println("skip")
		return
	}
	fmt.Println("run")
}
