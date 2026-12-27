// Command prready checks that a PR is ready for review (make pr-ready PR=<n>).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strconv"

	"github.com/bulkhead-labs/merge-checkers/internal/prready"
)

var prNumberRE = regexp.MustCompile(`^[1-9][0-9]*$`)

func main() {
	fs := flag.NewFlagSet("pr-ready", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	prFlag := fs.String("pr", "", "pull request number")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pr-ready --pr <number>")
		fs.PrintDefaults()
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(1)
	}
	if fs.NArg() != 0 || !prNumberRE.MatchString(*prFlag) {
		fmt.Fprintln(os.Stderr, "pr-ready: PR must be a positive number without leading zeros")
		fs.Usage()
		os.Exit(1)
	}
	pr, err := strconv.Atoi(*prFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pr-ready: PR number is out of range")
		fs.Usage()
		os.Exit(1)
	}
	if err := prready.Run(context.Background(), prready.Options{
		PR:     pr,
		Dir:    ".",
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}); err != nil {
		os.Exit(1)
	}
}
