package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/bulkhead-labs/merge-checkers/internal/eval"
)

func writeEvalUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc eval --set seeded --config FILE [--corpus DIR] [--model-ref NAME] [--fixtures DIR] [--format json|markdown] [--out FILE]")
}

func runEval(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mc eval", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := fs.String("set", "", "eval set: seeded (replay lands in PR 2)")
	configPath := fs.String("config", "", "eval-config-v1 JSON file")
	corpusDir := fs.String("corpus", "evals/seeded", "seeded corpus directory")
	modelRef := fs.String("model-ref", "", "override the model ref for every LLM check")
	fixturesDir := fs.String("fixtures", "", "override fixture directory for fixture models")
	format := fs.String("format", "markdown", "report format: json or markdown")
	outPath := fs.String("out", "", "write report to FILE instead of stdout")

	// Full command flags from the accepted #71 plan. PR 1 rejects the ones
	// whose features land in PR 2/3 rather than silently accepting them.
	fs.String("replay", "", "replay case-set JSON (not yet implemented)")
	fs.String("mirrors", "", "local replay mirrors (not yet implemented)")
	fs.String("baseline", "", "baseline comparison file (not yet implemented)")
	fs.String("save-baseline", "", "baseline output file (not yet implemented)")
	fs.String("budgets", "", "budgets JSON (not yet implemented)")
	fs.String("secrets-dir", "", "worker SOPS directory for real models (not yet implemented)")
	fs.String("age-identity-file", "", "worker age identity for real models (not yet implemented)")
	fs.Int64("max-cases", 0, "max cases (not yet implemented)")
	fs.Int64("max-model-calls", 0, "max model calls (not yet implemented)")
	fs.Int64("max-cost-micros", 0, "max cost micros (not yet implemented)")
	fs.Int64("rate-limit-rpm", 0, "rate limit rpm (not yet implemented)")
	fs.Int64("call-timeout", 0, "call timeout seconds (not yet implemented)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeEvalUsage(stdout)
			return 0
		}
		fmt.Fprintf(stderr, "mc eval: %v\n", err)
		writeEvalUsage(stderr)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mc eval: unexpected argument %q\n", fs.Arg(0))
		writeEvalUsage(stderr)
		return 2
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	notImplemented := []struct {
		name string
		pr   string
	}{
		{"replay", "PR 2"},
		{"mirrors", "PR 2"},
		{"baseline", "PR 2"},
		{"save-baseline", "PR 2"},
		{"budgets", "PR 2"},
		{"secrets-dir", "PR 3"},
		{"age-identity-file", "PR 3"},
		{"max-cases", "PR 3"},
		{"max-model-calls", "PR 3"},
		{"max-cost-micros", "PR 3"},
		{"rate-limit-rpm", "PR 3"},
		{"call-timeout", "PR 3"},
	}
	for _, ni := range notImplemented {
		if visited[ni.name] {
			fmt.Fprintf(stderr, "mc eval: --%s is not implemented yet (lands in %s)\n", ni.name, ni.pr)
			writeEvalUsage(stderr)
			return 2
		}
	}
	if *set == "" {
		fmt.Fprintln(stderr, "mc eval: --set is required (seeded)")
		writeEvalUsage(stderr)
		return 2
	}
	switch *set {
	case eval.SetSeeded:
	case "replay":
		fmt.Fprintln(stderr, "mc eval: --set replay is not implemented yet (lands in PR 2)")
		return 2
	default:
		fmt.Fprintf(stderr, "mc eval: invalid --set %q (use seeded)\n", *set)
		writeEvalUsage(stderr)
		return 2
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "mc eval: --config is required")
		writeEvalUsage(stderr)
		return 2
	}
	if *format != "json" && *format != "markdown" {
		fmt.Fprintf(stderr, "mc eval: invalid --format %q (use json or markdown)\n", *format)
		writeEvalUsage(stderr)
		return 2
	}
	if *corpusDir == "" {
		fmt.Fprintln(stderr, "mc eval: --corpus must not be empty")
		return 2
	}

	cfg, err := eval.LoadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "mc eval: %v\n", err)
		return 2
	}
	if *modelRef != "" {
		if err := cfg.SetModelRef(*modelRef); err != nil {
			fmt.Fprintf(stderr, "mc eval: %v\n", err)
			return 2
		}
	}
	if *fixturesDir != "" {
		if err := cfg.SetFixturesDir(*fixturesDir); err != nil {
			fmt.Fprintf(stderr, "mc eval: %v\n", err)
			return 2
		}
	}
	corpus, err := eval.LoadCorpus(*corpusDir)
	if err != nil {
		fmt.Fprintf(stderr, "mc eval: %v\n", err)
		return 2
	}
	report, err := eval.Evaluate(context.Background(), cfg, corpus)
	if err != nil {
		fmt.Fprintf(stderr, "mc eval: %v\n", err)
		return 2
	}
	var rendered []byte
	if *format == "json" {
		rendered, err = eval.RenderJSON(report)
	} else {
		rendered, err = eval.RenderMarkdown(report)
	}
	if err != nil {
		fmt.Fprintf(stderr, "mc eval: %v\n", err)
		return 2
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, rendered, 0o644); err != nil {
			fmt.Fprintf(stderr, "mc eval: write --out: %v\n", err)
			return 2
		}
	} else {
		if _, err := stdout.Write(rendered); err != nil {
			fmt.Fprintf(stderr, "mc eval: write stdout: %v\n", err)
			return 2
		}
	}
	if report.OK() {
		return 0
	}
	return 1
}
