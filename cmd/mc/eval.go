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
	fmt.Fprintln(w, "usage: mc eval --set seeded|replay --config FILE [--corpus DIR] [--replay FILE] [--mirrors DIR] [--model-ref NAME] [--fixtures DIR] [--baseline FILE] [--save-baseline FILE] [--budgets FILE] [--max-cases N] [--format json|markdown] [--out FILE]")
}

func runEval(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mc eval", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := fs.String("set", "", "eval set: seeded or replay")
	configPath := fs.String("config", "", "eval-config-v1 JSON file")
	corpusDir := fs.String("corpus", "evals/seeded", "seeded corpus directory")
	replayPath := fs.String("replay", "", "replay-set-v1 JSON manifest (required for replay)")
	mirrorsDir := fs.String("mirrors", ".mc/eval/repos", "local replay mirrors directory")
	modelRef := fs.String("model-ref", "", "override the model ref for every LLM check")
	fixturesDir := fs.String("fixtures", "", "override fixture directory for fixture models")
	baselinePath := fs.String("baseline", "", "compare against an eval-baseline-v1 file and enforce its budgets")
	saveBaselinePath := fs.String("save-baseline", "", "write the current eval-baseline-v1 file")
	budgetsPath := fs.String("budgets", "", "budgets JSON to embed with --save-baseline")
	maxCases := fs.Int64("max-cases", 0, "maximum cases to evaluate (default all offline)")
	format := fs.String("format", "markdown", "report format: json or markdown")
	outPath := fs.String("out", "", "write report to FILE instead of stdout")

	// Real-model flags from the accepted #71 plan are still explicitly rejected
	// until PR 3 rather than silently accepted.
	fs.String("secrets-dir", "", "worker SOPS directory for real models (not yet implemented)")
	fs.String("age-identity-file", "", "worker age identity for real models (not yet implemented)")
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
	notImplemented := []string{
		"secrets-dir", "age-identity-file", "max-model-calls",
		"max-cost-micros", "rate-limit-rpm", "call-timeout",
	}
	for _, name := range notImplemented {
		if visited[name] {
			fmt.Fprintf(stderr, "mc eval: --%s is not implemented yet (lands in PR 3)\n", name)
			writeEvalUsage(stderr)
			return 2
		}
	}
	if *set == "" {
		fmt.Fprintln(stderr, "mc eval: --set is required (seeded or replay)")
		writeEvalUsage(stderr)
		return 2
	}
	switch *set {
	case eval.SetSeeded:
		if visited["replay"] {
			fmt.Fprintln(stderr, "mc eval: --replay is only valid with --set replay")
			writeEvalUsage(stderr)
			return 2
		}
		if visited["mirrors"] {
			fmt.Fprintln(stderr, "mc eval: --mirrors is only valid with --set replay")
			writeEvalUsage(stderr)
			return 2
		}
	case eval.SetReplay:
		if visited["corpus"] {
			fmt.Fprintln(stderr, "mc eval: --corpus is only valid with --set seeded")
			writeEvalUsage(stderr)
			return 2
		}
		if *replayPath == "" {
			fmt.Fprintln(stderr, "mc eval: --replay is required for --set replay")
			writeEvalUsage(stderr)
			return 2
		}
		if *mirrorsDir == "" {
			fmt.Fprintln(stderr, "mc eval: --mirrors must not be empty")
			return 2
		}
	default:
		fmt.Fprintf(stderr, "mc eval: invalid --set %q (use seeded or replay)\n", *set)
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
	if *set == eval.SetSeeded && *corpusDir == "" {
		fmt.Fprintln(stderr, "mc eval: --corpus must not be empty")
		return 2
	}
	if visited["max-cases"] && *maxCases <= 0 {
		fmt.Fprintln(stderr, "mc eval: --max-cases must be positive")
		return 2
	}
	if visited["baseline"] && *baselinePath == "" {
		fmt.Fprintln(stderr, "mc eval: --baseline must not be empty")
		return 2
	}
	if visited["save-baseline"] && *saveBaselinePath == "" {
		fmt.Fprintln(stderr, "mc eval: --save-baseline must not be empty")
		return 2
	}
	if visited["budgets"] {
		if *budgetsPath == "" {
			fmt.Fprintln(stderr, "mc eval: --budgets must not be empty")
			return 2
		}
		if *saveBaselinePath == "" {
			fmt.Fprintln(stderr, "mc eval: --budgets requires --save-baseline")
			return 2
		}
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
	var budgets eval.Budgets
	if visited["budgets"] {
		budgets, err = eval.LoadBudgets(*budgetsPath)
		if err != nil {
			fmt.Fprintf(stderr, "mc eval: %v\n", err)
			return 2
		}
	}

	var report *eval.Report
	baselineName := eval.SetSeeded
	if *set == eval.SetSeeded {
		corpus, err := eval.LoadCorpus(*corpusDir)
		if err != nil {
			fmt.Fprintf(stderr, "mc eval: %v\n", err)
			return 2
		}
		if *maxCases > 0 {
			corpus, err = corpus.WithMaxCases(int(*maxCases))
			if err != nil {
				fmt.Fprintf(stderr, "mc eval: %v\n", err)
				return 2
			}
		}
		report, err = eval.Evaluate(context.Background(), cfg, corpus)
		if err != nil {
			fmt.Fprintf(stderr, "mc eval: %v\n", err)
			return 2
		}
	} else {
		rs, err := eval.LoadReplay(context.Background(), *replayPath, *mirrorsDir, int(*maxCases), cfg.Policy)
		if err != nil {
			fmt.Fprintf(stderr, "mc eval: %v\n", err)
			return 2
		}
		report, err = eval.EvaluateReplay(context.Background(), cfg, rs)
		if err != nil {
			fmt.Fprintf(stderr, "mc eval: %v\n", err)
			return 2
		}
		baselineName = rs.Name
	}
	if visited["baseline"] {
		b, err := eval.LoadBaseline(*baselinePath)
		if err != nil {
			fmt.Fprintf(stderr, "mc eval: %v\n", err)
			return 2
		}
		comp, err := eval.CompareBaseline(report, b)
		if err != nil {
			fmt.Fprintf(stderr, "mc eval: %v\n", err)
			return 2
		}
		report.Comparison = comp
	}
	if visited["save-baseline"] {
		b, err := eval.BuildBaseline(report, baselineName, budgets)
		if err != nil {
			fmt.Fprintf(stderr, "mc eval: %v\n", err)
			return 2
		}
		raw, err := eval.RenderBaselineJSON(b)
		if err != nil {
			fmt.Fprintf(stderr, "mc eval: %v\n", err)
			return 2
		}
		if err := os.WriteFile(*saveBaselinePath, raw, 0o644); err != nil {
			fmt.Fprintf(stderr, "mc eval: write --save-baseline: %v\n", err)
			return 2
		}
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
