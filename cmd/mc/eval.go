package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/eval"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
)

func writeEvalUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc eval --set seeded|replay --config FILE [--corpus DIR] [--replay FILE] [--mirrors DIR] [--model-ref NAME] [--fixtures DIR] [--baseline FILE] [--save-baseline FILE] [--budgets FILE] [--max-cases N] [--format json|markdown] [--out FILE] [--secrets-dir DIR] [--age-identity-file FILE] [--max-model-calls N] [--max-cost-micros N] [--rate-limit-rpm N] [--call-timeout SECONDS]")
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
	maxCases := fs.Int64("max-cases", 0, "maximum cases to evaluate (default all offline, 20 real)")
	format := fs.String("format", "markdown", "report format: json or markdown")
	outPath := fs.String("out", "", "write report to FILE instead of stdout")

	secretsDir := fs.String("secrets-dir", "", "worker SOPS directory for real models")
	ageIdentityFile := fs.String("age-identity-file", "", "worker age identity file for real models")
	maxModelCalls := fs.Int64("max-model-calls", 0, "real model call cap including retries (default 25)")
	maxCostMicros := fs.Int64("max-cost-micros", 0, "real model cost cap in micros (default 500000)")
	rateLimitRPM := fs.Int64("rate-limit-rpm", 0, "real model request rate limit per minute (default 10)")
	callTimeout := fs.Int64("call-timeout", 0, "real model per-call timeout in seconds (default 60)")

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

	realMode := cfg.UsesRealModel()
	realOnlyFlags := []string{
		"secrets-dir", "age-identity-file", "max-model-calls",
		"max-cost-micros", "rate-limit-rpm", "call-timeout",
	}
	if !realMode {
		for _, name := range realOnlyFlags {
			if visited[name] {
				fmt.Fprintf(stderr, "mc eval: --%s is only valid with a real model (openai-compatible or anthropic)\n", name)
				writeEvalUsage(stderr)
				return 2
			}
		}
	} else {
		if *secretsDir == "" || *ageIdentityFile == "" {
			fmt.Fprintln(stderr, "mc eval: real-model mode requires --secrets-dir and --age-identity-file")
			return 2
		}
		if !visited["max-cases"] {
			*maxCases = eval.DefaultRealMaxCases
		}
		if !visited["max-model-calls"] {
			*maxModelCalls = eval.DefaultRealMaxModelCalls
		}
		if !visited["max-cost-micros"] {
			*maxCostMicros = eval.DefaultRealMaxCostMicros
		}
		if !visited["rate-limit-rpm"] {
			*rateLimitRPM = eval.DefaultRealRateLimitRPM
		}
		if !visited["call-timeout"] {
			*callTimeout = eval.DefaultRealCallTimeoutSec
		}
		if *maxCases <= 0 {
			fmt.Fprintln(stderr, "mc eval: --max-cases must be positive")
			return 2
		}
		if *maxModelCalls <= 0 {
			fmt.Fprintln(stderr, "mc eval: --max-model-calls must be positive")
			return 2
		}
		if *maxCostMicros <= 0 {
			fmt.Fprintln(stderr, "mc eval: --max-cost-micros must be positive")
			return 2
		}
		if *rateLimitRPM <= 0 {
			fmt.Fprintln(stderr, "mc eval: --rate-limit-rpm must be positive")
			return 2
		}
		if *callTimeout <= 0 {
			fmt.Fprintln(stderr, "mc eval: --call-timeout must be positive")
			return 2
		}
		const maxCallTimeoutSeconds = int64(1<<62) / int64(time.Second)
		if *callTimeout > maxCallTimeoutSeconds {
			fmt.Fprintln(stderr, "mc eval: --call-timeout is too large")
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

	var opts eval.Options
	if realMode {
		keys, cleanup, err := loadEvalModelKeys(cfg, *secretsDir, *ageIdentityFile)
		if err != nil {
			fmt.Fprintf(stderr, "mc eval: %v\n", err)
			return 2
		}
		defer cleanup()
		opts = eval.Options{
			MaxModelCalls: *maxModelCalls,
			MaxCostMicros: *maxCostMicros,
			RateLimitRPM:  *rateLimitRPM,
			CallTimeout:   time.Duration(*callTimeout) * time.Second,
			APIKeys:       keys,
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
		report, err = eval.EvaluateWithOptions(context.Background(), cfg, corpus, opts)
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
		report, err = eval.EvaluateReplayWithOptions(context.Background(), cfg, rs, opts)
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

// loadEvalModelKeys reads the worker SOPS bundle through the sealed read path
// and returns copies of the named model keys. The caller must call cleanup to
// clear those copies; the bundle itself is destroyed before returning. No key
// is written to env, argv, stdin, logs, errors or reports.
func loadEvalModelKeys(cfg *eval.Config, secretsDir, identityFile string) (map[string][]byte, func(), error) {
	ids, err := secrets.LoadIdentityFile(identityFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load worker age identity: %w", err)
	}
	bundle, err := sopsage.Load(secretsDir, secrets.Worker, ids)
	if err != nil {
		return nil, nil, fmt.Errorf("load worker secrets: %w", err)
	}
	defer bundle.Destroy()
	keys := map[string][]byte{}
	cleanup := func() {
		for _, v := range keys {
			clear(v)
		}
		for k := range keys {
			delete(keys, k)
		}
	}
	names := cfg.SelectedRealAPIKeyNames()
	if len(names) == 0 {
		cleanup()
		return nil, nil, errors.New("real-model mode selected no worker secrets")
	}
	for _, name := range names {
		if _, ok := keys[name]; ok {
			continue
		}
		raw, err := bundle.Bytes(name)
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("read worker secret %q: %w", name, err)
		}
		if len(raw) == 0 {
			clear(raw)
			cleanup()
			return nil, nil, fmt.Errorf("worker secret %q is empty", name)
		}
		keys[name] = raw
	}
	return keys, cleanup, nil
}
