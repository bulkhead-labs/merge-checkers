package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/models"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
)

func writeModelsUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc models probe --provider openai-compatible|anthropic --base-url URL --model ID --key-name NAME --secrets-dir DIR --age-identity-file FILE --context-tokens N --max-output-tokens N [--out FILE] [--timeout SECONDS]")
}

func runModels(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeModelsUsage(stderr)
		return 2
	}
	switch args[0] {
	case "probe":
		return runModelsProbe(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		writeModelsUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "mc models: unknown subcommand %q\n", args[0])
		writeModelsUsage(stderr)
		return 2
	}
}

func runModelsProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mc models probe", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	provider := fs.String("provider", "", "model provider: openai-compatible or anthropic")
	baseURL := fs.String("base-url", "", "provider API base URL")
	modelID := fs.String("model", "", "provider model identifier")
	keyName := fs.String("key-name", "", "worker SOPS secret name")
	secretsDir := fs.String("secrets-dir", "", "worker SOPS directory")
	ageIdentityFile := fs.String("age-identity-file", "", "worker age identity file")
	contextTokens := fs.Int64("context-tokens", 0, "configured context token limit")
	maxOutputTokens := fs.Int64("max-output-tokens", 0, "configured max output token limit")
	outPath := fs.String("out", "", "write profile JSON to FILE instead of stdout")
	timeoutSec := fs.Int64("timeout", 60, "per-probe-request timeout in seconds")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeModelsUsage(stdout)
			return 0
		}
		fmt.Fprintf(stderr, "mc models probe: model_config_invalid: %v\n", err)
		writeModelsUsage(stderr)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mc models probe: model_config_invalid: unexpected argument %q\n", fs.Arg(0))
		writeModelsUsage(stderr)
		return 2
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if *provider == "" || *baseURL == "" || *modelID == "" || *keyName == "" ||
		*secretsDir == "" || *ageIdentityFile == "" || *contextTokens == 0 || *maxOutputTokens == 0 {
		fmt.Fprintln(stderr, "mc models probe: model_config_invalid: --provider, --base-url, --model, --key-name, --secrets-dir, --age-identity-file, --context-tokens and --max-output-tokens are required")
		writeModelsUsage(stderr)
		return 2
	}
	if *contextTokens < 1 || *contextTokens > models.MaxContextTokens {
		fmt.Fprintf(stderr, "mc models probe: model_config_invalid: --context-tokens must be 1..%d\n", models.MaxContextTokens)
		return 2
	}
	if *maxOutputTokens < 1 || *maxOutputTokens > models.MaxOutputTokensLimit {
		fmt.Fprintf(stderr, "mc models probe: model_config_invalid: --max-output-tokens must be 1..%d\n", models.MaxOutputTokensLimit)
		return 2
	}
	if *timeoutSec < 1 || *timeoutSec > 300 {
		fmt.Fprintln(stderr, "mc models probe: model_config_invalid: --timeout must be 1..300 seconds")
		return 2
	}
	if visited["out"] && *outPath == "" {
		fmt.Fprintln(stderr, "mc models probe: model_config_invalid: --out must not be empty")
		return 2
	}
	if *provider != models.ProviderOpenAICompatible && *provider != models.ProviderAnthropic {
		fmt.Fprintln(stderr, "mc models probe: model_config_invalid: --provider must be openai-compatible or anthropic")
		return 2
	}
	if err := models.ValidateBaseURL(*baseURL); err != nil {
		fmt.Fprintln(stderr, "mc models probe: model_config_invalid: --base-url is not an allowed endpoint URL")
		return 2
	}
	if err := models.ValidateModelID(*modelID); err != nil {
		fmt.Fprintln(stderr, "mc models probe: model_config_invalid: --model is not a valid model id")
		return 2
	}
	if err := models.ValidateKeyName(*keyName); err != nil {
		fmt.Fprintln(stderr, "mc models probe: model_config_invalid: --key-name is not a valid secret name")
		return 2
	}

	ids, err := secrets.LoadIdentityFile(*ageIdentityFile)
	if err != nil {
		fmt.Fprintln(stderr, "mc models probe: model_key_unavailable: worker age identity could not be loaded")
		return 2
	}
	bundle, err := sopsage.Load(*secretsDir, secrets.Worker, ids)
	if err != nil {
		fmt.Fprintln(stderr, "mc models probe: model_key_unavailable: worker secrets could not be decrypted")
		return 2
	}
	defer bundle.Destroy()
	keySource := models.KeySourceFunc(func(name string) (models.Secret, error) {
		if name != *keyName {
			return models.Secret{}, errors.New("worker secret name does not match")
		}
		raw, err := bundle.Bytes(name)
		if err != nil {
			return models.Secret{}, errors.New("worker secret is unavailable")
		}
		if len(raw) == 0 {
			clear(raw)
			return models.Secret{}, errors.New("worker secret is empty")
		}
		secret := models.NewSecret(raw)
		clear(raw)
		return secret, nil
	})

	profile, err := models.Probe(context.Background(), models.ProbeOptions{
		Provider:        *provider,
		BaseURL:         *baseURL,
		Model:           *modelID,
		KeyName:         *keyName,
		KeySource:       keySource,
		ContextTokens:   *contextTokens,
		MaxOutputTokens: *maxOutputTokens,
		Timeout:         time.Duration(*timeoutSec) * time.Second,
	})
	if err != nil {
		code := models.CodeProviderFault
		if me, ok := models.AsError(err); ok && me.Code != "" {
			code = me.Code
		}
		exitCode := 1
		if code == models.CodeModelKeyUnavailable || code == models.CodeModelConfigInvalid {
			exitCode = 2
		}
		fmt.Fprintf(stderr, "mc models probe: %s: %s\n", code, models.ExplainErrorCode(code))
		return exitCode
	}
	raw, err := models.EncodeProfile(profile)
	if err != nil {
		fmt.Fprintln(stderr, "mc models probe: model_config_invalid: profile could not be encoded")
		return 2
	}
	if *outPath != "" {
		if err := writeModelProfileAtomic(*outPath, raw); err != nil {
			fmt.Fprintln(stderr, "mc models probe: model_config_invalid: profile file could not be written")
			return 2
		}
		return 0
	}
	if _, err := stdout.Write(raw); err != nil {
		fmt.Fprintln(stderr, "mc models probe: model_config_invalid: profile could not be written to stdout")
		return 2
	}
	return 0
}

// writeModelProfileAtomic writes data to a temp file beside path and renames
// it into place only after the write and sync succeed. A failure leaves any
// existing file at path untouched and removes the temp file.
func writeModelProfileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".model-profile-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	done = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
