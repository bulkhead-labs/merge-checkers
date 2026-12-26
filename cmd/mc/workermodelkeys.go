package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/models"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
)

// workerModelKeySource is the one worker model-key loader shared by
// `mc worker`, `mc eval` and `mc models probe`. It loads the sealed worker
// SOPS bundle, parses every `<key_name>_hosts` host binding, fails closed on a
// malformed binding, and releases a key only for an exact listed host:port.
type workerModelKeySource struct {
	source  *models.HostBoundKeySource
	bundle  *secrets.Bundle
	missing []string
}

// workerModelKeyError carries a stable model code plus a content-safe detail
// (for example the binding secret name) that never includes a key, host list
// or secret content.
type workerModelKeyError struct {
	detail string
	err    error
}

func (e *workerModelKeyError) Error() string {
	if e == nil || e.err == nil {
		return "worker model key error"
	}
	if e.detail == "" {
		return e.err.Error()
	}
	return e.detail + ": " + e.err.Error()
}

func (e *workerModelKeyError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

// Dialog-safe error helper: errors carry a stable model code plus a detail
// that never includes a key, host list or secret content.
func workerKeyError(code, detail string) error {
	return &workerModelKeyError{detail: detail, err: &models.Error{Code: code}}
}

// formatWorkerKeyCLIError renders a worker key loader failure for mc eval and
// mc models probe with the stable code and the loader's content-safe detail
// (for example the malformed `<key_name>_hosts` secret name), falling back to
// the fixed explanation when there is no detail.
func formatWorkerKeyCLIError(code string, err error) string {
	var ke *workerModelKeyError
	if errors.As(err, &ke) && ke.detail != "" {
		return fmt.Sprintf("%s: %s", code, ke.detail)
	}
	return fmt.Sprintf("%s: %s", code, models.ExplainErrorCode(code))
}

func loadWorkerModelKeys(secretsDir, identityFile string) (*workerModelKeySource, error) {
	ids, err := secrets.LoadIdentityFile(identityFile)
	if err != nil {
		return nil, workerKeyError(models.CodeModelKeyUnavailable, "load worker age identity failed")
	}
	bundle, err := sopsage.Load(secretsDir, secrets.Worker, ids)
	if err != nil {
		return nil, workerKeyError(models.CodeModelKeyUnavailable, "load worker secrets failed")
	}
	names := bundle.Names()
	bindings := make(map[string]models.HostBinding, len(names))
	for _, name := range names {
		if !strings.HasSuffix(name, models.HostBindingSuffix) {
			continue
		}
		base := strings.TrimSuffix(name, models.HostBindingSuffix)
		if base == "" || models.ValidateKeyName(base) != nil {
			bundle.Destroy()
			return nil, workerKeyError(models.CodeModelConfigInvalid, fmt.Sprintf("worker model host binding %q is invalid", name))
		}
		raw, err := bundle.Bytes(name)
		if err != nil || len(raw) == 0 {
			clear(raw)
			bundle.Destroy()
			return nil, workerKeyError(models.CodeModelConfigInvalid, fmt.Sprintf("worker model host binding %q is invalid", name))
		}
		binding, perr := models.ParseHostBinding(string(raw))
		clear(raw)
		if perr != nil {
			bundle.Destroy()
			return nil, workerKeyError(models.CodeModelConfigInvalid, fmt.Sprintf("worker model host binding %q is invalid", name))
		}
		bindings[base] = binding
	}
	missing := make([]string, 0)
	for _, name := range names {
		if strings.HasSuffix(name, models.HostBindingSuffix) {
			continue
		}
		if _, ok := bindings[name]; !ok {
			missing = append(missing, name)
		}
	}
	source := models.NewHostBoundKeySource(func(name string) ([]byte, error) {
		return bundle.Bytes(name)
	}, bindings)
	return &workerModelKeySource{source: source, bundle: bundle, missing: missing}, nil
}

// Key implements models.KeySource.
func (k *workerModelKeySource) Key(name, baseURL string) (models.Secret, error) {
	if k == nil || k.source == nil {
		return models.Secret{}, &models.Error{Code: models.CodeModelKeyUnavailable}
	}
	return k.source.Key(name, baseURL)
}

// MissingHostBindings returns the sorted names of worker keys that have no
// sealed `<key_name>_hosts` value. Rule checks still run; LLM checks using
// such a key fail closed with model_host_not_allowed.
func (k *workerModelKeySource) MissingHostBindings() []string {
	if k == nil {
		return nil
	}
	return append([]string(nil), k.missing...)
}

// Destroy clears and forgets the decrypted bundle.
func (k *workerModelKeySource) Destroy() {
	if k == nil || k.bundle == nil {
		return
	}
	k.bundle.Destroy()
	k.bundle = nil
}

// writeMissingHostBindingWarnings logs one warning per key without a binding,
// naming only the key name (never key material or host list content).
func writeMissingHostBindingWarnings(w io.Writer, keys []string) {
	if w == nil {
		return
	}
	for _, key := range keys {
		fmt.Fprintf(w, "mc worker: warning: model key %s has no host binding (%s%s); LLM checks using it will fail with model_host_not_allowed\n",
			key, key, models.HostBindingSuffix)
	}
}
