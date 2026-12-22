//go:build mirrore2e

package mirror

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// evidence records allowlisted, sanitized e2e evidence only. It never copies
// SOPS files, age identities, CA private keys, compose env, ClickHouse config
// or raw process environments. finalize scans the serialized bytes for every
// generated secret/key/body value and generic secret patterns and withholds
// the artifact if anything matches.
type evidence struct {
	r     *runEnv
	mu    sync.Mutex
	doc   map[string]any
	extra []string
	done  bool
}

func newEvidence(r *runEnv) *evidence {
	return &evidence{
		r: r,
		doc: map[string]any{
			"schema": "mc-mirror-e2e-evidence-v1",
			"run_id": r.runID,
			"org":    r.org,
			"bucket": r.bucket,
			"prefix": r.prefix,
		},
	}
}

func (e *evidence) set(key string, value any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.doc[key] = value
}

func (e *evidence) addForbidden(values ...string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, v := range values {
		if v != "" {
			e.extra = append(e.extra, v)
		}
	}
}

var genericSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`AGE-SECRET-KEY-[A-Z0-9]+`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`MINIO_ROOT_PASSWORD=`),
	regexp.MustCompile(`"secretKey"\s*:`),
	regexp.MustCompile(`mct_[A-Za-z0-9_-]{20,}`),
}

func (e *evidence) scan(data []byte) error {
	text := string(data)
	e.mu.Lock()
	secrets := append([]string(nil), e.r.secrets...)
	extra := append([]string(nil), e.extra...)
	e.mu.Unlock()
	for _, secret := range append(secrets, extra...) {
		if len(secret) < 6 {
			continue
		}
		if strings.Contains(text, secret) {
			return fmt.Errorf("evidence contains a secret or event body value")
		}
	}
	for _, re := range genericSecretPatterns {
		if re.MatchString(text) {
			return fmt.Errorf("evidence matches generic secret pattern %s", re.String())
		}
	}
	return nil
}

func (e *evidence) finalize(t *testing.T) {
	e.mu.Lock()
	if e.done {
		e.mu.Unlock()
		return
	}
	e.done = true
	e.mu.Unlock()

	e.mu.Lock()
	data, err := json.MarshalIndent(e.doc, "", "  ")
	e.mu.Unlock()
	if err != nil {
		t.Errorf("encode mirror e2e evidence: %v", err)
		return
	}
	if err := e.scan(data); err != nil {
		t.Errorf("mirror e2e evidence withheld: %v", err)
		return
	}
	dir := filepath.Join(e.r.root, ".mc", "e2e-artifacts", "mirror-"+e.r.runID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Errorf("create evidence dir: %v", err)
		return
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Errorf("chmod evidence dir: %v", err)
		return
	}
	path := filepath.Join(dir, "evidence.json")
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Errorf("write evidence: %v", err)
		return
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Errorf("chmod evidence: %v", err)
		return
	}
	t.Logf("mirror e2e evidence written: %s", path)
}
