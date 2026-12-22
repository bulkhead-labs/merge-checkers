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
// or raw process environments. finalize scans the serialized bytes and the
// JSON-decoded string values they contain for every generated
// secret/key/body value (raw, escaped and decoded) and generic secret
// patterns, and withholds the artifact if anything matches.
type evidence struct {
	r     *runEnv
	mu    sync.Mutex
	doc   map[string]any
	extra []string
	done  bool
}

type errorReporter interface {
	Errorf(format string, args ...any)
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

// collectJSONStrings walks all JSON string values and object keys so secrets
// or event bodies containing quotes/backslashes are checked in their decoded
// form, not only as JSON-escaped text inside the marshaled artifact.
func collectJSONStrings(v any, out *[]string) {
	switch typed := v.(type) {
	case string:
		*out = append(*out, typed)
	case []any:
		for _, item := range typed {
			collectJSONStrings(item, out)
		}
	case map[string]any:
		for k, val := range typed {
			*out = append(*out, k)
			collectJSONStrings(val, out)
		}
	}
}

func (e *evidence) scan(data []byte) error {
	texts := []string{string(data)}
	var decoded any
	if err := json.Unmarshal(data, &decoded); err == nil {
		collectJSONStrings(decoded, &texts)
	}
	e.mu.Lock()
	secrets := append([]string(nil), e.r.secrets...)
	extra := append([]string(nil), e.extra...)
	e.mu.Unlock()
	raw := string(data)
	for _, secret := range append(secrets, extra...) {
		if len(secret) < 6 {
			continue
		}
		for _, text := range texts {
			if strings.Contains(text, secret) {
				return fmt.Errorf("evidence contains a secret or event body value")
			}
		}
		// Also check the JSON-escaped form directly against the raw artifact
		// bytes (defense in depth for non-object or hand-built payloads).
		if escaped, err := json.Marshal(secret); err == nil && len(escaped) >= 2 {
			if strings.Contains(raw, string(escaped[1:len(escaped)-1])) {
				return fmt.Errorf("evidence contains a JSON-escaped secret or event body value")
			}
		}
	}
	for _, re := range genericSecretPatterns {
		for _, text := range texts {
			if re.MatchString(text) {
				return fmt.Errorf("evidence matches generic secret pattern %s", re.String())
			}
		}
	}
	return nil
}

func (e *evidence) finalize(rep errorReporter) {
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
		rep.Errorf("encode mirror e2e evidence: %v", err)
		return
	}
	if err := e.scan(data); err != nil {
		rep.Errorf("mirror e2e evidence withheld: %v", err)
		return
	}
	dir := filepath.Join(e.r.root, ".mc", "e2e-artifacts", "mirror-"+e.r.runID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		rep.Errorf("create evidence dir: %v", err)
		return
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		rep.Errorf("chmod evidence dir: %v", err)
		return
	}
	path := filepath.Join(dir, "evidence.json")
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		rep.Errorf("write evidence: %v", err)
		return
	}
	if err := os.Chmod(path, 0o600); err != nil {
		rep.Errorf("chmod evidence: %v", err)
		return
	}
	if t, ok := rep.(*testing.T); ok {
		t.Logf("mirror e2e evidence written: %s", path)
	}
}

type recordingReporter struct {
	errors []string
}

func (r *recordingReporter) Errorf(format string, args ...any) {
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

// TestS_115_5EvidenceScanRejectsInjectedSecret is the negative test for the
// evidence scanner: generated secrets, canaries, event bodies containing JSON
// quotes/escapes and generic secretKey patterns must each cause the artifact
// to be withheld (no file written), while a clean evidence document is still
// written.
func TestS_115_5EvidenceScanRejectsInjectedSecret(t *testing.T) {
	const (
		secret = "generated-secret-abc123"
		canary = "mc-mirror-body-canary-deadbeef"
		body   = `{"v":1,"org":"acme","seq":1,"type":"decision.made","payload":{"outcome":"held"}}`
	)
	newEnv := func(root string) *runEnv {
		return &runEnv{
			root:    root,
			runID:   "scan-neg",
			org:     "acme",
			bucket:  "mc-mirror-e2e-scan",
			prefix:  "mirror-e2e",
			secrets: []string{secret, canary},
		}
	}
	artifactPath := func(root string) string {
		return filepath.Join(root, ".mc", "e2e-artifacts", "mirror-scan-neg", "evidence.json")
	}
	cases := []struct {
		name    string
		inject  func(*evidence)
		wantErr string
	}{
		{
			name: "generated secret",
			inject: func(e *evidence) {
				e.set("injected_secret", secret)
			},
			wantErr: "secret or event body",
		},
		{
			name: "body canary",
			inject: func(e *evidence) {
				e.set("injected_canary", canary)
			},
			wantErr: "secret or event body",
		},
		{
			name: "event body with JSON quotes and escapes",
			inject: func(e *evidence) {
				e.addForbidden(body)
				e.set("injected_body", map[string]any{"nested": []string{body}})
			},
			wantErr: "secret or event body",
		},
		{
			name: "generic secretKey JSON in decoded string",
			inject: func(e *evidence) {
				e.set("injected_generic", `{"secretKey": "not-a-real-key"}`)
			},
			wantErr: "generic secret pattern",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			e := newEvidence(newEnv(root))
			tc.inject(e)
			rec := &recordingReporter{}
			e.finalize(rec)
			if len(rec.errors) == 0 {
				t.Fatalf("evidence finalize did not withhold injected evidence")
			}
			if !strings.Contains(strings.Join(rec.errors, "\n"), tc.wantErr) {
				t.Fatalf("evidence finalize errors = %v, want %q", rec.errors, tc.wantErr)
			}
			if _, err := os.Stat(artifactPath(root)); !os.IsNotExist(err) {
				t.Fatalf("withheld evidence file exists (stat err=%v)", err)
			}
		})
	}
	t.Run("clean evidence is written", func(t *testing.T) {
		root := t.TempDir()
		e := newEvidence(newEnv(root))
		e.set("clean", map[string]any{"row_count": 22, "status": "ok"})
		rec := &recordingReporter{}
		e.finalize(rec)
		if len(rec.errors) != 0 {
			t.Fatalf("clean evidence finalize errors: %v", rec.errors)
		}
		data, err := os.ReadFile(artifactPath(root))
		if err != nil {
			t.Fatalf("read clean evidence: %v", err)
		}
		if !strings.Contains(string(data), `"row_count": 22`) {
			t.Fatalf("clean evidence missing expected content")
		}
	})
}
