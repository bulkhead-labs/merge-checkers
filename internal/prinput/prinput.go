// Package prinput holds the canonical PR input manifest types and their strict
// decoders, shared by ingest (which writes manifests) and the read API (which
// renders verified PR content). Every decoder rejects non-canonical JSON,
// unknown or missing fields, wrong JSON types and semantics inconsistent with
// the manifest contract; callers fail closed on any error.
package prinput

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// ManifestV is the canonical manifest version.
const ManifestV = 1

// Limits records every cap in effect when the input manifest was built.
type Limits struct {
	MaxFiles     int   `json:"max_files"`
	MaxDiffBytes int64 `json:"max_diff_bytes"`
	MaxFileBytes int64 `json:"max_file_bytes"`
	MaxBaseFiles int   `json:"max_base_files"`
	MaxBaseBytes int64 `json:"max_base_bytes"`
	MaxLinks     int   `json:"max_links"`
	MaxLinkHops  int   `json:"max_link_hops"`
	MaxCommits   int   `json:"max_commits"`
}

// DiffRef describes the recorded diff input.
type DiffRef struct {
	Blob  *string `json:"blob"`
	Bytes int64   `json:"bytes"`
	State string  `json:"state"`
}

// TextRef describes the PR title/body blob. It is always untrusted.
type TextRef struct {
	Blob      string `json:"blob"`
	Untrusted bool   `json:"untrusted"`
}

// FileRef describes one base-side file snapshot.
type FileRef struct {
	Path  string  `json:"path"`
	Blob  *string `json:"blob"`
	Bytes int64   `json:"bytes"`
	State string  `json:"state"`
}

// Manifest is the canonical JCS document hashed into pr.input.input_hash.
type Manifest struct {
	V             int       `json:"v"`
	Repo          string    `json:"repo"`
	PR            int64     `json:"pr"`
	Head          string    `json:"head"`
	Base          string    `json:"base"`
	MergeBase     string    `json:"merge_base"`
	PolicyHash    string    `json:"policy_hash"`
	Snapshot      string    `json:"snapshot"`
	Diff          DiffRef   `json:"diff"`
	Text          TextRef   `json:"text"`
	Files         []FileRef `json:"files"`
	LinksPrefixes []string  `json:"links_prefixes"`
	Limits        Limits    `json:"limits"`
	Complete      bool      `json:"complete"`
	Readable      bool      `json:"readable"`
	Reasons       []string  `json:"reasons"`
}

// Diff states.
const (
	DiffStateOK          = "ok"
	DiffStateBinary      = "binary"
	DiffStateTooLarge    = "too_large"
	DiffStateUnavailable = "unavailable"
)

// Base file states.
const (
	FileStateOK        = "ok"
	FileStateBinary    = "binary"
	FileStateTooLarge  = "too_large"
	FileStateBudget    = "budget"
	FileStateSymlink   = "symlink"
	FileStateSubmodule = "submodule"
	FileStateMissing   = "missing"
)

// PR text is the canonical blob payload for a PR title and body.
type PRText struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// Finding is one path-rule finding decoded from a check run's raw output.
type Finding struct {
	Check      string `json:"Check"`
	Kind       string `json:"Kind"`
	Side       string `json:"Side"`
	Status     string `json:"Status"`
	Path       string `json:"Path"`
	Normalized string `json:"Normalized"`
	Protected  string `json:"Protected"`
	Line       int64  `json:"Line"`
	Message    string `json:"Message"`
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validDigest(s string) bool { return isLowerHex(s, 64) }

// canonicalJSON parses data only if it is valid canonical RFC 8785 JSON with
// no duplicate keys, floats, trailing data or invalid UTF-8.
func canonicalObject(data []byte) (map[string]any, error) {
	canon, err := jcs.Canonicalize(data)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canon, data) {
		return nil, errors.New("not canonical JCS")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("not a JSON object")
	}
	return obj, nil
}

func exactKeys(obj map[string]any, required []string) error {
	if len(obj) != len(required) {
		return fmt.Errorf("object has %d fields, want exactly %d", len(obj), len(required))
	}
	for _, key := range required {
		if _, ok := obj[key]; !ok {
			return fmt.Errorf("missing field %q", key)
		}
	}
	return nil
}

func reqString(obj map[string]any, key string) (string, error) {
	v, ok := obj[key]
	if !ok {
		return "", fmt.Errorf("missing field %q", key)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("field %q must be a JSON string", key)
	}
	return s, nil
}

func reqBool(obj map[string]any, key string) (bool, error) {
	v, ok := obj[key]
	if !ok {
		return false, fmt.Errorf("missing field %q", key)
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("field %q must be a JSON boolean", key)
	}
	return b, nil
}

func reqInt(obj map[string]any, key string) (int64, error) {
	v, ok := obj[key]
	if !ok {
		return 0, fmt.Errorf("missing field %q", key)
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("field %q must be a JSON integer", key)
	}
	i, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("field %q must be a JSON integer", key)
	}
	return i, nil
}

func reqStringArray(obj map[string]any, key string) ([]string, error) {
	v, ok := obj[key]
	if !ok {
		return nil, fmt.Errorf("missing field %q", key)
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("field %q must be a JSON array", key)
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("field %q must be a JSON array of strings", key)
		}
		out = append(out, s)
	}
	return out, nil
}

func reqObject(obj map[string]any, key string) (map[string]any, error) {
	v, ok := obj[key]
	if !ok {
		return nil, fmt.Errorf("missing field %q", key)
	}
	sub, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("field %q must be a JSON object", key)
	}
	return sub, nil
}

func reqArray(obj map[string]any, key string) ([]any, error) {
	v, ok := obj[key]
	if !ok {
		return nil, fmt.Errorf("missing field %q", key)
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("field %q must be a JSON array", key)
	}
	return arr, nil
}

func optDigest(obj map[string]any, key string) (*string, error) {
	v, ok := obj[key]
	if !ok {
		return nil, fmt.Errorf("missing field %q", key)
	}
	if v == nil {
		return nil, nil
	}
	s, ok := v.(string)
	if !ok || !validDigest(s) {
		return nil, fmt.Errorf("field %q must be null or a 64-hex digest", key)
	}
	return &s, nil
}

// DecodeManifest strictly decodes a canonical manifest blob and validates its
// structure. Any error means the caller must fail closed.
func DecodeManifest(data []byte) (Manifest, error) {
	obj, err := canonicalObject(data)
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	required := []string{
		"v", "repo", "pr", "head", "base", "merge_base", "policy_hash", "snapshot",
		"diff", "text", "files", "links_prefixes", "limits", "complete", "readable", "reasons",
	}
	if err := exactKeys(obj, required); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	var m Manifest
	v, err := reqInt(obj, "v")
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if v != ManifestV {
		return Manifest{}, fmt.Errorf("manifest: unsupported version %d", v)
	}
	m.V = int(v)
	if m.Repo, err = reqString(obj, "repo"); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if m.PR, err = reqInt(obj, "pr"); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if m.Head, err = reqString(obj, "head"); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if m.Base, err = reqString(obj, "base"); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if m.MergeBase, err = reqString(obj, "merge_base"); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if m.PolicyHash, err = reqString(obj, "policy_hash"); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if m.Snapshot, err = reqString(obj, "snapshot"); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if m.Complete, err = reqBool(obj, "complete"); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if m.Readable, err = reqBool(obj, "readable"); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}

	diffObj, err := reqObject(obj, "diff")
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if err := exactKeys(diffObj, []string{"blob", "bytes", "state"}); err != nil {
		return Manifest{}, fmt.Errorf("manifest.diff: %w", err)
	}
	if m.Diff.Blob, err = optDigest(diffObj, "blob"); err != nil {
		return Manifest{}, fmt.Errorf("manifest.diff: %w", err)
	}
	if m.Diff.Bytes, err = reqInt(diffObj, "bytes"); err != nil {
		return Manifest{}, fmt.Errorf("manifest.diff: %w", err)
	}
	if m.Diff.State, err = reqString(diffObj, "state"); err != nil {
		return Manifest{}, fmt.Errorf("manifest.diff: %w", err)
	}

	textObj, err := reqObject(obj, "text")
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if err := exactKeys(textObj, []string{"blob", "untrusted"}); err != nil {
		return Manifest{}, fmt.Errorf("manifest.text: %w", err)
	}
	if m.Text.Blob, err = reqString(textObj, "blob"); err != nil {
		return Manifest{}, fmt.Errorf("manifest.text: %w", err)
	}
	if m.Text.Untrusted, err = reqBool(textObj, "untrusted"); err != nil {
		return Manifest{}, fmt.Errorf("manifest.text: %w", err)
	}

	filesArr, err := reqArray(obj, "files")
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	m.Files = make([]FileRef, 0, len(filesArr))
	for i, raw := range filesArr {
		fileObj, ok := raw.(map[string]any)
		if !ok {
			return Manifest{}, fmt.Errorf("manifest.files[%d]: must be a JSON object", i)
		}
		if err := exactKeys(fileObj, []string{"path", "blob", "bytes", "state"}); err != nil {
			return Manifest{}, fmt.Errorf("manifest.files[%d]: %w", i, err)
		}
		var f FileRef
		if f.Path, err = reqString(fileObj, "path"); err != nil {
			return Manifest{}, fmt.Errorf("manifest.files[%d]: %w", i, err)
		}
		if f.Blob, err = optDigest(fileObj, "blob"); err != nil {
			return Manifest{}, fmt.Errorf("manifest.files[%d]: %w", i, err)
		}
		if f.Bytes, err = reqInt(fileObj, "bytes"); err != nil {
			return Manifest{}, fmt.Errorf("manifest.files[%d]: %w", i, err)
		}
		if f.State, err = reqString(fileObj, "state"); err != nil {
			return Manifest{}, fmt.Errorf("manifest.files[%d]: %w", i, err)
		}
		m.Files = append(m.Files, f)
	}

	if m.LinksPrefixes, err = reqStringArray(obj, "links_prefixes"); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}

	limitsObj, err := reqObject(obj, "limits")
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if err := exactKeys(limitsObj, []string{
		"max_files", "max_diff_bytes", "max_file_bytes", "max_base_files",
		"max_base_bytes", "max_links", "max_link_hops", "max_commits",
	}); err != nil {
		return Manifest{}, fmt.Errorf("manifest.limits: %w", err)
	}
	intField := func(key string, dst *int) error {
		n, err := reqInt(limitsObj, key)
		if err != nil {
			return err
		}
		if n < 0 || n > 1<<53 {
			return fmt.Errorf("field %q is out of range", key)
		}
		*dst = int(n)
		return nil
	}
	if err := intField("max_files", &m.Limits.MaxFiles); err != nil {
		return Manifest{}, fmt.Errorf("manifest.limits: %w", err)
	}
	if m.Limits.MaxDiffBytes, err = reqInt(limitsObj, "max_diff_bytes"); err != nil {
		return Manifest{}, fmt.Errorf("manifest.limits: %w", err)
	}
	if m.Limits.MaxFileBytes, err = reqInt(limitsObj, "max_file_bytes"); err != nil {
		return Manifest{}, fmt.Errorf("manifest.limits: %w", err)
	}
	if err := intField("max_base_files", &m.Limits.MaxBaseFiles); err != nil {
		return Manifest{}, fmt.Errorf("manifest.limits: %w", err)
	}
	if m.Limits.MaxBaseBytes, err = reqInt(limitsObj, "max_base_bytes"); err != nil {
		return Manifest{}, fmt.Errorf("manifest.limits: %w", err)
	}
	if err := intField("max_links", &m.Limits.MaxLinks); err != nil {
		return Manifest{}, fmt.Errorf("manifest.limits: %w", err)
	}
	if err := intField("max_link_hops", &m.Limits.MaxLinkHops); err != nil {
		return Manifest{}, fmt.Errorf("manifest.limits: %w", err)
	}
	if err := intField("max_commits", &m.Limits.MaxCommits); err != nil {
		return Manifest{}, fmt.Errorf("manifest.limits: %w", err)
	}
	if m.Limits.MaxDiffBytes < 0 || m.Limits.MaxFileBytes < 0 || m.Limits.MaxBaseBytes < 0 {
		return Manifest{}, errors.New("manifest.limits: negative byte limit")
	}

	if m.Reasons, err = reqStringArray(obj, "reasons"); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}

	if err := validateManifest(m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func validateManifest(m Manifest) error {
	if m.Repo == "" || len(m.Repo) > 255 {
		return errors.New("manifest: invalid repo")
	}
	if m.PR < 1 || m.PR > 1<<53 {
		return errors.New("manifest: pr out of range")
	}
	if m.Head == "" || len(m.Head) > 128 || m.Base == "" || len(m.Base) > 128 || len(m.MergeBase) > 128 {
		return errors.New("manifest: invalid head, base or merge_base")
	}
	if m.PolicyHash != "" && !isLowerHex(m.PolicyHash, 64) {
		return errors.New("manifest: invalid policy_hash")
	}
	if !validDigest(m.Snapshot) {
		return errors.New("manifest: invalid snapshot digest")
	}
	if !validDigest(m.Text.Blob) {
		return errors.New("manifest: invalid text blob digest")
	}
	if !m.Text.Untrusted {
		return errors.New("manifest: PR text must be marked untrusted")
	}
	switch m.Diff.State {
	case DiffStateOK, DiffStateBinary:
		if m.Diff.Blob == nil || !validDigest(*m.Diff.Blob) || m.Diff.Bytes < 0 {
			return errors.New("manifest: diff state requires a valid blob digest and byte count")
		}
	case DiffStateTooLarge, DiffStateUnavailable:
		if m.Diff.Blob != nil || m.Diff.Bytes != 0 {
			return errors.New("manifest: diff state must not reference a blob")
		}
	default:
		return errors.New("manifest: invalid diff state")
	}
	for i, f := range m.Files {
		if f.Path == "" || len(f.Path) > 64*1024 {
			return fmt.Errorf("manifest.files[%d]: invalid path", i)
		}
		if f.Bytes < 0 || f.Bytes > 1<<53 {
			return fmt.Errorf("manifest.files[%d]: invalid bytes", i)
		}
		switch f.State {
		case FileStateOK, FileStateBinary, FileStateTooLarge, FileStateBudget,
			FileStateSymlink, FileStateSubmodule, FileStateMissing:
		default:
			return fmt.Errorf("manifest.files[%d]: invalid state", i)
		}
		if f.Blob != nil && !validDigest(*f.Blob) {
			return fmt.Errorf("manifest.files[%d]: invalid blob digest", i)
		}
	}
	for i, r := range m.Reasons {
		if r == "" {
			return errors.New("manifest: empty reason")
		}
		if i > 0 && !(m.Reasons[i-1] < r) {
			return errors.New("manifest: reasons must be sorted and unique")
		}
	}
	return nil
}

// DecodeText strictly decodes the canonical PR text blob into title and body.
// The strings are returned as stored (callers sanitize for display).
func DecodeText(data []byte) (PRText, error) {
	obj, err := canonicalObject(data)
	if err != nil {
		return PRText{}, fmt.Errorf("pr text: %w", err)
	}
	if err := exactKeys(obj, []string{"title", "body"}); err != nil {
		return PRText{}, fmt.Errorf("pr text: %w", err)
	}
	var out PRText
	if out.Title, err = reqString(obj, "title"); err != nil {
		return PRText{}, fmt.Errorf("pr text: %w", err)
	}
	if out.Body, err = reqString(obj, "body"); err != nil {
		return PRText{}, fmt.Errorf("pr text: %w", err)
	}
	return out, nil
}

// DecodePathruleOutput strictly decodes a path-rule check output blob. ok is
// false for any other JSON shape (including non-path-rule check output), in
// which case the caller falls back to rendering the raw output text.
func DecodePathruleOutput(data []byte) ([]Finding, bool) {
	obj, err := canonicalObject(data)
	if err != nil {
		return nil, false
	}
	if err := exactKeys(obj, []string{"Outcome", "Findings"}); err != nil {
		return nil, false
	}
	outcome, err := reqString(obj, "Outcome")
	if err != nil {
		return nil, false
	}
	switch outcome {
	case "pass", "deny", "error":
	default:
		return nil, false
	}
	rawFindings, ok := obj["Findings"]
	if !ok {
		return nil, false
	}
	if rawFindings == nil {
		return []Finding{}, true
	}
	arr, ok := rawFindings.([]any)
	if !ok {
		return nil, false
	}
	findings := make([]Finding, 0, len(arr))
	fields := []string{"Check", "Kind", "Side", "Status", "Path", "Normalized", "Protected", "Line", "Message"}
	for i, raw := range arr {
		fobj, ok := raw.(map[string]any)
		if !ok {
			return nil, false
		}
		if err := exactKeys(fobj, fields); err != nil {
			return nil, false
		}
		var f Finding
		var ferr error
		if f.Check, ferr = reqString(fobj, "Check"); ferr != nil {
			return nil, false
		}
		if f.Kind, ferr = reqString(fobj, "Kind"); ferr != nil {
			return nil, false
		}
		if f.Side, ferr = reqString(fobj, "Side"); ferr != nil {
			return nil, false
		}
		if f.Status, ferr = reqString(fobj, "Status"); ferr != nil {
			return nil, false
		}
		if f.Path, ferr = reqString(fobj, "Path"); ferr != nil {
			return nil, false
		}
		if f.Normalized, ferr = reqString(fobj, "Normalized"); ferr != nil {
			return nil, false
		}
		if f.Protected, ferr = reqString(fobj, "Protected"); ferr != nil {
			return nil, false
		}
		if f.Line, ferr = reqInt(fobj, "Line"); ferr != nil || f.Line < 0 || f.Line > 1<<53 {
			return nil, false
		}
		if f.Message, ferr = reqString(fobj, "Message"); ferr != nil {
			return nil, false
		}
		if i > 1<<20 {
			return nil, false
		}
		findings = append(findings, f)
	}
	return findings, true
}
