package secrets

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Leak scanner pattern names.
const (
	PatternPEMHeader    = "pem-header"
	PatternPrivateKey   = "private-key"
	PatternAgeSecretKey = "age-secret-key"
)

// Finding reports one suspected secret marker at a file path or environment
// variable name. It never holds the matching value.
type Finding struct {
	Path    string
	Pattern string
}

var (
	pemBeginMarker     = []byte("-----BEGIN")
	ageArmorBegin      = []byte("-----BEGIN AGE ENCRYPTED FILE-----")
	privateKeyMarker   = []byte("PRIVATE KEY-----")
	ageSecretKeyMarker = []byte("AGE-SECRET-KEY-")
)

// ScanDir walks root and reports files containing private-key or age-secret
// markers. allow, when non-nil, receives the slash-separated relative path
// and pattern name and may suppress a finding.
func ScanDir(root string, allow func(rel, pattern string) bool) ([]Finding, error) {
	var findings []Finding
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		for _, pattern := range scanBytes(data) {
			if allow != nil && allow(rel, pattern) {
				continue
			}
			findings = append(findings, Finding{Path: rel, Pattern: pattern})
		}
		return nil
	})
	return findings, err
}

// ScanEnv reports environment entries whose values contain private-key or
// age-secret markers. Findings name the variable, never its value.
func ScanEnv(env []string) []Finding {
	var findings []Finding
	for _, entry := range env {
		name, value, ok := strings.Cut(entry, "=")
		if !ok {
			name = "<env>"
			value = entry
		}
		if name == "" {
			name = "<env>"
		}
		for _, pattern := range scanBytes([]byte(value)) {
			findings = append(findings, Finding{Path: name, Pattern: pattern})
		}
	}
	return findings
}

func scanBytes(data []byte) []string {
	var out []string
	if bytes.Contains(data, privateKeyMarker) {
		out = append(out, PatternPrivateKey)
	}
	if hasPEMHeader(data) {
		out = append(out, PatternPEMHeader)
	}
	if bytes.Contains(data, ageSecretKeyMarker) {
		out = append(out, PatternAgeSecretKey)
	}
	return out
}

func hasPEMHeader(data []byte) bool {
	for len(data) > 0 {
		idx := bytes.Index(data, pemBeginMarker)
		if idx < 0 {
			return false
		}
		data = data[idx:]
		if bytes.HasPrefix(data, ageArmorBegin) {
			data = data[len(ageArmorBegin):]
			continue
		}
		return true
	}
	return false
}
