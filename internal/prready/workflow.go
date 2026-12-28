// Package prready implements the PR readiness checks behind `make pr-ready`.
package prready

import (
	"errors"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

// E2EWorkflowPath is the repository-relative path of the workflow whose
// on.push.paths list is the single e2e path filter.
const E2EWorkflowPath = ".github/workflows/e2e.yml"

// ParsePathFilter reads on.push.paths from the e2e workflow document. That is
// the only copy of the path list: pull_request runs on every PR and uses the
// same list to decide whether the browser tests are needed, and pushes to main
// are filtered by GitHub from it. Every pattern must be one the matcher
// supports, otherwise it fails closed.
func ParsePathFilter(data []byte) ([]string, error) {
	var raw any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse workflow: %w", err)
	}
	doc, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("workflow is not a mapping")
	}
	onRaw, ok := doc["on"]
	if !ok {
		return nil, errors.New("missing on trigger")
	}
	onMap, ok := onRaw.(map[string]any)
	if !ok {
		return nil, errors.New("on trigger is not a mapping")
	}
	pushRaw, ok := onMap["push"]
	if !ok {
		return nil, errors.New("missing on.push trigger")
	}
	pushMap, ok := pushRaw.(map[string]any)
	if !ok {
		return nil, errors.New("on.push is not a mapping")
	}
	pathsRaw, ok := pushMap["paths"]
	if !ok {
		return nil, errors.New("missing on.push.paths")
	}
	list, ok := pathsRaw.([]any)
	if !ok {
		return nil, errors.New("on.push.paths is not a list")
	}
	if len(list) == 0 {
		return nil, errors.New("on.push.paths is empty")
	}
	patterns := make([]string, 0, len(list))
	for i, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("on.push.paths[%d] is not a string", i)
		}
		if err := ValidatePattern(s); err != nil {
			return nil, err
		}
		patterns = append(patterns, s)
	}
	return patterns, nil
}

// ValidatePattern rejects pattern syntax the matcher does not implement, so an
// unsupported path filter fails closed instead of silently skipping e2e.
func ValidatePattern(pattern string) error {
	if pattern == "" {
		return fmt.Errorf("unsupported path pattern %q: empty", pattern)
	}
	if strings.HasPrefix(pattern, "!") {
		return fmt.Errorf("unsupported path pattern %q: negation is not supported", pattern)
	}
	if strings.HasPrefix(pattern, "/") {
		return fmt.Errorf("unsupported path pattern %q: leading slash is not supported", pattern)
	}
	if strings.Contains(pattern, "..") {
		return fmt.Errorf("unsupported path pattern %q: parent directory is not supported", pattern)
	}
	for _, r := range pattern {
		switch r {
		case '?', '+', '[', ']', '{', '}', '\\':
			return fmt.Errorf("unsupported path pattern %q: character %q is not supported", pattern, string(r))
		}
	}
	return nil
}

// MatchPath reports whether path matches an e2e path-filter pattern. It
// supports exact paths, `*` (any run of non-`/` characters) and `**` (any run
// including `/`).
func MatchPath(pattern, path string) bool {
	return globMatch(pattern, path)
}

// FirstMatch returns the first pattern that matches path.
func FirstMatch(patterns []string, path string) (string, bool) {
	for _, pattern := range patterns {
		if MatchPath(pattern, path) {
			return pattern, true
		}
	}
	return "", false
}

// PathMatch pairs a changed path with the path-filter pattern it matched.
type PathMatch struct {
	Path    string
	Pattern string
}

// MatchPaths returns one PathMatch for each changed file that matches a
// pattern, in changed-file order.
func MatchPaths(patterns, files []string) []PathMatch {
	var matches []PathMatch
	for _, file := range files {
		if pattern, ok := FirstMatch(patterns, file); ok {
			matches = append(matches, PathMatch{Path: file, Pattern: pattern})
		}
	}
	return matches
}

func globMatch(pattern, path string) bool {
	if pattern == "" {
		return path == ""
	}
	if strings.HasPrefix(pattern, "**") {
		rest := pattern[2:]
		if strings.HasPrefix(rest, "/") {
			// `**/` also matches zero directories.
			if globMatch(rest[1:], path) {
				return true
			}
		}
		for i := 0; i <= len(path); i++ {
			if globMatch(rest, path[i:]) {
				return true
			}
		}
		return false
	}
	if pattern[0] == '*' {
		rest := pattern[1:]
		for i := 0; i <= len(path); i++ {
			if globMatch(rest, path[i:]) {
				return true
			}
			if i == len(path) || path[i] == '/' {
				break
			}
		}
		return false
	}
	if path == "" || pattern[0] != path[0] {
		return false
	}
	return globMatch(pattern[1:], path[1:])
}
