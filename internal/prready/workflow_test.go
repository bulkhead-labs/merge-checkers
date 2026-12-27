package prready

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const testE2EYAML = `name: e2e
on:
  pull_request:
    branches: [main]
    paths:
      - 'web/**'
      - 'Makefile'
  push:
    branches: [main]
    paths:
      - 'docs/**'
`

func TestS_278_4_ParsePathFilterRealWorkflow(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "e2e.yml"))
	if err != nil {
		t.Fatalf("read real e2e.yml: %v", err)
	}
	patterns, err := ParsePathFilter(data)
	if err != nil {
		t.Fatalf("ParsePathFilter(real e2e.yml): %v", err)
	}
	if len(patterns) != 30 {
		t.Fatalf("ParsePathFilter(real e2e.yml) returned %d patterns, want 30: %v", len(patterns), patterns)
	}
	for _, want := range []string{"web/**", "Makefile", ".github/workflows/**", "go.mod", "cmd/mc/**"} {
		found := false
		for _, pattern := range patterns {
			if pattern == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("real e2e.yml path filter missing %q", want)
		}
	}
}

func TestS_278_4_ParsePathFilterUsesPullRequestPaths(t *testing.T) {
	patterns, err := ParsePathFilter([]byte(testE2EYAML))
	if err != nil {
		t.Fatalf("ParsePathFilter: %v", err)
	}
	if len(patterns) != 2 || patterns[0] != "web/**" || patterns[1] != "Makefile" {
		t.Fatalf("ParsePathFilter = %v, want pull_request paths [web/** Makefile]", patterns)
	}
}

func TestS_278_4_ParsePathFilterErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
		want string
	}{
		{"invalid yaml", "on: [\n", "parse workflow"},
		{"not mapping", "- a\n- b\n", "not a mapping"},
		{"missing on", "name: e2e\n", "missing on trigger"},
		{"missing pull_request", "on:\n  push:\n    paths: ['a']\n", "missing on.pull_request"},
		{"missing paths", "on:\n  pull_request:\n    branches: [main]\n", "missing on.pull_request.paths"},
		{"paths not list", "on:\n  pull_request:\n    paths: 'web/**'\n", "not a list"},
		{"empty paths", "on:\n  pull_request:\n    paths: []\n", "empty"},
		{"non-string path", "on:\n  pull_request:\n    paths: [1]\n", "not a string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePathFilter([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("ParsePathFilter(%s) succeeded, want error containing %q", tc.name, tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ParsePathFilter(%s) error = %q, want %q", tc.name, err, tc.want)
			}
		})
	}
}

func TestS_278_4_MatchPath(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		path    string
		want    bool
	}{
		{"Makefile", "Makefile", true},
		{"Makefile", "sub/Makefile", false},
		{"Makefile", "Makefile.bak", false},
		{"web/**", "web/src/App.tsx", true},
		{"web/**", "web/index.html", true},
		{"web/**", "other/web/index.html", false},
		{"internal/webui/**", "internal/webui/assets/index.html", true},
		{"**", "anything/at/all.go", true},
		{"*.md", "README.md", true},
		{"*.md", "docs/README.md", false},
		{"web/*.tsx", "web/App.tsx", true},
		{"web/*.tsx", "web/src/App.tsx", false},
		{"**/foo.txt", "foo.txt", true},
		{"**/foo.txt", "a/b/foo.txt", true},
		{"a/**/b", "a/b", true},
		{"a/**/b", "a/x/y/b", true},
		{"a/**/b", "a/x/c", false},
	} {
		if got := MatchPath(tc.pattern, tc.path); got != tc.want {
			t.Errorf("MatchPath(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

func TestS_278_4_ParsePathFilterRejectsUnsupportedPatterns(t *testing.T) {
	for _, pattern := range []string{
		"!web/**",
		"?",
		"web/?.tsx",
		"+web/**",
		"web/[ab].tsx",
		"web/{a,b}.tsx",
		"/web/**",
		"../secret",
		"web\\app.tsx",
		"",
	} {
		t.Run(pattern, func(t *testing.T) {
			yaml := "on:\n  pull_request:\n    paths:\n      - '" + strings.ReplaceAll(pattern, "'", "''") + "'\n"
			_, err := ParsePathFilter([]byte(yaml))
			if err == nil {
				t.Fatalf("ParsePathFilter accepted unsupported pattern %q", pattern)
			}
			if pattern != "" && !strings.Contains(err.Error(), strconv.Quote(pattern)) {
				t.Errorf("error %q does not name pattern %q", err, pattern)
			}
		})
	}
}

func TestS_278_4_MatchPaths(t *testing.T) {
	patterns, err := ParsePathFilter([]byte(testE2EYAML))
	if err != nil {
		t.Fatal(err)
	}
	matches := MatchPaths(patterns, []string{"README.md", "web/src/App.tsx", "Makefile"})
	if len(matches) != 2 {
		t.Fatalf("MatchPaths = %v, want 2 matches", matches)
	}
	if matches[0] != (PathMatch{Path: "web/src/App.tsx", Pattern: "web/**"}) {
		t.Errorf("matches[0] = %v, want web/src/App.tsx by web/**", matches[0])
	}
	if matches[1] != (PathMatch{Path: "Makefile", Pattern: "Makefile"}) {
		t.Errorf("matches[1] = %v, want Makefile by Makefile", matches[1])
	}
}
