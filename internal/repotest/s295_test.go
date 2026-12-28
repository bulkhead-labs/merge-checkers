package repotest

import (
	"strings"
	"testing"
)

// S-295: the PR template carries the Claims checked table and the process and
// build docs describe the check.
func TestS_295_4_TemplateAndDocsListClaimsCheck(t *testing.T) {
	template := readRepoFile(t, ".github/pull_request_template.md")
	for _, want := range []string{
		"## Claims checked",
		"| File | What the text now claims | Evidence |",
		"| --- | --- | --- |",
	} {
		if !strings.Contains(template, want) {
			t.Errorf(".github/pull_request_template.md missing %q", want)
		}
	}
	inClaims := false
	tableRows := 0
	for _, line := range strings.Split(template, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "## Claims checked" {
			inClaims = true
			continue
		}
		if inClaims && strings.HasPrefix(trimmed, "## ") {
			break
		}
		if inClaims && strings.HasPrefix(trimmed, "|") {
			tableRows++
		}
	}
	if tableRows != 2 {
		t.Errorf(".github/pull_request_template.md Claims checked section has %d table lines, want header and separator only (no example data row)", tableRows)
	}

	process := strings.ToLower(strings.Join(strings.Fields(readRepoFile(t, "docs/process.md")), " "))
	for _, want := range []string{
		"claims checked",
		"evidence exists",
		"judges whether that evidence proves the claim",
	} {
		if !strings.Contains(process, want) {
			t.Errorf("docs/process.md missing %q", want)
		}
	}

	design := readDesign(t, "build-and-ci.md")
	if !strings.Contains(design, "Claims checked") {
		t.Error("docs/design/build-and-ci.md missing Claims checked")
	}
}
