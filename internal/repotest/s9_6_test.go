package repotest

import (
	"regexp"
	"strings"
	"testing"
)

func TestS_9_6_DocsListBuildCommands(t *testing.T) {
	agents := readRepoFile(t, "AGENTS.md")
	readme := readRepoFile(t, "README.md")
	makefile := readRepoFile(t, "Makefile")

	for _, want := range []string{"make check", "make build", "scripts/install-make.sh"} {
		if !strings.Contains(agents, want) {
			t.Errorf("AGENTS.md does not mention %q", want)
		}
	}
	for _, want := range []string{"make build", "bin/mc"} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md does not show how to build (missing %q)", want)
		}
	}

	targets := makefileTargets(makefile)
	if len(targets) == 0 {
		t.Fatal("no targets found in Makefile")
	}
	mention := regexp.MustCompile(`\bmake\s+([A-Za-z0-9_-]+)`)
	inlineCode := regexp.MustCompile("`([^`]*)`")
	check := func(docName, line, target string) {
		if target == "e2e" && strings.Contains(line, "#16") {
			return
		}
		if !targets[target] {
			t.Errorf("%s mentions `make %s`, but Makefile has no %s target", docName, target, target)
		}
	}
	for _, doc := range []struct {
		name string
		text string
	}{
		{"AGENTS.md", agents},
		{"README.md", readme},
	} {
		inFence := false
		for _, line := range strings.Split(doc.text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "```") {
				inFence = !inFence
				continue
			}
			if inFence {
				trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "$ "))
				if match := mention.FindStringSubmatch(trimmed); match != nil && strings.HasPrefix(trimmed, "make ") {
					check(doc.name, line, match[1])
				}
				continue
			}
			for _, span := range inlineCode.FindAllStringSubmatch(line, -1) {
				for _, match := range mention.FindAllStringSubmatch(span[1], -1) {
					check(doc.name, line, match[1])
				}
			}
		}
	}
}

func makefileTargets(makefile string) map[string]bool {
	targets := map[string]bool{}
	linePattern := regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_-]*):`)
	for _, line := range strings.Split(makefile, "\n") {
		if match := linePattern.FindStringSubmatch(line); match != nil {
			targets[match[1]] = true
		}
	}
	return targets
}

func TestS_9_6_StatusTableValues(t *testing.T) {
	doc := readRepoFile(t, "docs/technical-design.md")
	lines := strings.Split(doc, "\n")
	allowed := map[string]bool{
		"Planned":     true,
		"In progress": true,
		"Done":        true,
		"Deviated":    true,
	}

	checked := 0
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(line, "|") {
			continue
		}
		header := splitTableRow(line)
		statusCol := -1
		for j, cell := range header {
			if cell == "Status" {
				statusCol = j
			}
		}
		if statusCol < 0 {
			continue
		}
		if i+1 >= len(lines) {
			continue
		}
		separator := splitTableRow(strings.TrimSpace(lines[i+1]))
		if !isSeparatorRow(separator) {
			continue
		}

		i += 2
		for i < len(lines) {
			rowLine := strings.TrimSpace(lines[i])
			if !strings.HasPrefix(rowLine, "|") {
				break
			}
			cells := splitTableRow(rowLine)
			if len(cells) <= statusCol {
				t.Errorf("status table row %q has no status cell", rowLine)
			} else {
				status := cells[statusCol]
				if !allowed[status] {
					t.Errorf("status table row %q has status %q, want one of Planned, In progress, Done, Deviated", rowLine, status)
				}
				checked++
			}
			i++
		}
		i--
	}

	if checked == 0 {
		t.Fatal("no Status table rows found in docs/technical-design.md")
	}
}

func splitTableRow(line string) []string {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "|")
	line = strings.TrimSuffix(line, "|")
	parts := strings.Split(line, "|")
	cells := make([]string, len(parts))
	for i, part := range parts {
		cells[i] = strings.TrimSpace(part)
	}
	return cells
}

func isSeparatorRow(cells []string) bool {
	if len(cells) == 0 {
		return false
	}
	for _, cell := range cells {
		if cell == "" || strings.Trim(cell, "-:") != "" {
			return false
		}
	}
	return true
}
