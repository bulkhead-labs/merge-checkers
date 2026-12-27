package repotest

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// S-269-3: every area file in docs/design states Goal, How it works today and
// Not built yet, with no issue numbers outside Not built yet and no history
// (dates, built-in notes, PR numbers, counts or people's names) outside inline
// code.
var (
	designIssueRef   = regexp.MustCompile(`#[0-9]{2,}`)
	designISODate    = regexp.MustCompile(`\b20[0-9]{2}-[0-9]{2}-[0-9]{2}\b`)
	designBuiltIn    = regexp.MustCompile(`Built in #[0-9]+`)
	designPRof       = regexp.MustCompile(`\bPR [0-9]+`)
	designCount      = regexp.MustCompile(`\b[0-9]+ (operations?|tests?|passed|skipped)\b`)
	designPersonName = regexp.MustCompile(`\bAbdul\b`)
	designInlineCode = regexp.MustCompile("`[^`\n]*`")
	designLevel2Head = regexp.MustCompile(`(?m)^## (.+)$`)
	designLink       = regexp.MustCompile(`\]\(([^)]+)\)`)
)

var designAreaHeadings = []string{"## Goal", "## How it works today", "## Not built yet"}
var designIndexHeadings = []string{"## Overall goal", "## Areas", "## Milestones for v0.1", "## How to write an area file"}

// designHistoryProblems applies R2 (no dates, built-in notes, PR numbers,
// counts or names of people outside inline code) and the dated-row rule.
func designHistoryProblems(text string) []string {
	var problems []string
	plain := designInlineCode.ReplaceAllString(text, "")
	for _, rule := range []struct {
		name    string
		pattern *regexp.Regexp
	}{
		{"ISO date", designISODate},
		{"built-in note", designBuiltIn},
		{"PR number", designPRof},
		{"count", designCount},
		{"person name", designPersonName},
	} {
		if found := rule.pattern.FindString(plain); found != "" {
			problems = append(problems, rule.name+" outside inline code: "+found)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "| 20") {
			problems = append(problems, "dated table row: "+strings.TrimSpace(line))
		}
	}
	return problems
}

// designIndexProblems checks that docs/design/README.md stays the index: only
// today's four level-2 headings, each with text, and no history or dated rows.
func designIndexProblems(text string) []string {
	var problems []string
	matches := designLevel2Head.FindAllStringSubmatch(text, -1)
	var headings []string
	for _, m := range matches {
		headings = append(headings, "## "+strings.TrimSpace(m[1]))
	}
	if len(headings) != len(designIndexHeadings) {
		problems = append(problems, "level-2 headings = "+strings.Join(headings, ", ")+", want exactly Overall goal, Areas, Milestones for v0.1 and How to write an area file")
	} else {
		for i, want := range designIndexHeadings {
			if headings[i] != want {
				problems = append(problems, "heading "+want+" is not at position "+string(rune('1'+i)))
			}
		}
		for _, want := range designIndexHeadings {
			if strings.TrimSpace(designSection(text, want)) == "" {
				problems = append(problems, want+" has no text")
			}
		}
	}
	problems = append(problems, designHistoryProblems(text)...)
	return problems
}

func designAreaProblems(text string) []string {
	var problems []string
	matches := designLevel2Head.FindAllStringSubmatch(text, -1)
	var headings []string
	for _, m := range matches {
		headings = append(headings, "## "+strings.TrimSpace(m[1]))
	}
	if len(headings) != len(designAreaHeadings) {
		problems = append(problems, "level-2 headings = "+strings.Join(headings, ", ")+", want exactly Goal, How it works today and Not built yet")
	} else {
		for i, want := range designAreaHeadings {
			if headings[i] != want {
				problems = append(problems, "heading "+want+" is not at position "+string(rune('1'+i)))
			}
		}
	}
	if len(headings) == len(designAreaHeadings) {
		for _, want := range designAreaHeadings {
			if strings.TrimSpace(designSection(text, want)) == "" {
				problems = append(problems, want+" has no text")
			}
		}
	}
	// R1: issue numbers may appear only under "Not built yet".
	if before, _, ok := strings.Cut(text, "## Not built yet"); ok {
		if ref := designIssueRef.FindString(before); ref != "" {
			problems = append(problems, "issue number "+ref+" outside Not built yet")
		}
	}
	// R2: outside inline code, no dates, built-in notes, PR numbers, counts or
	// names of people.
	problems = append(problems, designHistoryProblems(text)...)
	for _, h := range headings {
		if h == "## Change log" {
			problems = append(problems, "has a Change log heading")
		}
	}
	return problems
}

func TestS_269_3_AreaFilesStateGoalTodayAndNotBuilt(t *testing.T) {
	files := designFileNames(t)
	for _, name := range files {
		if name == "README.md" {
			continue
		}
		for _, problem := range designAreaProblems(readDesign(t, name)) {
			t.Errorf("docs/design/%s: %s", name, problem)
		}
	}
	for _, problem := range designIndexProblems(readDesign(t, "README.md")) {
		t.Errorf("docs/design/README.md: %s", problem)
	}

	// Every rule gets a small bad example that must fail.
	good := "# Area\n\n## Goal\n\nOne sentence.\n\n## How it works today\n\nIt works, and a code span such as `2026-12-22` is ignored.\n\n## Not built yet\n\n- A thing (#123).\n"
	if problems := designAreaProblems(good); len(problems) != 0 {
		t.Fatalf("good example failed: %v", problems)
	}
	for _, bad := range []struct{ name, doc string }{
		{"missing section", "# Area\n\n## Goal\n\ngoal\n\n## How it works today\n\ntoday\n"},
		{"wrong order", "# Area\n\n## Goal\n\ngoal\n\n## Not built yet\n\n- a\n\n## How it works today\n\ntoday\n"},
		{"empty section", "# Area\n\n## Goal\n\ngoal\n\n## How it works today\n\ntoday\n\n## Not built yet\n\n"},
		{"issue number outside Not built yet", "# Area\n\n## Goal\n\ngoal\n\n## How it works today\n\nsee #12.\n\n## Not built yet\n\n- a\n"},
		{"ISO date outside inline code", "# Area\n\n## Goal\n\ngoal\n\n## How it works today\n\nOn 2026-12-22 it changed.\n\n## Not built yet\n\n- a\n"},
		{"built-in note", "# Area\n\n## Goal\n\ngoal\n\n## How it works today\n\nBuilt in #12.\n\n## Not built yet\n\n- a\n"},
		{"PR number of a series", "# Area\n\n## Goal\n\ngoal\n\n## How it works today\n\nLanded in PR 2 of 3.\n\n## Not built yet\n\n- a\n"},
		{"PR number with date wording", "# Area\n\n## Goal\n\ngoal\n\n## How it works today\n\nPR 2 (merged Dec 27).\n\n## Not built yet\n\n- a\n"},
		{"operation count", "# Area\n\n## Goal\n\ngoal\n\n## How it works today\n\nThe API has 30 operations.\n\n## Not built yet\n\n- a\n"},
		{"test count", "# Area\n\n## Goal\n\ngoal\n\n## How it works today\n\n100 tests passed.\n\n## Not built yet\n\n- a\n"},
		{"person name", "# Area\n\n## Goal\n\ngoal\n\n## How it works today\n\nAbdul approved it.\n\n## Not built yet\n\n- a\n"},
		{"change log heading", "# Area\n\n## Goal\n\ngoal\n\n## How it works today\n\ntoday\n\n## Not built yet\n\n- a\n\n## Change log\n\n| When | What |\n"},
		{"dated table row", "# Area\n\n## Goal\n\ngoal\n\n## How it works today\n\n| 2024 | thing |\n\n## Not built yet\n\n- a\n"},
	} {
		if problems := designAreaProblems(bad.doc); len(problems) == 0 {
			t.Errorf("bad example %q passed; it must fail", bad.name)
		}
	}
	goodIndex := "# Merge Checkers: technical design\n\n## Overall goal\n\nOne goal.\n\n## Areas\n\nText.\n\n## Milestones for v0.1\n\nText.\n\n## How to write an area file\n\nText.\n"
	if problems := designIndexProblems(goodIndex); len(problems) != 0 {
		t.Fatalf("good index example failed: %v", problems)
	}
	for _, bad := range []struct{ name, doc string }{
		{"index change log", goodIndex + "\n## Change log\n\n| When | What |\n| --- | --- |\n"},
		{"index dated row", goodIndex + "\n| 2026-12-27 | Built in #269 PR 2 |\n"},
		{"index history note", goodIndex + "\nBuilt in #269.\n"},
		{"index extra heading", goodIndex + "\n## More\n\ntext\n"},
	} {
		if problems := designIndexProblems(bad.doc); len(problems) == 0 {
			t.Errorf("bad index example %q passed; it must fail", bad.name)
		}
	}

	// Every relative link and anchor in docs/design resolves.
	docs := map[string]string{}
	for _, name := range files {
		docs[name] = readDesign(t, name)
	}
	for _, problem := range designLinkProblems(t, docs) {
		t.Error(problem)
	}
	for _, bad := range []struct {
		name string
		docs map[string]string
	}{
		{"missing file", map[string]string{"README.md": "[x](missing.md)", "a.md": good}},
		{"missing anchor", map[string]string{"README.md": "[x](a.md#nope)", "a.md": good}},
		{"missing local anchor", map[string]string{"a.md": good + "\n\n[x](#nope)\n"}},
	} {
		if problems := designLinkProblems(t, bad.docs); len(problems) == 0 {
			t.Errorf("bad link example %q passed; it must fail", bad.name)
		}
	}
}

// designSection returns the text under a level-2 heading up to the next
// level-2 heading, so ### subheadings stay inside their section.
func designSection(text, heading string) string {
	lines := strings.Split(text, "\n")
	start := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == heading {
			start = i + 1
			break
		}
	}
	if start < 0 {
		return ""
	}
	end := len(lines)
	for i := start; i < len(lines); i++ {
		if strings.HasPrefix(lines[i], "## ") {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n")
}

func designAnchor(heading string) string {
	h := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(heading, "`", "")))
	var b strings.Builder
	for _, r := range h {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == ' ' || r == '_' {
			b.WriteRune(r)
		}
	}
	return strings.ReplaceAll(b.String(), " ", "-")
}

func designAnchors(text string) map[string]bool {
	out := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^#{1,6}\s+(.*)$`).FindAllStringSubmatch(text, -1) {
		out[designAnchor(m[1])] = true
	}
	return out
}

// designLinkProblems checks every relative Markdown link in docs/design. docs
// maps an area file name to its text; files outside docs/design are read from
// the repo.
func designLinkProblems(t *testing.T, docs map[string]string) []string {
	t.Helper()
	root := repoRoot(t)
	var problems []string
	names := make([]string, 0, len(docs))
	for name := range docs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, m := range designLink.FindAllStringSubmatch(docs[name], -1) {
			target := m[1]
			if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			path, anchor, _ := strings.Cut(target, "#")
			var base string
			if path == "" {
				base = name
			} else {
				base = filepath.ToSlash(filepath.Clean(filepath.Join("docs", "design", path)))
			}
			var text string
			if path == "" || !strings.Contains(base, "/") || strings.HasPrefix(base, "docs/design/") {
				localName := strings.TrimPrefix(base, "docs/design/")
				if content, ok := docs[localName]; ok && (path == "" || strings.HasPrefix(base, "docs/design/")) {
					text = content
				}
			}
			if text == "" {
				full := filepath.Join(root, filepath.FromSlash(base))
				if info, err := os.Stat(full); err != nil {
					problems = append(problems, "docs/design/"+name+": link "+target+" does not resolve: "+err.Error())
					continue
				} else if info.IsDir() {
					if anchor != "" {
						problems = append(problems, "docs/design/"+name+": link "+target+" has an anchor on a directory")
					}
					continue
				}
				data, err := os.ReadFile(full)
				if err != nil {
					problems = append(problems, "docs/design/"+name+": link "+target+" does not resolve: "+err.Error())
					continue
				}
				text = string(data)
			}
			if anchor != "" && strings.HasSuffix(base, ".md") && !designAnchors(text)[anchor] {
				problems = append(problems, "docs/design/"+name+": link "+target+" has no matching heading")
			}
		}
	}
	return problems
}

func designFileNames(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(repoRoot(t), "docs", "design"))
	if err != nil {
		t.Fatalf("read docs/design: %v", err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".md") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names
}

// S-269-4: the index lists every area file exactly once with a link and an
// allowed status word only, the old technical-design.md path stays a small
// pointer, and package lines belong to one area file each.
func TestS_269_4_AreasDoNotShareAFile(t *testing.T) {
	index := readDesign(t, "README.md")
	if len(index) >= 6*1024 {
		t.Errorf("docs/design/README.md is %d bytes, want under 6 KB", len(index))
	}
	allowed := map[string]bool{"Planned": true, "In progress": true, "Done": true, "Deviated": true}
	areaLink := regexp.MustCompile(`^\[[^\]]+\]\(([^)/]+\.md)\)$`)
	areas := sectionText(index, "## Areas")
	listed := map[string]int{}
	for _, line := range strings.Split(areas, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := splitTableRow(line)
		if len(cells) == 2 && cells[0] == "Area" && cells[1] == "Status" {
			continue
		}
		if isSeparatorRow(cells) {
			continue
		}
		if len(cells) != 2 {
			t.Errorf("index Areas row %q has %d cells, want only a link and a status word", line, len(cells))
			continue
		}
		m := areaLink.FindStringSubmatch(cells[0])
		if m == nil {
			t.Errorf("index Areas row %q first cell is not only a relative area link", line)
			continue
		}
		if !allowed[cells[1]] {
			t.Errorf("index Areas row %q status = %q, want one of Planned, In progress, Done, Deviated", line, cells[1])
		}
		listed[m[1]]++
	}
	var wantFiles []string
	for _, name := range designFileNames(t) {
		if name != "README.md" {
			wantFiles = append(wantFiles, name)
		}
	}
	for _, name := range wantFiles {
		if listed[name] != 1 {
			t.Errorf("docs/design/README.md lists %s %d times, want once", name, listed[name])
		}
	}
	for name := range listed {
		if name == "README.md" || listed[name] == 0 {
			t.Errorf("docs/design/README.md lists %q, which is not an area file", name)
		}
	}

	pointer := readRepoFile(t, "docs/technical-design.md")
	if len(pointer) >= 1024 {
		t.Errorf("docs/technical-design.md pointer is %d bytes, want under 1 KB", len(pointer))
	}
	if regexp.MustCompile(`(?m)^##\s`).MatchString(pointer) {
		t.Error("docs/technical-design.md pointer has a ## heading")
	}
	if !strings.Contains(pointer, "design/README.md") {
		t.Error("docs/technical-design.md pointer does not link docs/design/README.md")
	}

	pkgLine := regexp.MustCompile("^- `([^`]+)`:")
	owner := map[string]string{}
	for _, name := range wantFiles {
		packages := sectionText(readDesign(t, name), "### Packages")
		for _, line := range strings.Split(packages, "\n") {
			m := pkgLine.FindStringSubmatch(strings.TrimSpace(line))
			if m == nil {
				continue
			}
			if prev, ok := owner[m[1]]; ok && prev != name {
				t.Errorf("package %q appears in both %s and %s", m[1], prev, name)
			}
			owner[m[1]] = name
		}
	}
	if len(owner) == 0 {
		t.Fatal("no package lines found in docs/design area files")
	}
}
