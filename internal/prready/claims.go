package prready

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// claimsWatchedFiles is the single list of paths whose added or removed lines
// need a `Claims checked` row in the PR description. Patterns use the same
// glob matcher as the e2e path filter.
var claimsWatchedFiles = []string{
	"README.md",
	"docs/product.md",
	"docs/design/**",
	"docs/runbooks/**",
	"web/src/screens/**",
	"internal/play/narrate.go",
}

// claimsHeading starts the PR body section that carries the table.
const claimsHeading = "## Claims checked"

var (
	goTestNameRE    = regexp.MustCompile(`^Test[A-Za-z0-9_]+$`)
	separatorCellRE = regexp.MustCompile(`^:?-+:?$`)
	hunkHeaderRE    = regexp.MustCompile(`^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@`)
	markdownLinkRE  = regexp.MustCompile(`^\[[^\]]*\]\((.*)\)$`)
)

// isWatchedClaimFile reports whether path needs a `Claims checked` row when
// its lines are added or removed and it exists at HEAD. Test files under
// web/src/screens are not user-visible screens.
func isWatchedClaimFile(path string) bool {
	if strings.HasPrefix(path, "web/src/screens/") {
		base := path[strings.LastIndexByte(path, '/')+1:]
		if strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") {
			return false
		}
	}
	for _, pattern := range claimsWatchedFiles {
		if MatchPath(pattern, path) {
			return true
		}
	}
	return false
}

// changedLine is one added or removed line from a zero-context diff. Line is
// the line number in the new file for added lines and in the old file for
// removed lines.
type changedLine struct {
	Line int
	Text string
}

type claimDiff struct {
	Added   []changedLine
	Removed []changedLine
}

// claimDiff returns the lines the PR adds to and removes from path, read from
// a zero-context diff at the head commit. Flags and config overrides pin the
// output format so user or repo git config, attributes or environment cannot
// change what is parsed. The path is passed as a literal pathspec so glob
// characters in a file name cannot widen the diff.
func (r *runner) claimDiff(base, path string) (claimDiff, error) {
	out, errOut, code, err := r.git(
		"--literal-pathspecs",
		"diff",
		"--no-renames",
		"--no-color",
		"--no-ext-diff",
		"--no-textconv",
		"--text",
		"--no-relative",
		"--unified=0",
		"--inter-hunk-context=0",
		base+"..HEAD", "--", path,
	)
	if err != nil {
		return claimDiff{}, fmt.Errorf("run git diff for %s: %w", path, err)
	}
	if code != 0 {
		return claimDiff{}, fmt.Errorf("git diff for %s failed (exit %d): %s", path, code, strings.TrimSpace(errOut))
	}
	return parseDiffLines(out), nil
}

// parseDiffLines reads added and removed lines from a unified diff hunk by
// hunk, so a content line that itself starts with "++" (shown as "+++...") or
// "--" still counts and only the file header before the first hunk is ignored.
func parseDiffLines(diff string) claimDiff {
	var out claimDiff
	inHunk := false
	oldLine, newLine := 0, 0
	for _, line := range strings.Split(diff, "\n") {
		if m := hunkHeaderRE.FindStringSubmatch(line); m != nil {
			oldStart, errOld := strconv.Atoi(m[1])
			newStart, errNew := strconv.Atoi(m[2])
			if errOld != nil || errNew != nil {
				inHunk = false
				continue
			}
			oldLine, newLine = oldStart, newStart
			inHunk = true
			continue
		}
		if !inHunk || line == "" {
			continue
		}
		switch line[0] {
		case '+':
			out.Added = append(out.Added, changedLine{Line: newLine, Text: line[1:]})
			newLine++
		case '-':
			out.Removed = append(out.Removed, changedLine{Line: oldLine, Text: line[1:]})
			oldLine++
		case ' ':
			oldLine++
			newLine++
		case '\\':
			// "\ No newline at end of file"
		default:
			inHunk = false
		}
	}
	return out
}

type claimRow struct {
	Line     int
	RawFile  string
	Path     string
	Claim    string
	Evidence string
}

type claimsSection struct {
	Found    bool
	Rows     []claimRow
	Problems []string
}

// fence tracks fenced code blocks so headings and tables inside a fence are
// ignored.
type fence struct {
	inside bool
	char   byte
	count  int
}

// step reports whether line is a fence line or inside a fence, and updates the
// fence state.
func (f *fence) step(line string) bool {
	s := strings.TrimLeft(line, " \t")
	if !f.inside {
		if len(s) >= 3 && (s[0] == '`' || s[0] == '~') {
			c := s[0]
			n := 0
			for n < len(s) && s[n] == c {
				n++
			}
			if n >= 3 {
				f.inside = true
				f.char = c
				f.count = n
				return true
			}
		}
		return false
	}
	if len(s) >= f.count && s[0] == f.char {
		n := 0
		for n < len(s) && s[n] == f.char {
			n++
		}
		if n >= f.count && strings.TrimSpace(s[n:]) == "" {
			f.inside = false
			return true
		}
	}
	return true
}

// normalizeBodyLines converts CRLF to LF, strips HTML comments (keeping line
// numbers; an unterminated `<!--` hides the rest of the body, as GitHub
// renders it) and trims trailing whitespace on each line.
func normalizeBodyLines(body string) []string {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = stripHTMLComments(body)
	lines := strings.Split(body, "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t")
	}
	return lines
}

func stripHTMLComments(body string) string {
	var b strings.Builder
	b.Grow(len(body))
	for i := 0; i < len(body); {
		if i+3 < len(body) && body[i] == '<' && body[i+1] == '!' && body[i+2] == '-' && body[i+3] == '-' {
			j := i + 4
			closed := false
			for j+2 < len(body) {
				if body[j] == '-' && body[j+1] == '-' && body[j+2] == '>' {
					closed = true
					break
				}
				j++
			}
			end := len(body)
			if closed {
				end = j + 3
			}
			for k := i; k < end; k++ {
				if body[k] == '\n' {
					b.WriteByte('\n')
				} else {
					b.WriteByte(' ')
				}
			}
			i = end
			continue
		}
		b.WriteByte(body[i])
		i++
	}
	return b.String()
}

// findClaimsSection returns the [start, end) line range after the first
// `## Claims checked` heading outside a fenced code block. The section ends at
// the next line starting with `# ` or `## `.
func findClaimsSection(lines []string) (start, end int, found bool) {
	var f fence
	heading := -1
	for i, line := range lines {
		if f.step(line) {
			continue
		}
		if line == claimsHeading {
			heading = i
			break
		}
	}
	if heading < 0 {
		return 0, 0, false
	}
	end = len(lines)
	for i := heading + 1; i < len(lines); i++ {
		if f.step(lines[i]) {
			continue
		}
		if strings.HasPrefix(lines[i], "# ") || strings.HasPrefix(lines[i], "## ") {
			end = i
			break
		}
	}
	return heading + 1, end, true
}

// parseClaimsSection parses the Claims checked table from a PR body. It
// collects row and evidence-cell structural problems; resolving cited evidence
// against the head commit happens separately.
func parseClaimsSection(body string) claimsSection {
	var sec claimsSection
	lines := normalizeBodyLines(body)
	start, end, found := findClaimsSection(lines)
	if !found {
		return sec
	}
	sec.Found = true

	var f fence
	var tableIdx []int
	for i := start; i < end; i++ {
		if f.step(lines[i]) {
			continue
		}
		if strings.HasPrefix(lines[i], "|") {
			tableIdx = append(tableIdx, i)
		}
	}
	if len(tableIdx) == 0 {
		return sec
	}

	headerLine := tableIdx[0]
	headerCells, err := splitTableRow(lines[headerLine])
	if err != nil || len(headerCells) != 3 {
		sec.Problems = append(sec.Problems, fmt.Sprintf("body line %d: header row has %d cells, want 3; escape | as \\| in a cell", headerLine+1, len(headerCells)))
		return sec
	}
	if len(tableIdx) < 2 {
		sec.Problems = append(sec.Problems, fmt.Sprintf("body line %d: table header must be followed by the | --- | --- | --- | separator", headerLine+1))
		return sec
	}
	sepLine := tableIdx[1]
	sepCells, sepErr := splitTableRow(lines[sepLine])
	if sepErr != nil || len(sepCells) != 3 || !validSeparatorRow(sepCells) {
		sec.Problems = append(sec.Problems, fmt.Sprintf("body line %d: table separator must be | --- | --- | --- |", sepLine+1))
		return sec
	}

	for _, idx := range tableIdx[2:] {
		lineNo := idx + 1
		cells, err := splitTableRow(lines[idx])
		if err != nil {
			sec.Problems = append(sec.Problems, fmt.Sprintf("body line %d: %v", lineNo, err))
			continue
		}
		if len(cells) != 3 {
			sec.Problems = append(sec.Problems, fmt.Sprintf("body line %d: row has %d cells, want 3; escape | as \\| in a cell", lineNo, len(cells)))
			continue
		}
		row := claimRow{
			Line:     lineNo,
			RawFile:  strings.TrimSpace(cells[0]),
			Claim:    strings.TrimSpace(cells[1]),
			Evidence: strings.TrimSpace(cells[2]),
		}
		row.Path = normalizeClaimPath(row.RawFile)
		label := row.Path
		if label == "" {
			label = row.RawFile
		}
		switch {
		case row.Path == "":
			sec.Problems = append(sec.Problems, fmt.Sprintf("body line %d: File cell is empty", lineNo))
		case row.Claim == "":
			sec.Problems = append(sec.Problems, fmt.Sprintf("body line %d (%s): claim cell is empty", lineNo, label))
		case row.Evidence == "":
			sec.Problems = append(sec.Problems, fmt.Sprintf("body line %d (%s): Evidence cell is empty", lineNo, label))
		}
		sec.Rows = append(sec.Rows, row)
	}
	return sec
}

func validSeparatorRow(cells []string) bool {
	for _, cell := range cells {
		if !separatorCellRE.MatchString(strings.TrimSpace(cell)) {
			return false
		}
	}
	return true
}

// splitTableRow splits a Markdown table row on unescaped pipes. `\|` becomes a
// literal pipe in the cell, and a trailing outer pipe does not add a cell.
func splitTableRow(line string) ([]string, error) {
	line = strings.TrimRight(line, " \t")
	if !strings.HasPrefix(line, "|") {
		return nil, fmt.Errorf("table row does not start with |")
	}
	var cells []string
	var cur strings.Builder
	endedWithPipe := false
	for i := 1; i < len(line); i++ {
		c := line[i]
		if c == '\\' && i+1 < len(line) && line[i+1] == '|' {
			cur.WriteByte('|')
			i++
			endedWithPipe = false
			continue
		}
		if c == '|' {
			cells = append(cells, cur.String())
			cur.Reset()
			endedWithPipe = true
			continue
		}
		cur.WriteByte(c)
		endedWithPipe = false
	}
	if !endedWithPipe {
		cells = append(cells, cur.String())
	}
	return cells, nil
}

// cleanCellValue trims a File or Evidence cell value, unwraps backticks and
// accepts a single Markdown link by using its target (backticks and angle
// brackets stripped).
func cleanCellValue(v string) string {
	v = strings.TrimSpace(v)
	v = stripBackticks(v)
	if m := markdownLinkRE.FindStringSubmatch(v); m != nil {
		v = strings.TrimSpace(m[1])
		v = stripAngles(v)
		v = stripBackticks(v)
	}
	v = strings.TrimSpace(v)
	v = stripBackticks(v)
	return strings.TrimSpace(v)
}

func stripBackticks(v string) string {
	if len(v) >= 2 && v[0] == '`' && v[len(v)-1] == '`' {
		return strings.TrimSpace(v[1 : len(v)-1])
	}
	return v
}

func stripAngles(v string) string {
	if len(v) >= 2 && v[0] == '<' && v[len(v)-1] == '>' {
		return strings.TrimSpace(v[1 : len(v)-1])
	}
	return v
}

func normalizeClaimPath(raw string) string {
	p := cleanCellValue(raw)
	p = strings.TrimPrefix(p, "./")
	return p
}

// splitEvidence splits an Evidence cell on `;` outside double quotes.
func splitEvidence(cell string) ([]string, error) {
	var items []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(cell); i++ {
		c := cell[i]
		if c == '\\' && i+1 < len(cell) && (cell[i+1] == '"' || cell[i+1] == '\\') {
			cur.WriteByte(c)
			cur.WriteByte(cell[i+1])
			i++
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if c == ';' && !inQuote {
			items = append(items, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if inQuote {
		return nil, fmt.Errorf("unbalanced double quote")
	}
	items = append(items, strings.TrimSpace(cur.String()))
	return items, nil
}

func quotedTitle(item string) (string, bool) {
	if len(item) < 2 || item[0] != '"' || item[len(item)-1] != '"' {
		return "", false
	}
	inner := item[1 : len(item)-1]
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) {
			i++
			continue
		}
		if inner[i] == '"' {
			return "", false
		}
	}
	return inner, true
}

func parsePathLine(item string) (string, int, bool) {
	i := strings.LastIndexByte(item, ':')
	if i <= 0 || i == len(item)-1 {
		return "", 0, false
	}
	line, err := strconv.Atoi(item[i+1:])
	if err != nil {
		return "", 0, false
	}
	return item[:i], line, true
}

type claimsResolver struct {
	r            *runner
	treeLoaded   bool
	trackedList  []string
	tracked      map[string]bool
	contents     map[string]string
	goTestsBuilt bool
	goTests      map[string]bool
	webBuilt     bool
	webFiles     []string
}

func (c *claimsResolver) loadTree() error {
	if c.treeLoaded {
		return nil
	}
	out, errOut, code, err := c.r.git("ls-tree", "-r", "--full-tree", "-z", "--name-only", "HEAD")
	if err != nil {
		return fmt.Errorf("run git ls-tree: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("git ls-tree failed (exit %d): %s", code, strings.TrimSpace(errOut))
	}
	c.tracked = make(map[string]bool)
	for _, path := range strings.Split(out, "\x00") {
		if path == "" {
			continue
		}
		c.tracked[path] = true
		c.trackedList = append(c.trackedList, path)
	}
	c.treeLoaded = true
	return nil
}

func (c *claimsResolver) content(path string) (string, error) {
	if data, ok := c.contents[path]; ok {
		return data, nil
	}
	out, errOut, code, err := c.r.git("show", "HEAD:"+path)
	if err != nil {
		return "", fmt.Errorf("run git show HEAD:%s: %w", path, err)
	}
	if code != 0 {
		return "", fmt.Errorf("git show HEAD:%s failed (exit %d): %s", path, code, strings.TrimSpace(errOut))
	}
	if c.contents == nil {
		c.contents = make(map[string]string)
	}
	c.contents[path] = out
	return out, nil
}

func countLines(content string) int {
	if content == "" {
		return 0
	}
	n := strings.Count(content, "\n")
	if !strings.HasSuffix(content, "\n") {
		n++
	}
	return n
}

func (c *claimsResolver) resolve(item string) error {
	if strings.HasPrefix(item, `"`) || strings.HasSuffix(item, `"`) {
		title, ok := quotedTitle(item)
		if !ok {
			return fmt.Errorf("unbalanced quotes")
		}
		return c.resolveWebTitle(title)
	}
	if path, line, ok := parsePathLine(item); ok {
		return c.resolvePathLine(path, line)
	}
	if goTestNameRE.MatchString(item) {
		return c.resolveGoTest(item)
	}
	return fmt.Errorf("want path:line, a Go test name (TestXxx) or a quoted web test title")
}

func (c *claimsResolver) resolvePathLine(path string, line int) error {
	if err := c.loadTree(); err != nil {
		return err
	}
	if !c.tracked[path] {
		return fmt.Errorf("%s is not a tracked file at HEAD", path)
	}
	content, err := c.content(path)
	if err != nil {
		return err
	}
	n := countLines(content)
	if n == 0 {
		return fmt.Errorf("line %d is outside %s at HEAD (file has 0 lines)", line, path)
	}
	if line < 1 || line > n {
		return fmt.Errorf("line %d is outside %s at HEAD (1..%d)", line, path, n)
	}
	return nil
}

func (c *claimsResolver) resolveGoTest(name string) error {
	if err := c.buildGoTests(); err != nil {
		return err
	}
	if !c.goTests[name] {
		return fmt.Errorf("no tracked *_test.go at HEAD defines func %s(", name)
	}
	return nil
}

func (c *claimsResolver) buildGoTests() error {
	if c.goTestsBuilt {
		return nil
	}
	if err := c.loadTree(); err != nil {
		return err
	}
	c.goTests = make(map[string]bool)
	for _, path := range c.trackedList {
		if !strings.HasSuffix(path, "_test.go") {
			continue
		}
		content, err := c.content(path)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(content, "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "func ") {
				continue
			}
			rest := trimmed[len("func "):]
			if i := strings.IndexByte(rest, '('); i > 0 {
				c.goTests[rest[:i]] = true
			}
		}
	}
	c.goTestsBuilt = true
	return nil
}

func isWebTestPath(path string) bool {
	if !strings.HasPrefix(path, "web/") && !strings.HasPrefix(path, "e2e/web/") {
		return false
	}
	for _, suffix := range []string{".test.ts", ".test.tsx", ".spec.ts", ".spec.tsx"} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}

func (c *claimsResolver) resolveWebTitle(title string) error {
	if err := c.buildWebFiles(); err != nil {
		return err
	}
	q := regexp.QuoteMeta(title)
	pattern := `(?m)(?:^|[^A-Za-z0-9_$])(?:it|test)\s*\(\s*(?:"` + q + `"|'` + q + `'|` + "`" + q + "`" + `)`
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("compile title match: %w", err)
	}
	for _, path := range c.webFiles {
		content, err := c.content(path)
		if err != nil {
			return err
		}
		if re.MatchString(content) {
			return nil
		}
	}
	return fmt.Errorf("no tracked web test file at HEAD has it( or test( with title %q", title)
}

func (c *claimsResolver) buildWebFiles() error {
	if c.webBuilt {
		return nil
	}
	if err := c.loadTree(); err != nil {
		return err
	}
	for _, path := range c.trackedList {
		if isWebTestPath(path) {
			c.webFiles = append(c.webFiles, path)
		}
	}
	c.webBuilt = true
	return nil
}

// claimsProblems checks the PR body's Claims checked rows against the changed
// watched files and the head commit. It returns every problem at once.
func (r *runner) claimsProblems(base, body string, changed []string) ([]string, error) {
	type required struct {
		path string
		diff claimDiff
	}
	res := &claimsResolver{r: r}
	var req []required
	for _, path := range changed {
		if !isWatchedClaimFile(path) {
			continue
		}
		if err := res.loadTree(); err != nil {
			return nil, err
		}
		// A deleted watched file, including the old side of a rename, is not
		// at HEAD and needs no row.
		if !res.tracked[path] {
			continue
		}
		diff, err := r.claimDiff(base, path)
		if err != nil {
			return nil, err
		}
		// A mode-only change or an empty new file adds and removes no lines.
		if len(diff.Added) == 0 && len(diff.Removed) == 0 {
			continue
		}
		req = append(req, required{path: path, diff: diff})
	}

	sec := parseClaimsSection(body)
	if !sec.Found && len(req) == 0 {
		return nil, nil
	}

	problems := append([]string{}, sec.Problems...)

	hasRow := make(map[string]bool)
	for _, row := range sec.Rows {
		if row.Path != "" {
			hasRow[row.Path] = true
		}
	}
	for _, want := range req {
		if hasRow[want.path] {
			continue
		}
		var b strings.Builder
		if len(want.diff.Added) > 0 {
			fmt.Fprintf(&b, "%s: missing a `Claims checked` row in the PR description; added lines:", want.path)
			for _, line := range want.diff.Added {
				fmt.Fprintf(&b, "\n  line %d: +%s", line.Line, line.Text)
			}
		} else {
			fmt.Fprintf(&b, "%s: missing a `Claims checked` row in the PR description; the change only removes lines:", want.path)
			for _, line := range want.diff.Removed {
				fmt.Fprintf(&b, "\n  line %d: -%s", line.Line, line.Text)
			}
		}
		problems = append(problems, b.String())
	}

	for _, row := range sec.Rows {
		if row.Evidence == "" {
			continue
		}
		label := row.Path
		if label == "" {
			label = row.RawFile
		}
		items, err := splitEvidence(row.Evidence)
		if err != nil {
			problems = append(problems, fmt.Sprintf("body line %d (%s): Evidence cell: %v", row.Line, label, err))
			continue
		}
		for _, raw := range items {
			item := cleanCellValue(raw)
			if item == "" {
				problems = append(problems, fmt.Sprintf("body line %d (%s): Evidence cell has an empty item", row.Line, label))
				continue
			}
			if err := res.resolve(item); err != nil {
				problems = append(problems, fmt.Sprintf("body line %d (%s): evidence %q: %v", row.Line, label, item, err))
			}
		}
	}
	return problems, nil
}

// checkClaims runs the Claims checked pre-check. Every problem is printed
// before the final failure, and no long check runs when it fails.
func (r *runner) checkClaims(base, body string, changed []string) error {
	problems, err := r.claimsProblems(base, body, changed)
	if err != nil {
		return r.fail("claims check: %v", err)
	}
	if len(problems) == 0 {
		return nil
	}
	for _, p := range problems {
		for _, line := range strings.Split(p, "\n") {
			fmt.Fprintf(r.stderr, "pr-ready: %s\n", line)
		}
	}
	return r.fail("found %d claims problem(s); fix the `Claims checked` rows in the PR description (a watched file whose lines are added or removed needs a row; deleted files and mode-only changes need none) and rerun", len(problems))
}
