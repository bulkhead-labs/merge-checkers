package repotest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/prready"
)

// TestS_472_4_EveryRandomStepTestUsesSharedReaders checks the make check guard for
// scenario 4: every random-step test that prready.DiscoverWalkTests finds either
// really imports web/src/testing/readers.ts and uses one of its exports, or has
// one line comment `// readers: one kind — <reason>` saying why its page has only
// one kind of reader (the reason needs at least 20 non-space characters). The
// guard also fails if web/src/testing/readers.ts gains any import, so page code
// and page words can't get into it. It reads the files' code (comments and string
// contents aren't code), so a comment or string mentioning the path, a lookalike
// module, or an unused import doesn't satisfy it. It cannot tell whether a
// written reason is true; that is for the reviewer.
func TestS_472_4_EveryRandomStepTestUsesSharedReaders(t *testing.T) {
	if err := checkWalkTestReaders(repoRoot(t)); err != nil {
		t.Fatalf("%v", err)
	}

	const readers = "export function readerProblem(text: string): string | null { return text; }\n"
	write := func(root, rel, body string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fixture := func(t *testing.T, files map[string]string) string {
		t.Helper()
		root := t.TempDir()
		write(root, "web/src/testing/readers.ts", readers)
		for rel, body := range files {
			write(root, rel, body)
		}
		return root
	}

	t.Run("a real import whose export is used passes, and so does the one-line reason", func(t *testing.T) {
		root := fixture(t, map[string]string{
			"web/src/a_random_steps.test.tsx": `import { readerProblem } from "./testing/readers";
export const used = readerProblem("x");
`,
			"web/src/nested/b_random_steps.test.ts": "// readers: one kind — this page says nothing about what the reader may do\n",
		})
		if err := checkWalkTestReaders(root); err != nil {
			t.Fatalf("checkWalkTestReaders = %v, want nil", err)
		}
	})

	t.Run("an unused import fails and names the file", func(t *testing.T) {
		root := fixture(t, map[string]string{
			"web/src/s999_random_steps.test.tsx": `import { readerProblem } from "./testing/readers";
export const other = 1;
`,
		})
		err := checkWalkTestReaders(root)
		if err == nil || !strings.Contains(err.Error(), "web/src/s999_random_steps.test.tsx") {
			t.Fatalf("checkWalkTestReaders = %v, want a failure naming web/src/s999_random_steps.test.tsx", err)
		}
	})

	t.Run("a lookalike module, a comment or a string naming the path, and a block-comment marker don't count", func(t *testing.T) {
		for name, source := range map[string]string{
			"lookalike": `import { readerProblem } from "./testing/reader";
export const used = readerProblem("x");
`,
			"comment": `// import { readerProblem } from "./testing/readers";
export const used = 1;
`,
			"string": `export const path = "./testing/readers";
export const used = 1;
`,
			"block comment marker": "/*\n// readers: one kind — this page says nothing about what the reader may do\n*/\nexport const used = 1;\n",
		} {
			root := fixture(t, map[string]string{
				"web/src/testing/reader.ts":          "export function readerProblem(text: string) { return text; }\n",
				"web/src/s998_random_steps.test.tsx": source,
			})
			err := checkWalkTestReaders(root)
			if err == nil || !strings.Contains(err.Error(), "web/src/s998_random_steps.test.tsx") {
				t.Errorf("%s: checkWalkTestReaders = %v, want a failure naming the file", name, err)
			}
		}
	})

	t.Run("a nested random-step test is checked too, and a short reason fails", func(t *testing.T) {
		root := fixture(t, map[string]string{
			"web/src/deep/s997_random_steps.test.tsx": "// readers: one kind — short\n",
		})
		err := checkWalkTestReaders(root)
		if err == nil || !strings.Contains(err.Error(), "web/src/deep/s997_random_steps.test.tsx") {
			t.Fatalf("checkWalkTestReaders = %v, want a failure naming the nested file", err)
		}
		root = fixture(t, map[string]string{
			"web/src/deep/s997_random_steps.test.tsx": "// readers: one kind — a reason long enough to say something\n",
		})
		if err := checkWalkTestReaders(root); err != nil {
			t.Fatalf("checkWalkTestReaders = %v, want nil", err)
		}
	})

	t.Run("readers.ts must import nothing", func(t *testing.T) {
		root := fixture(t, map[string]string{
			"web/src/a_random_steps.test.tsx": "// readers: one kind — this page says nothing about what the reader may do\n",
		})
		write(root, "web/src/testing/readers.ts", `import { word } from "../lib/page";
`+readers)
		err := checkWalkTestReaders(root)
		if err == nil || !strings.Contains(err.Error(), "web/src/testing/readers.ts") {
			t.Fatalf("checkWalkTestReaders = %v, want a failure naming web/src/testing/readers.ts", err)
		}
	})
}

// checkWalkTestReaders applies the scenario 4 guard to the tree under root.
func checkWalkTestReaders(root string) error {
	tests, err := prready.DiscoverWalkTests(root)
	if err != nil {
		return err
	}
	readersPath := filepath.Join(root, "web", "src", "testing", "readers.ts")
	data, err := os.ReadFile(readersPath)
	if err != nil {
		return fmt.Errorf("read web/src/testing/readers.ts: %v", err)
	}
	cleanReaders, _ := scanJS(string(data))
	if imports := findImports(cleanReaders); len(imports) > 0 {
		return fmt.Errorf("web/src/testing/readers.ts imports %q; it must import nothing", imports)
	}
	if regexp.MustCompile(`(?m)^\s*export\b[^;\n]*\bfrom\s*["']`).MatchString(cleanReaders) {
		return fmt.Errorf("web/src/testing/readers.ts re-exports from another module; it must import nothing")
	}
	exports := exportedNames(cleanReaders)
	if len(exports) == 0 {
		return fmt.Errorf("web/src/testing/readers.ts exports nothing")
	}
	var problems []string
	for _, wt := range tests {
		if err := checkWalkTestReader(root, wt.Path, readersPath, exports); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", wt.Path, err))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%s", strings.Join(problems, "\n"))
	}
	return nil
}

// checkWalkTestReader checks one random-step test file: it imports readers.ts and
// uses an export of it, or has exactly one `// readers: one kind — <reason>` line.
func checkWalkTestReader(root, rel, readersPath string, exports []string) error {
	path := filepath.Join(root, filepath.FromSlash(rel))
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	clean, comments := scanJS(string(data))
	imports, spans := findImportsWithSpans(clean)
	imported := false
	for _, spec := range imports {
		if resolvesToReaders(path, spec, readersPath) {
			imported = true
		}
	}
	if imported && usesExportedName(clean, spans, exports) {
		return nil
	}
	var markers []string
	for _, comment := range comments {
		text := strings.TrimSpace(comment)
		if strings.HasPrefix(text, "readers:") {
			markers = append(markers, text)
		}
	}
	if len(markers) == 0 {
		if imported {
			return fmt.Errorf("imports web/src/testing/readers.ts but uses none of its exports, and has no `// readers: one kind — <reason>` line")
		}
		return fmt.Errorf("neither imports web/src/testing/readers.ts and uses one of its exports, nor has a `// readers: one kind — <reason>` line")
	}
	if len(markers) > 1 {
		return fmt.Errorf("has %d `readers:` lines, want one", len(markers))
	}
	match := regexp.MustCompile(`^readers:\s*one kind\s+—\s+(.+)$`).FindStringSubmatch(markers[0])
	if match == nil {
		return fmt.Errorf("line %q must read `readers: one kind — <reason>`", markers[0])
	}
	if nonSpace := len(strings.Join(strings.Fields(match[1]), "")); nonSpace < 20 {
		return fmt.Errorf("the reason in %q has %d non-space characters, want at least 20", markers[0], nonSpace)
	}
	return nil
}

func resolvesToReaders(fromFile, spec, readersPath string) bool {
	if !strings.HasPrefix(spec, ".") && !filepath.IsAbs(spec) {
		return false
	}
	candidate := filepath.FromSlash(spec)
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(filepath.Dir(fromFile), candidate)
	}
	candidate = filepath.Clean(candidate)
	want := filepath.Clean(readersPath)
	for _, one := range []string{candidate, candidate + ".ts", candidate + ".tsx", filepath.Join(candidate, "index.ts")} {
		if filepath.Clean(one) == want {
			return true
		}
	}
	return false
}

// findImports returns the module specifiers of static imports in comment-free code.
func findImports(clean string) []string {
	imports, _ := findImportsWithSpans(clean)
	return imports
}

var importRE = regexp.MustCompile(`(?ms)^[ \t]*import\b[^;]*?(?:from\s*)?["']([^"']+)["']`)

// findImportsWithSpans returns each import's specifier and the byte span of the
// import statement, on comment-free code so string offsets match the source.
func findImportsWithSpans(clean string) ([]string, [][2]int) {
	var specs []string
	var spans [][2]int
	for _, m := range importRE.FindAllStringSubmatchIndex(clean, -1) {
		if len(m) < 4 || m[2] < 0 || m[3] < 0 {
			continue
		}
		specs = append(specs, clean[m[2]:m[3]])
		spans = append(spans, [2]int{m[0], m[1]})
	}
	return specs, spans
}

var exportRE = regexp.MustCompile(`(?m)^[ \t]*export\s+(?:declare\s+)?(?:const|let|var|function|class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)`)

func exportedNames(clean string) []string {
	var names []string
	for _, m := range exportRE.FindAllStringSubmatch(clean, -1) {
		names = append(names, m[1])
	}
	return names
}

// usesExportedName reports whether name appears as a word in the code outside
// string contents and import statements.
func usesExportedName(clean string, imports [][2]int, exports []string) bool {
	code := blankStrings(clean)
	for _, span := range imports {
		for i := span[0]; i < span[1] && i < len(code); i++ {
			if code[i] != '\n' && code[i] != '\r' {
				code[i] = ' '
			}
		}
	}
	text := string(code)
	for _, name := range exports {
		re := regexp.MustCompile(`(?:^|[^A-Za-z0-9_$])` + regexp.QuoteMeta(name) + `(?:[^A-Za-z0-9_$]|$)`)
		if re.MatchString(text) {
			return true
		}
	}
	return false
}

// scanJS returns the source with comments replaced by spaces (newlines kept, so
// offsets match) and the contents of each line comment.
func scanJS(src string) (string, []string) {
	out := []byte(src)
	blank := func(from, to int) {
		for k := from; k < to && k < len(out); k++ {
			if out[k] != '\n' && out[k] != '\r' {
				out[k] = ' '
			}
		}
	}
	var comments []string
	n := len(src)
	for i := 0; i < n; {
		switch {
		case src[i] == '/' && i+1 < n && src[i+1] == '/':
			start := i
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			comments = append(comments, src[start+2:i])
			blank(start, i)
		case src[i] == '/' && i+1 < n && src[i+1] == '*':
			start := i
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			blank(start, i)
		case src[i] == '"' || src[i] == '\'' || src[i] == '`':
			i = skipString(src, i)
		default:
			i++
		}
	}
	return string(out), comments
}

// skipString returns the index just past the string starting at src[i].
func skipString(src string, i int) int {
	quote := src[i]
	n := len(src)
	for j := i + 1; j < n; j++ {
		if src[j] == '\\' {
			j++
			continue
		}
		if src[j] == quote {
			return j + 1
		}
		if (quote == '"' || quote == '\'') && src[j] == '\n' {
			return j
		}
	}
	return n
}

// blankStrings replaces the contents of string literals with spaces, keeping
// each quote and the byte length.
func blankStrings(clean string) []byte {
	out := []byte(clean)
	for i := 0; i < len(clean); {
		if clean[i] == '"' || clean[i] == '\'' || clean[i] == '`' {
			end := skipString(clean, i)
			for k := i + 1; k < end-1 && k < len(out); k++ {
				if out[k] != '\n' && out[k] != '\r' {
					out[k] = ' '
				}
			}
			i = end
			continue
		}
		i++
	}
	return out
}
