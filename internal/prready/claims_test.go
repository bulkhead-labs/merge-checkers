package prready

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func claimsBodyWithRows(rows ...string) string {
	var b strings.Builder
	b.WriteString("Refs #295\n\n## Claims checked\n\n")
	b.WriteString("| File | What the text now claims | Evidence |\n")
	b.WriteString("| --- | --- | --- |\n")
	for _, row := range rows {
		b.WriteString(row)
		b.WriteByte('\n')
	}
	return b.String()
}

func readmeClaimsBody() string {
	return claimsBodyWithRows("| `README.md` | test fixture | `README.md:1` |")
}

func TestS_295_1_ClaimsRequiredForWatchedFilesBeforeLongChecks(t *testing.T) {
	watched := []struct {
		path    string
		content string
	}{
		{"README.md", "# test\nwatched added text\n"},
		{"docs/product.md", "watched added text\n"},
		{"docs/design/foo.md", "watched added text\n"},
		{"docs/runbooks/bar.md", "watched added text\n"},
		{"web/src/screens/Holds.tsx", "watched added text\n"},
		{"internal/play/narrate.go", "watched added text\n"},
	}
	for _, tc := range watched {
		t.Run(tc.path, func(t *testing.T) {
			f := newFixture(t)
			sha := f.commitFiles(map[string]string{tc.path: tc.content}, "Change watched file")
			f.setGH(f.defaultView(sha))
			stdout, stderr, err := f.run(nil)
			if err == nil {
				t.Fatal("Run succeeded without a Claims checked row")
			}
			for _, want := range []string{tc.path, "watched added text"} {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr missing %q:\n%s", want, stderr)
				}
			}
			if calls := f.makeCalls(); len(calls) != 0 {
				t.Errorf("make calls = %v, want none before claims pass", calls)
			}
			requireNoBlock(t, stdout)
		})
	}

	t.Run("added line starting with ++ still counts", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": "# test\n++extra\n"}, "Add plus line")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded when the only added line starts with ++")
		}
		if !strings.Contains(stderr, "README.md") || !strings.Contains(stderr, "++extra") {
			t.Errorf("stderr missing path or ++ added line:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("screen tests are not required", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"web/src/screens/Holds.test.tsx": "it('x', () => {});\n"}, "Add screen test")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed for a screen test change: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build", "e2e"}) {
			t.Errorf("make calls = %v, want [check build e2e]", calls)
		}
		if !strings.Contains(stdout, "pr-ready: PR #5 at "+sha) {
			t.Errorf("stdout missing paste block:\n%s", stdout)
		}
	})

	t.Run("deleted watched file needs no row", func(t *testing.T) {
		f := newFixture(t)
		gitCmd(t, f.dir, "rm", "-q", "README.md")
		gitCmd(t, f.dir, "commit", "-q", "-m", "Delete readme")
		sha := f.head()
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed for a deleted watched file: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build"}) {
			t.Errorf("make calls = %v, want [check build]", calls)
		}
		if !strings.Contains(stdout, "pr-ready: PR #5 at "+sha) {
			t.Errorf("stdout missing paste block:\n%s", stdout)
		}
	})

	t.Run("only removed lines needs a row and prints removed lines", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": ""}, "Empty readme")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded when a watched file only lost lines")
		}
		for _, want := range []string{"README.md", "only removes lines", "-# test"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("only removed lines passes with a row", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": ""}, "Empty readme")
		view := f.defaultView(sha)
		view.Body = claimsBodyWithRows("| `README.md` | removal only | `shared.txt:1` |")
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed with a row for a watched file that only lost lines: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build"}) {
			t.Errorf("make calls = %v, want [check build]", calls)
		}
		if !strings.Contains(stdout, "pr-ready: PR #5 at "+sha) {
			t.Errorf("stdout missing paste block:\n%s", stdout)
		}
	})

	t.Run("mode-only change needs no row", func(t *testing.T) {
		f := newFixture(t)
		if err := os.Chmod(filepath.Join(f.dir, "README.md"), 0o755); err != nil {
			t.Fatalf("chmod README.md: %v", err)
		}
		gitCmd(t, f.dir, "add", "-A")
		gitCmd(t, f.dir, "commit", "-q", "-m", "Make readme executable")
		sha := f.head()
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed for a mode-only watched change: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build"}) {
			t.Errorf("make calls = %v, want [check build]", calls)
		}
		if !strings.Contains(stdout, "pr-ready: PR #5 at "+sha) {
			t.Errorf("stdout missing paste block:\n%s", stdout)
		}
	})

	t.Run("empty added watched file needs no row", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"docs/product.md": ""}, "Add empty product doc")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed for an empty added watched file: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build"}) {
			t.Errorf("make calls = %v, want [check build]", calls)
		}
		if !strings.Contains(stdout, "pr-ready: PR #5 at "+sha) {
			t.Errorf("stdout missing paste block:\n%s", stdout)
		}
	})

	t.Run("rename requires a row for the new watched path only", func(t *testing.T) {
		f := newFixture(t)
		gitCmd(t, f.dir, "mv", "docs/guide.md", "docs/product.md")
		gitCmd(t, f.dir, "commit", "-q", "-m", "Rename guide to product")
		sha := f.head()
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded when a rename added lines to a watched path")
		}
		if !strings.Contains(stderr, "docs/product.md") {
			t.Errorf("stderr missing new watched path:\n%s", stderr)
		}
		if strings.Contains(stderr, "docs/guide.md: missing") {
			t.Errorf("stderr asked for a row for the deleted old path:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("rename away from watched path needs no row", func(t *testing.T) {
		f := newFixture(t)
		gitCmd(t, f.dir, "mv", "README.md", "docs/readme-copy.md")
		gitCmd(t, f.dir, "commit", "-q", "-m", "Move readme")
		sha := f.head()
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed when a watched path was renamed away: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build"}) {
			t.Errorf("make calls = %v, want [check build]", calls)
		}
		if !strings.Contains(stdout, "pr-ready: PR #5 at "+sha) {
			t.Errorf("stdout missing paste block:\n%s", stdout)
		}
	})
}

func TestS_295_2_MissingEvidenceFailsAndNamesRow(t *testing.T) {
	bad := []struct {
		name     string
		evidence string
		want     string
	}{
		{"missing path", "`no/such/file.md:1`", "not a tracked file"},
		{"line past end", "`README.md:999`", "outside"},
		{"line zero", "`README.md:0`", "outside"},
		{"missing go test", "`TestMissingClaim`", "no tracked *_test.go"},
		{"missing web title", `"no such title"`, "no tracked web test"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
			view := f.defaultView(sha)
			view.Body = claimsBodyWithRows("| `README.md` | claim | " + tc.evidence + " |")
			f.setGH(view)
			stdout, stderr, err := f.run(nil)
			if err == nil {
				t.Fatal("Run succeeded with a bad evidence item")
			}
			for _, want := range []string{"line 7", "README.md", tc.want} {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr missing %q:\n%s", want, stderr)
				}
			}
			item := strings.Trim(tc.evidence, "`")
			if tc.name == "missing web title" {
				item = "no such title"
			}
			if !strings.Contains(stderr, item) {
				t.Errorf("stderr missing evidence item %q:\n%s", item, stderr)
			}
			if calls := f.makeCalls(); len(calls) != 0 {
				t.Errorf("make calls = %v, want none", calls)
			}
			requireNoBlock(t, stdout)
		})
	}

	t.Run("one bad item in a list fails the row", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		view := f.defaultView(sha)
		view.Body = claimsBodyWithRows("| `README.md` | claim | `README.md:1`; `TestMissingClaim` |")
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded when one evidence item was missing")
		}
		if !strings.Contains(stderr, "TestMissingClaim") || !strings.Contains(stderr, "line 7") {
			t.Errorf("stderr missing bad item or row line:\n%s", stderr)
		}
		if !strings.Contains(stderr, "found 1 claims problem(s)") {
			t.Errorf("stderr missing problem count:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("all problems are collected before failing", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": "changed\n", "docs/product.md": "new\n"}, "Change watched files")
		view := f.defaultView(sha)
		view.Body = claimsBodyWithRows(
			"| `README.md` | claim | `no/such/file.md:1` |",
			"| `docs/product.md` | claim | `TestMissingClaim` |",
		)
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded with bad evidence")
		}
		for _, want := range []string{"line 7", "line 8", "no/such/file.md:1", "TestMissingClaim", "found 2 claims problem(s)"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("template with no data rows does not satisfy the check", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		view := f.defaultView(sha)
		view.Body = "Refs #295\n\n## Claims checked\n\n| File | What the text now claims | Evidence |\n| --- | --- | --- |\n"
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded with an empty Claims checked table")
		}
		for _, want := range []string{"README.md", "changed"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("commented-out row does not count", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		view := f.defaultView(sha)
		view.Body = "Refs #295\n\n## Claims checked\n\n<!-- | `README.md` | claim | `README.md:1` | -->\n"
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded with only a commented-out row")
		}
		if !strings.Contains(stderr, "README.md") {
			t.Errorf("stderr missing README missing-row problem:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("empty evidence cell fails", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		view := f.defaultView(sha)
		view.Body = claimsBodyWithRows("| `README.md` | claim |  |")
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded with an empty Evidence cell")
		}
		if !strings.Contains(stderr, "line 7") || !strings.Contains(stderr, "Evidence cell is empty") {
			t.Errorf("stderr missing empty evidence problem:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("unbalanced quote fails", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		view := f.defaultView(sha)
		view.Body = claimsBodyWithRows(`| ` + "`README.md`" + ` | claim | "unterminated |`)
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded with an unbalanced quote")
		}
		if !strings.Contains(stderr, "line 7") || !strings.Contains(stderr, "unbalanced") {
			t.Errorf("stderr missing unbalanced quote problem:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("parser edge cases", func(t *testing.T) {
		t.Run("CRLF keeps row line numbers", func(t *testing.T) {
			body := "Refs #295\r\n\r\n## Claims checked\r\n\r\n| File | What the text now claims | Evidence |\r\n| --- | --- | --- |\r\n| `README.md` | claim | `README.md:1` |\r\n"
			sec := parseClaimsSection(body)
			if !sec.Found || len(sec.Problems) != 0 || len(sec.Rows) != 1 {
				t.Fatalf("parse = %+v", sec)
			}
			if sec.Rows[0].Line != 7 {
				t.Errorf("row line = %d, want 7", sec.Rows[0].Line)
			}
		})

		t.Run("comments keep line numbers", func(t *testing.T) {
			body := "Refs #295\n\n<!--\n| `README.md` | old | `README.md:1` |\n-->\n\n## Claims checked\n\n<!-- template\n| File | What the text now claims | Evidence |\n| --- | --- | --- |\n-->\n\n| File | What the text now claims | Evidence |\n| --- | --- | --- |\n| `README.md` | claim | `README.md:1` |\n"
			sec := parseClaimsSection(body)
			if !sec.Found || len(sec.Problems) != 0 || len(sec.Rows) != 1 {
				t.Fatalf("parse = %+v", sec)
			}
			if sec.Rows[0].Line != 16 {
				t.Errorf("row line = %d, want 16", sec.Rows[0].Line)
			}
		})

		t.Run("unterminated comment hides the rest", func(t *testing.T) {
			body := "## Claims checked\n\n| File | What the text now claims | Evidence |\n| --- | --- | --- |\n<!-- note\n| `README.md` | claim | `README.md:1` |\n"
			sec := parseClaimsSection(body)
			if !sec.Found || len(sec.Rows) != 0 {
				t.Fatalf("parse = %+v, want no rows after unterminated comment", sec)
			}
		})

		t.Run("template with no data rows parses cleanly", func(t *testing.T) {
			body := "Refs #295\n\n## Claims checked\n\nFor each watched file whose lines are added or removed, add a row.\n\n| File | What the text now claims | Evidence |\n| --- | --- | --- |\n"
			sec := parseClaimsSection(body)
			if !sec.Found || len(sec.Rows) != 0 || len(sec.Problems) != 0 {
				t.Fatalf("parse = %+v, want found with no rows or problems", sec)
			}
		})

		t.Run("heading and table inside a fence do not count", func(t *testing.T) {
			body := "Refs #295\n\n```markdown\n## Claims checked\n| File | What the text now claims | Evidence |\n| --- | --- | --- |\n| `README.md` | fake | `README.md:1` |\n```\n"
			sec := parseClaimsSection(body)
			if sec.Found || len(sec.Rows) != 0 {
				t.Fatalf("parse = %+v, want fenced section ignored", sec)
			}
		})

		t.Run("fenced table rows inside the section are ignored", func(t *testing.T) {
			body := "## Claims checked\n\n| File | What the text now claims | Evidence |\n| --- | --- | --- |\n```\n| `docs/product.md` | fake | `README.md:1` |\n```\n| `README.md` | real | `README.md:1` |\n"
			sec := parseClaimsSection(body)
			if !sec.Found || len(sec.Rows) != 1 || sec.Rows[0].Path != "README.md" {
				t.Fatalf("parse = %+v", sec)
			}
		})

		t.Run("escaped pipe stays in one cell", func(t *testing.T) {
			body := "## Claims checked\n\n| File | What the text now claims | Evidence |\n| --- | --- | --- |\n| `README.md` | a \\| b | `README.md:1` |\n"
			sec := parseClaimsSection(body)
			if len(sec.Problems) != 0 || len(sec.Rows) != 1 {
				t.Fatalf("parse = %+v", sec)
			}
			if sec.Rows[0].Claim != "a | b" {
				t.Errorf("claim = %q, want %q", sec.Rows[0].Claim, "a | b")
			}
		})

		t.Run("unescaped pipe fails the row", func(t *testing.T) {
			body := "## Claims checked\n\n| File | What the text now claims | Evidence |\n| --- | --- | --- |\n| `README.md` | claim | extra | `README.md:1` |\n"
			sec := parseClaimsSection(body)
			if len(sec.Rows) != 0 || len(sec.Problems) != 1 {
				t.Fatalf("parse = %+v, want one problem", sec)
			}
			for _, want := range []string{"line 5", "want 3", `escape | as \|`} {
				if !strings.Contains(sec.Problems[0], want) {
					t.Errorf("problem %q missing %q", sec.Problems[0], want)
				}
			}
		})

		t.Run("backticks, ./ and markdown links normalize the File cell", func(t *testing.T) {
			for _, fileCell := range []string{"`./README.md`", "[README](README.md)", "[README](<README.md>)", "[README](`README.md`)"} {
				body := "## Claims checked\n\n| File | What the text now claims | Evidence |\n| --- | --- | --- |\n| " + fileCell + " | claim | `README.md:1` |\n"
				sec := parseClaimsSection(body)
				if len(sec.Problems) != 0 || len(sec.Rows) != 1 {
					t.Fatalf("file cell %q: parse = %+v", fileCell, sec)
				}
				if sec.Rows[0].Path != "README.md" {
					t.Errorf("file cell %q: path = %q, want README.md", fileCell, sec.Rows[0].Path)
				}
			}
		})

		t.Run("quoted title containing a semicolon is one item", func(t *testing.T) {
			items, err := splitEvidence(`"works; fine"`)
			if err != nil {
				t.Fatalf("splitEvidence: %v", err)
			}
			if len(items) != 1 || items[0] != `"works; fine"` {
				t.Errorf("items = %q, want one quoted title", items)
			}
		})

		t.Run("header without separator fails", func(t *testing.T) {
			body := "## Claims checked\n\n| File | What the text now claims | Evidence |\n| `README.md` | claim | `README.md:1` |\n"
			sec := parseClaimsSection(body)
			if len(sec.Problems) == 0 || !strings.Contains(sec.Problems[0], "separator") {
				t.Fatalf("parse = %+v, want separator problem", sec)
			}
		})
	})
}

func TestS_295_3_NoWatchedFilesAsksNothingExtra(t *testing.T) {
	f := newFixture(t)
	sha := f.commitFiles(map[string]string{"shared.txt": "line1\nchanged\nline3\n"}, "Change shared")
	f.setGH(f.defaultView(sha))
	stdout, stderr, err := f.run(nil)
	if err != nil {
		t.Fatalf("Run failed without watched files: %v\n%s", err, stderr)
	}
	if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build"}) {
		t.Errorf("make calls = %v, want [check build]", calls)
	}
	if !strings.Contains(stdout, "pr-ready: PR #5 at "+sha) {
		t.Errorf("stdout missing paste block:\n%s", stdout)
	}
	if strings.Contains(stderr, "Claims checked") {
		t.Errorf("stderr mentions Claims checked when nothing watched changed:\n%s", stderr)
	}

	t.Run("extra row for an untouched file is allowed", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"shared.txt": "line1\nchanged\nline3\n"}, "Change shared")
		view := f.defaultView(sha)
		view.Body = claimsBodyWithRows("| `README.md` | unchanged text | `README.md:1` |")
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed with a valid extra row: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build"}) {
			t.Errorf("make calls = %v, want [check build]", calls)
		}
		if !strings.Contains(stdout, "pr-ready: PR #5 at "+sha) {
			t.Errorf("stdout missing paste block:\n%s", stdout)
		}
	})

	t.Run("extra row still needs existing evidence", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"shared.txt": "line1\nchanged\nline3\n"}, "Change shared")
		view := f.defaultView(sha)
		view.Body = claimsBodyWithRows("| `README.md` | unchanged text | `no/such/file.md:1` |")
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded with bad evidence in an extra row")
		}
		if !strings.Contains(stderr, "line 7") || !strings.Contains(stderr, "no/such/file.md:1") {
			t.Errorf("stderr missing bad extra row detail:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("quoted title containing a semicolon resolves", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{
			"README.md":              "changed\n",
			"e2e/web/claims.spec.ts": "test(\"works; fine\", async () => {});\n",
		}, "Change readme and add web test")
		view := f.defaultView(sha)
		view.Body = claimsBodyWithRows(`| ` + "`README.md`" + ` | claim | "works; fine" |`)
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed with a quoted title containing a semicolon: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build"}) {
			t.Errorf("make calls = %v, want [check build]", calls)
		}
		if !strings.Contains(stdout, "pr-ready: PR #5 at "+sha) {
			t.Errorf("stdout missing paste block:\n%s", stdout)
		}
	})
}

func TestS_295_4_RowsResolveAndContinueAsToday(t *testing.T) {
	f := newFixture(t)
	sha := f.commitFiles(map[string]string{
		"README.md":                         "changed\n",
		"docs/design/foo.md":                "design text\n",
		"internal/claimtest/claims_test.go": "package claimtest\n\nfunc TestExistingClaim(t *testing.T) {}\n",
		"e2e/web/claims.spec.ts":            "test(\"claim title\", async () => {});\n",
	}, "Change watched docs with evidence")
	view := f.defaultView(sha)
	view.Body = claimsBodyWithRows(
		"| `./README.md` | the text now claims | `shared.txt:2`; `TestExistingClaim` |",
		"| [design](docs/design/foo.md) | the design now claims | [code](internal/claimtest/claims_test.go:3); \"claim title\" |",
	)
	f.setGH(view)
	stdout, stderr, err := f.run(nil)
	if err != nil {
		t.Fatalf("Run failed: %v\n%s", err, stderr)
	}
	if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build"}) {
		t.Errorf("make calls = %v, want [check build]", calls)
	}
	wantBlock := "pr-ready: PR #5 at " + sha + "\n" +
		"- make check: passed (15 passed, 0 skipped)\n" +
		"- make build: passed (0 passed, 0 skipped)\n" +
		"- make e2e: skipped — no changed path matches .github/workflows/e2e.yml paths (0 passed, 0 skipped)\n"
	if !strings.HasSuffix(stdout, wantBlock) {
		t.Errorf("stdout does not end with expected block:\n%s", stdout)
	}
}

func TestS_295_ParseDiffLines(t *testing.T) {
	diff := "diff --git a/README.md b/README.md\n" +
		"index 1111111..2222222 100644\n" +
		"--- a/README.md\n" +
		"+++ b/README.md\n" +
		"@@ -1,2 +1,3 @@\n" +
		" first\n" +
		" second\n" +
		"+++plus\n" +
		"@@ -10 +11 @@\n" +
		"--double dash deleted\n" +
		"+added\n"
	got := parseDiffLines(diff)
	wantAdded := []changedLine{{Line: 3, Text: "++plus"}, {Line: 11, Text: "added"}}
	wantRemoved := []changedLine{{Line: 10, Text: "-double dash deleted"}}
	if len(got.Added) != len(wantAdded) {
		t.Fatalf("added = %+v, want %+v", got.Added, wantAdded)
	}
	for i := range wantAdded {
		if got.Added[i] != wantAdded[i] {
			t.Errorf("added line %d = %+v, want %+v", i, got.Added[i], wantAdded[i])
		}
	}
	if len(got.Removed) != len(wantRemoved) {
		t.Fatalf("removed = %+v, want %+v", got.Removed, wantRemoved)
	}
	for i := range wantRemoved {
		if got.Removed[i] != wantRemoved[i] {
			t.Errorf("removed line %d = %+v, want %+v", i, got.Removed[i], wantRemoved[i])
		}
	}
}

func TestS_295_5_GitConfigDoesNotChangeClaimsCheck(t *testing.T) {
	t.Run("color.ui always", func(t *testing.T) {
		f := newFixture(t)
		gitCmd(t, f.dir, "config", "--local", "color.ui", "always")
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded without a row under color.ui=always")
		}
		for _, want := range []string{"README.md", "changed"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("color.diff always", func(t *testing.T) {
		f := newFixture(t)
		gitCmd(t, f.dir, "config", "--local", "color.diff", "always")
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		f.setGH(f.defaultView(sha))
		_, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded without a row under color.diff=always")
		}
		if !strings.Contains(stderr, "README.md") {
			t.Errorf("stderr missing README.md:\n%s", stderr)
		}
	})

	t.Run("GIT_EXTERNAL_DIFF that prints nothing", func(t *testing.T) {
		f := newFixture(t)
		ext := filepath.Join(f.binDir, "extdiff")
		writeExecutable(t, ext, "#!/bin/sh\necho EXTERNAL-DIFF\n")
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(map[string]string{"GIT_EXTERNAL_DIFF": ext})
		if err == nil {
			t.Fatal("Run succeeded without a row under GIT_EXTERNAL_DIFF")
		}
		for _, want := range []string{"README.md", "changed"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("GIT_EXTERNAL_DIFF that fails does not block an honest PR", func(t *testing.T) {
		f := newFixture(t)
		ext := filepath.Join(f.binDir, "extdiff-fail")
		writeExecutable(t, ext, "#!/bin/sh\nexit 1\n")
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		view := f.defaultView(sha)
		view.Body = readmeClaimsBody()
		f.setGH(view)
		_, stderr, err := f.run(map[string]string{"GIT_EXTERNAL_DIFF": ext})
		if err != nil {
			t.Fatalf("Run failed with a valid row under a failing GIT_EXTERNAL_DIFF: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build"}) {
			t.Errorf("make calls = %v, want [check build]", calls)
		}
	})

	t.Run("diff.external config", func(t *testing.T) {
		f := newFixture(t)
		ext := filepath.Join(f.binDir, "extdiff-config")
		writeExecutable(t, ext, "#!/bin/sh\nexit 1\n")
		gitCmd(t, f.dir, "config", "--local", "diff.external", ext)
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		view := f.defaultView(sha)
		view.Body = readmeClaimsBody()
		f.setGH(view)
		_, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed with a valid row under diff.external: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build"}) {
			t.Errorf("make calls = %v, want [check build]", calls)
		}
	})

	t.Run("gitattributes -diff and binary", func(t *testing.T) {
		for _, attr := range []string{"README.md -diff\n", "README.md binary\n"} {
			t.Run(strings.TrimSpace(attr), func(t *testing.T) {
				f := newFixture(t)
				sha := f.commitFiles(map[string]string{
					".gitattributes": attr,
					"README.md":      "changed\n",
				}, "Update readme with attributes")
				f.setGH(f.defaultView(sha))
				stdout, stderr, err := f.run(nil)
				if err == nil {
					t.Fatal("Run succeeded without a row for a watched file marked binary/-diff")
				}
				for _, want := range []string{"README.md", "changed"} {
					if !strings.Contains(stderr, want) {
						t.Errorf("stderr missing %q:\n%s", want, stderr)
					}
				}
				if calls := f.makeCalls(); len(calls) != 0 {
					t.Errorf("make calls = %v, want none", calls)
				}
				requireNoBlock(t, stdout)
			})
		}
	})

	t.Run("textconv attribute", func(t *testing.T) {
		f := newFixture(t)
		tc := filepath.Join(f.binDir, "textconv")
		writeExecutable(t, tc, "#!/bin/sh\necho same\n")
		gitCmd(t, f.dir, "config", "--local", "diff.evil.textconv", tc)
		sha := f.commitFiles(map[string]string{
			".gitattributes": "README.md diff=evil\n",
			"README.md":      "changed\n",
		}, "Update readme with textconv")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded without a row under a textconv attribute")
		}
		if !strings.Contains(stderr, "README.md") || !strings.Contains(stderr, "changed") {
			t.Errorf("stderr missing README.md or added line:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("inter-hunk context and blank-line config", func(t *testing.T) {
		f := newFixture(t)
		gitCmd(t, f.dir, "config", "--local", "diff.interHunkContext", "5")
		gitCmd(t, f.dir, "config", "--local", "diff.suppressBlankEmpty", "true")
		sha := f.commitFiles(map[string]string{"README.md": "# test\n\nadded\n"}, "Update readme")
		f.setGH(f.defaultView(sha))
		_, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded without a row under inter-hunk context config")
		}
		if !strings.Contains(stderr, "README.md") || !strings.Contains(stderr, "added") {
			t.Errorf("stderr missing README.md or added line:\n%s", stderr)
		}
	})

	t.Run("status.showUntrackedFiles=no still sees untracked files", func(t *testing.T) {
		f := newFixture(t)
		gitCmd(t, f.dir, "config", "--local", "status.showUntrackedFiles", "no")
		sha := f.commitFiles(map[string]string{"shared.txt": "line1\nchanged\nline3\n"}, "Change shared")
		f.setGH(f.defaultView(sha))
		if err := os.WriteFile(filepath.Join(f.dir, "untracked.txt"), []byte("new\n"), 0o644); err != nil {
			t.Fatalf("write untracked.txt: %v", err)
		}
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded with an untracked file under status.showUntrackedFiles=no")
		}
		if !strings.Contains(stderr, "untracked.txt") {
			t.Errorf("stderr missing untracked file:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("template itself never satisfies the check", func(t *testing.T) {
		template, err := os.ReadFile(filepath.Join("..", "..", ".github", "pull_request_template.md"))
		if err != nil {
			t.Fatalf("read PR template: %v", err)
		}
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		view := f.defaultView(sha)
		view.Body = string(template)
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded with only the PR template as the body")
		}
		if !strings.Contains(stderr, "README.md") {
			t.Errorf("stderr missing README.md:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})
}
