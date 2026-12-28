import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { DiffView } from "../components/DiffView";
import {
  DIFF_AUTO_MAX,
  DIFF_FIRST_LINES,
  diffHiddenLineCount,
  parseDiff,
  placeFindings,
  visibleDiffLimit,
} from "./diff";
import { hiddenCharacterCount, textHasHiddenCharacters } from "./text";

const SIMPLE_DIFF = [
  "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml",
  "index 1111111..2222222 100644",
  "--- a/.github/workflows/ci.yml",
  "+++ b/.github/workflows/ci.yml",
  "@@ -1,2 +1,3 @@",
  " name: CI",
  "+run: evil",
  " on: push",
  "",
].join("\n");

function lineTexts(diff: ReturnType<typeof parseDiff>): string {
  return diff.lines.map((line) => line.text).join("\n");
}

describe("S-258-3 diff parser and placements", () => {
  it("parses by hunk counts, keeps every line and numbers both sides", () => {
    const diff = parseDiff(SIMPLE_DIFF);
    expect(diff.ok).toBe(true);
    expect(lineTexts(diff)).toBe(SIMPLE_DIFF);
    if (!diff.ok) return;
    expect(diff.files).toHaveLength(1);
    expect(diff.files[0]!.path).toBe(".github/workflows/ci.yml");
    expect(diff.files[0]!.oldPath).toBe(".github/workflows/ci.yml");
    const kinds = diff.lines.map((line) => line.kind);
    expect(kinds).toEqual([
      "header",
      "meta",
      "header",
      "header",
      "hunk",
      "context",
      "add",
      "context",
      "meta",
    ]);
    const context = diff.lines.filter((line) => line.kind === "context");
    expect(context.map((line) => [line.oldLine, line.newLine])).toEqual([
      [1, 1],
      [2, 3],
    ]);
    const add = diff.lines.find((line) => line.kind === "add")!;
    expect([add.oldLine, add.newLine]).toEqual([null, 2]);
  });

  it("does not treat a deleted -- line as a file header", () => {
    const raw = [
      "diff --git a/f.txt b/f.txt",
      "--- a/f.txt",
      "+++ b/f.txt",
      "@@ -1,2 +1,2 @@",
      " keep",
      "--- not a header",
      "+++ also not a header",
      "",
    ].join("\n");
    const diff = parseDiff(raw);
    expect(diff.ok).toBe(true);
    if (!diff.ok) return;
    expect(diff.files).toHaveLength(1);
    expect(diff.files[0]!.path).toBe("f.txt");
    expect(diff.lines.filter((line) => line.kind === "del").map((line) => line.text)).toEqual([
      "--- not a header",
    ]);
    expect(diff.lines.filter((line) => line.kind === "add").map((line) => line.text)).toEqual([
      "+++ also not a header",
    ]);
    expect(lineTexts(diff)).toBe(raw);
  });

  it("handles quoted paths, /dev/null, renames, binary and mode-only files", () => {
    const quoted = parseDiff(
      [
        'diff --git "a/dir/a b.txt" "b/dir/a b.txt"',
        '--- "a/dir/a b.txt"',
        '+++ "b/dir/a b.txt"',
        "@@ -1 +1 @@",
        "-old",
        "+new",
        "",
      ].join("\n"),
    );
    expect(quoted.ok).toBe(true);
    if (quoted.ok) expect(quoted.files[0]!.path).toBe("dir/a b.txt");

    const added = parseDiff(
      ["diff --git a/new.txt b/new.txt", "--- /dev/null", "+++ b/new.txt", "@@ -0,0 +1 @@", "+hi", ""].join("\n"),
    );
    expect(added.ok).toBe(true);
    if (added.ok) {
      expect(added.files[0]!.path).toBe("new.txt");
      expect(added.files[0]!.oldPath).toBe(null);
    }

    const deleted = parseDiff(
      ["diff --git a/old.txt b/old.txt", "--- a/old.txt", "+++ /dev/null", "@@ -1 +0,0 @@", "-bye", ""].join("\n"),
    );
    expect(deleted.ok).toBe(true);
    if (deleted.ok) expect(deleted.files[0]!.path).toBe("old.txt");

    const renamed = parseDiff(
      ["diff --git a/old.txt b/new.txt", "similarity index 100%", "rename from old.txt", "rename to new.txt", ""].join("\n"),
    );
    expect(renamed.ok).toBe(true);
    if (renamed.ok) expect(renamed.files[0]!.path).toBe("new.txt");

    const binary = parseDiff(
      ["diff --git a/img.png b/img.png", "index 1111111..2222222 100644", "Binary files a/img.png and b/img.png differ", ""].join("\n"),
    );
    expect(binary.ok).toBe(true);
    if (binary.ok) expect(binary.files[0]!.path).toBe("img.png");

    const modeOnly = parseDiff(
      ["diff --git a/run.sh b/run.sh", "old mode 100644", "new mode 100755", ""].join("\n"),
    );
    expect(modeOnly.ok).toBe(true);
    if (modeOnly.ok) expect(modeOnly.files[0]!.path).toBe("run.sh");

    for (const raw of [
      ["diff --git a/x b/x", "index 1..2", "--- a/x", "+++ b/x", "@@ -1 +1 @@", "-a", "\\ No newline at end of file", "+b", "\\ No newline at end of file", ""].join("\n"),
    ]) {
      const diff = parseDiff(raw);
      expect(diff.ok).toBe(true);
      expect(lineTexts(diff)).toBe(raw);
      if (diff.ok) expect(diff.lines.filter((line) => line.kind === "note")).toHaveLength(2);
    }
  });

  it("falls back to plain lines on a bad @@ count mismatch", () => {
    const raw = [
      "diff --git a/x b/x",
      "--- a/x",
      "+++ b/x",
      "@@ -1,5 +1,5 @@",
      " one",
      " two",
      "",
    ].join("\n");
    const diff = parseDiff(raw);
    expect(diff.ok).toBe(false);
    expect(lineTexts(diff)).toBe(raw);
    const html = renderToStaticMarkup(<DiffView text={raw} />);
    expect(html).toContain("Line numbers aren&#x27;t available for this diff.");
    expect(html).toContain("one");
    expect(html).toContain("two");
  });

  it("places findings on exact new-file lines and file headers only", () => {
    const diff = parseDiff(SIMPLE_DIFF);
    expect(diff.ok).toBe(true);
    const placement = placeFindings(diff, [
      { path: ".github/workflows/ci.yml", line: 0 },
      { path: ".github/workflows/ci.yml", line: 2 },
      { path: ".github/workflows/ci.yml", line: 3 },
      { path: "other.yml", line: 2 },
      { path: ".github/workflows/ci.yml", line: 99 },
    ]);
    expect(placement[0]).toBe(0);
    expect(placement[1]).toBe(6);
    expect(placement[2]).toBe(7);
    expect(placement[3]).toBe(-1);
    expect(placement[4]).toBe(-1);
  });

  it("truncates long diffs with a notice above and below and show all", () => {
    expect(visibleDiffLimit(3000, [], false)).toBe(2000);
    expect(visibleDiffLimit(3000, [2500], false)).toBe(2501);
    expect(visibleDiffLimit(20000, [15000], false)).toBe(DIFF_AUTO_MAX);
    expect(visibleDiffLimit(3000, [], true)).toBe(3000);
    expect(visibleDiffLimit(500, [400], false)).toBe(500);

    const body = [`+${"x".repeat(20)}`];
    const builder = [
      "diff --git a/big.txt b/big.txt",
      "--- a/big.txt",
      "+++ b/big.txt",
      `@@ -0,0 +1,3000 @@`,
      ...Array.from({ length: 3000 }, (_, i) => `+line ${i + 1}`),
      "",
    ].join("\n");
    expect(body.length).toBe(1);
    const diff = parseDiff(builder);
    expect(diff.ok).toBe(true);
    const html = renderToStaticMarkup(<DiffView text={builder} />);
    expect(html).toContain("Showing 2,000 of 3,005 lines");
    expect((html.match(/Showing 2,000 of 3,005 lines/g) ?? []).length).toBe(2);
    expect(html).toContain("Show all");
    expect(html).not.toContain("line 1997");
    expect(html).toContain("line 1996");
    // A finding past the first 2,000 lines stretches the view to reach it.
    const marked = renderToStaticMarkup(
      <DiffView text={builder} findings={[{ path: "big.txt", line: 2500 }]} />,
    );
    expect(marked).toContain("Showing 2,504 of 3,005 lines");
    expect(marked).toContain("line 2500");
    expect(marked).not.toContain("line 2501");
    expect(marked).toContain('id="finding-0"');
  });

  it("warns about hidden or direction-changing characters and marks those lines", () => {
    const raw = [
      "diff --git a/x b/x",
      "--- a/x",
      "+++ b/x",
      "@@ -0,0 +1,2 @@",
      "+safe",
      "+a\u202eb",
      "",
    ].join("\n");
    const diff = parseDiff(raw);
    expect(diffHiddenLineCount(diff)).toBe(1);
    const html = renderToStaticMarkup(<DiffView text={raw} />);
    expect(html).toContain("1 line has hidden or direction-changing characters and is marked.");
    expect(html).toContain('data-hidden="true"');
    expect(html).toContain("diff-line-hidden");
  });
});

describe("S-258-10 hostile diff text stays text and loses no line", () => {
  const file = (header: string[], body: string[]) => [...header, ...body];
  const LOGIN = file(
    ["diff --git a/src/login.ts b/src/login.ts", "index 1..2 100644", "--- a/src/login.ts", "+++ b/src/login.ts"],
    ["@@ -1 +1,2 @@", " keep", "+steal()"],
  );
  const FINDINGS = [
    { path: "src/login.ts", line: 2 },
    { path: "src/login.ts", line: 0 },
  ];

  it("does not let a crafted file name take another file's findings", () => {
    // Git quotes none of these names, and sorts them before src/login.ts.
    const decoys = [
      // An empty file named "a src/login.ts".
      ["diff --git a/a src/login.ts b/a src/login.ts", "new file mode 100644", "index 0..e69de29"],
      // The same name with content: git ends the path with a tab.
      [
        "diff --git a/a src/login.ts b/a src/login.ts",
        "--- a/a src/login.ts\t",
        "+++ b/a src/login.ts\t",
        "@@ -1 +1,2 @@",
        " keep",
        "+decoy",
      ],
      // A trailing space, which trimming would remove.
      [
        "diff --git a/src/login.ts  b/src/login.ts ",
        "--- a/src/login.ts \t",
        "+++ b/src/login.ts \t",
        "@@ -1 +1,2 @@",
        " keep",
        "+decoy",
      ],
      // A name that contains " b/" can be split in more than one place.
      ["diff --git a/x b/src/login.ts b/x b/src/login.ts", "new file mode 100644", "index 0..e69de29"],
      // Quoted names.
      ['diff --git "a/\\tb/src/login.ts" "b/\\tb/src/login.ts"', "new file mode 100644", "index 0..e69de29"],
    ];
    for (const decoy of decoys) {
      const diff = parseDiff([...decoy, ...LOGIN, ""].join("\n"));
      expect(diff.ok, decoy[0]).toBe(true);
      if (!diff.ok) continue;
      expect(diff.files[0]!.path, decoy[0]).not.toBe("src/login.ts");
      expect(diff.files[1]!.path).toBe("src/login.ts");
      const [line, whole] = placeFindings(diff, FINDINGS);
      expect(diff.lines[line!]!.text, decoy[0]).toBe("+steal()");
      expect(whole, decoy[0]).toBe(decoy.length);
    }
    const spaced = parseDiff([...decoys[1]!, ""].join("\n"));
    expect(spaced.ok && spaced.files[0]!.path).toBe("a src/login.ts");
    const empty = parseDiff([...decoys[0]!, ""].join("\n"));
    expect(empty.ok && empty.files[0]!.path).toBe("a src/login.ts");
  });

  it("finds the line when a file has two entries because its type changed", () => {
    const raw = [
      "diff --git a/src/login.ts b/src/login.ts",
      "deleted file mode 120000",
      "--- a/src/login.ts",
      "+++ /dev/null",
      "@@ -1 +0,0 @@",
      "-target",
      "\\ No newline at end of file",
      "diff --git a/src/login.ts b/src/login.ts",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/src/login.ts",
      "@@ -0,0 +1,2 @@",
      "+keep",
      "+steal()",
      "",
    ].join("\n");
    const diff = parseDiff(raw);
    expect(diff.ok).toBe(true);
    const [line, whole] = placeFindings(diff, FINDINGS);
    expect(diff.lines[line!]!.text).toBe("+steal()");
    expect(whole).toBe(0);
  });

  it("marks a whole-file finding on a renamed file by its old path", () => {
    const diff = parseDiff(
      [
        "diff --git a/.github/workflows/ci.yml b/moved here.yml",
        "similarity index 100%",
        "rename from .github/workflows/ci.yml",
        "rename to moved here.yml",
        "",
      ].join("\n"),
    );
    expect(diff.ok && diff.files[0]!.path).toBe("moved here.yml");
    expect(placeFindings(diff, [{ path: ".github/workflows/ci.yml", line: 0 }])).toEqual([0]);
  });

  it("refuses a second path header that would rename the file being shown", () => {
    const raw = [...LOGIN, "--- a/other.ts", "+++ b/other.ts", ""].join("\n");
    expect(parseDiff(raw).ok).toBe(false);
    expect(lineTexts(parseDiff(raw))).toBe(raw);
  });

  it("marks hidden characters and keeps the warnings on the plain fallback", () => {
    const raw = ["diff --git a/x b/x", "--- a/x", "+++ b/x", "@@ -0,0 +1,9 @@", "+safe", "+a\u202eb"].join("\n");
    expect(parseDiff(raw).ok).toBe(false);
    const html = renderToStaticMarkup(
      <DiffView
        text={raw}
        findings={[{ path: "x", line: 1 }]}
        markingsEnabled={false}
        markingsWarning="This diff is for a different commit."
      />,
    );
    expect(html).toContain("Line numbers aren&#x27;t available for this diff. Findings can&#x27;t be marked on it.");
    expect(html).toContain("This diff is for a different commit.");
    expect(html).toContain("1 line has hidden or direction-changing characters and is marked.");
    expect(html.match(/data-hidden="true"/g)).toHaveLength(1);
    expect(html).toMatch(/data-hidden="true".*<span class="diff-line-text">\+a\u202eb<\/span>/);
    for (const line of raw.split("\n")) {
      expect(html).toContain(`<span class="diff-line-text">${line}</span>`);
    }
  });

  it("does not claim to mark hidden characters on lines that are not shown", () => {
    const lines = Array.from({ length: 2500 }, (_, i) => (i === 10 || i > 2400 ? "+\u200bx" : "+x"));
    for (const count of [2500, 9999]) {
      const raw = ["diff --git a/x b/x", "--- a/x", "+++ b/x", `@@ -0,0 +1,${count} @@`, ...lines].join("\n");
      const html = renderToStaticMarkup(<DiffView text={raw} />);
      expect(html).toContain("100 lines have hidden or direction-changing characters and are marked. 99 of them are past the lines shown.");
      expect(html).toContain("Show all");
    }
  });

  it("flags a carriage return inside a line and blank fillers, not CRLF", () => {
    for (const text of ["// note\rsteal()", "a\u2800", "a\u115f", "a\u1160", "a\uffa0", "a\u200b"]) {
      expect(textHasHiddenCharacters(text), JSON.stringify(text)).toBe(true);
      expect(hiddenCharacterCount(text), JSON.stringify(text)).toBe(1);
    }
    for (const text of ["plain\r", "one\r\ntwo\r\n", "tab\there", "caf\u00e9"]) {
      expect(textHasHiddenCharacters(text), JSON.stringify(text)).toBe(false);
      expect(hiddenCharacterCount(text), JSON.stringify(text)).toBe(0);
    }
  });

  it("names each marker for screen readers, as text", () => {
    const html = renderToStaticMarkup(
      <DiffView
        text={[...LOGIN, ""].join("\n")}
        findings={[{ path: "src/login.ts", line: 2, check: "first-check", message: "<b>steals</b>" }]}
      />,
    );
    expect(html).toContain(
      '<span class="visually-hidden">Finding from first-check: &lt;b&gt;steals&lt;/b&gt;</span>',
    );
  });

  it("keeps script tags, fake headers and a very long line as escaped text", () => {
    const longLine = `+${"a".repeat(1_000_000)}`;
    const raw = [
      "diff --git a/<script>alert(1)</script> b/<script>alert(1)</script>",
      "--- a/<script>alert(1)</script>",
      "+++ b/<script>alert(1)</script>",
      "@@ -0,0 +1,2 @@",
      "+<img src=x onerror=alert(2)>",
      longLine,
      "",
    ].join("\n");
    const diff = parseDiff(raw);
    expect(diff.ok).toBe(true);
    expect(lineTexts(diff)).toBe(raw);
    if (!diff.ok) return;
    expect(diff.files[0]!.path).toBe("<script>alert(1)</script>");
    const html = renderToStaticMarkup(
      <DiffView
        text={raw}
        findings={[{ path: "<script>alert(1)</script>", line: 2 }]}
      />,
    );
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).not.toContain("<img src=x onerror=alert(2)>");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img src=x onerror=alert(2)&gt;");
    expect(html).toContain(longLine);
    expect(html).toContain('id="finding-0"');
  });

  it("places a finding id from the index only and not from hostile text", () => {
    const raw = [
      "diff --git a/x b/x",
      "--- a/x",
      "+++ b/x",
      "@@ -0,0 +1 @@",
      "+new",
      "",
    ].join("\n");
    const html = renderToStaticMarkup(
      <DiffView
        text={raw}
        findings={[{ path: "x", line: 1 }]}
        markingsEnabled={false}
        markingsWarning="This diff is for a different commit, so findings aren&#x27;t marked on lines."
      />,
    );
    expect(html).not.toContain('id="finding-0"');
    expect(html).toContain("diff-markings-warning");
  });
});
