import { hiddenCharacterCount, textHasHiddenCharacters } from "./text";

export const DIFF_FIRST_LINES = 2000;
export const DIFF_AUTO_MAX = 10000;

export type DiffLineKind =
  | "header"
  | "meta"
  | "hunk"
  | "context"
  | "add"
  | "del"
  | "note"
  | "plain";

export interface DiffLineInfo {
  /** Exact input line (without its newline); joining all texts with \n equals the input. */
  text: string;
  kind: DiffLineKind;
  oldLine: number | null;
  newLine: number | null;
  fileIndex: number | null;
  /** True on the first header line of a file (a line == 0 finding target). */
  fileHeader: boolean;
  hidden: boolean;
  hiddenChars: number;
}

export interface DiffFileInfo {
  index: number;
  path: string | null;
  oldPath: string | null;
  headerIndex: number;
}

export interface ParsedDiffOk {
  ok: true;
  lines: DiffLineInfo[];
  files: DiffFileInfo[];
}

export interface ParsedDiffFallback {
  ok: false;
  lines: DiffLineInfo[];
  reason: string;
}

export type ParsedDiff = ParsedDiffOk | ParsedDiffFallback;

function unquoteGitPath(value: string): string {
  if (!(value.startsWith('"') && value.endsWith('"')) || value.length < 2) {
    return value;
  }
  const inner = value.slice(1, -1);
  const bytes: number[] = [];
  const encoder = new TextEncoder();
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (ch !== "\\" || i + 1 >= inner.length) {
      for (const byte of encoder.encode(ch)) {
        bytes.push(byte);
      }
      continue;
    }
    const next = inner[++i]!;
    switch (next) {
      case "n":
        bytes.push(10);
        break;
      case "t":
        bytes.push(9);
        break;
      case "r":
        bytes.push(13);
        break;
      case "b":
        bytes.push(8);
        break;
      case "f":
        bytes.push(12);
        break;
      case "v":
        bytes.push(11);
        break;
      case "a":
        bytes.push(7);
        break;
      case "\\":
      case '"':
        bytes.push(next.charCodeAt(0));
        break;
      default:
        if (next >= "0" && next <= "7") {
          let oct = next;
          while (oct.length < 3 && i + 1 < inner.length && inner[i + 1]! >= "0" && inner[i + 1]! <= "7") {
            oct += inner[++i]!;
          }
          bytes.push(parseInt(oct, 8) & 0xff);
        } else {
          bytes.push(next.charCodeAt(0));
        }
        break;
    }
  }
  try {
    return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes));
  } catch {
    return value.slice(1, -1);
  }
}

function stripPrefix(path: string, prefix: "a/" | "b/"): string {
  return path.startsWith(prefix) ? path.slice(prefix.length) : path;
}

const QUOTED_PAIR = /^("(?:[^"\\]|\\.)*") ("(?:[^"\\]|\\.)*")$/;

/**
 * Reads the paths of a `diff --git` line. Git does not quote spaces, so an
 * unquoted header is ambiguous: a file named `a src/login.ts` would read as
 * `src/login.ts` if it were split on spaces. An unquoted header is accepted
 * only when both halves name the same path; otherwise the paths stay unknown
 * and only the unambiguous ---/+++ or rename lines can supply them.
 */
function parseDiffGitHeader(line: string): { oldPath: string | null; newPath: string | null } {
  const unknown = { oldPath: null, newPath: null };
  const rest = line.slice("diff --git ".length);
  const quoted = QUOTED_PAIR.exec(rest);
  if (quoted) {
    const oldRaw = unquoteGitPath(quoted[1]!);
    const newRaw = unquoteGitPath(quoted[2]!);
    return oldRaw.startsWith("a/") && newRaw.startsWith("b/")
      ? { oldPath: oldRaw.slice(2), newPath: newRaw.slice(2) }
      : unknown;
  }
  // "a/" + path + " b/" + path: the two equal halves fix where the split is.
  const length = (rest.length - "a/ b/".length) / 2;
  if (!Number.isInteger(length) || length < 1) {
    return unknown;
  }
  const path = rest.slice(2, 2 + length);
  return rest === `a/${path} b/${path}` ? { oldPath: path, newPath: path } : unknown;
}

/** Path of a ---, +++ or rename line. Only git's own trailing tab is removed. */
function pathFromHeader(raw: string, strip: "" | "a/" | "b/"): string | null {
  const token = unquoteGitPath(raw.endsWith("\t") ? raw.slice(0, -1) : raw);
  if (token === "" || token === "/dev/null") {
    return null;
  }
  return strip ? stripPrefix(token, strip) : token;
}

function makeLine(
  text: string,
  kind: DiffLineKind,
  fileIndex: number | null,
  overrides: Partial<Omit<DiffLineInfo, "text" | "kind" | "fileIndex">> = {},
): DiffLineInfo {
  return {
    text,
    kind,
    fileIndex,
    oldLine: overrides.oldLine ?? null,
    newLine: overrides.newLine ?? null,
    fileHeader: overrides.fileHeader ?? false,
    hidden: textHasHiddenCharacters(text),
    hiddenChars: hiddenCharacterCount(text),
  };
}

function fallbackLines(rawLines: string[]): DiffLineInfo[] {
  return rawLines.map((text) => makeLine(text, "plain", null));
}

interface WorkingFile extends DiffFileInfo {
  gitOld: string | null;
  gitNew: string | null;
  sawOldHeader: boolean;
  sawNewHeader: boolean;
  sawHunk: boolean;
  newPath: string | null;
}

/**
 * Parses a unified diff by the line counts in each @@ header, never by line
 * prefix alone. On any count mismatch it returns the whole diff as plain
 * lines so the caller can show it without line numbers. No line is ever
 * dropped: lines joined with \n always equal the input.
 */
export function parseDiff(raw: string): ParsedDiff {
  const rawLines = raw.split("\n");
  const lines: DiffLineInfo[] = [];
  const files: WorkingFile[] = [];
  let current: WorkingFile | null = null;
  let currentHeaderOpen = false;
  let mismatch = false;

  const push = (
    text: string,
    kind: DiffLineKind,
    fileIndex: number | null,
    overrides: Partial<Omit<DiffLineInfo, "text" | "kind" | "fileIndex">> = {},
  ) => {
    lines.push(makeLine(text, kind, fileIndex, overrides));
  };

  const startFile = (line: string) => {
    const git = parseDiffGitHeader(line);
    const file: WorkingFile = {
      index: files.length,
      path: null,
      oldPath: null,
      headerIndex: lines.length,
      gitOld: git.oldPath,
      gitNew: git.newPath,
      sawOldHeader: false,
      sawNewHeader: false,
      sawHunk: false,
      newPath: null,
    };
    files.push(file);
    current = file;
    currentHeaderOpen = true;
    push(line, "header", file.index, { fileHeader: true });
  };

  outer: for (let i = 0; i < rawLines.length; ) {
    const line = rawLines[i]!;
    if (line.startsWith("diff --git ")) {
      currentHeaderOpen = false;
      startFile(line);
      i++;
      continue;
    }
    if (line.startsWith("@@")) {
      if (!current) {
        mismatch = true;
        break;
      }
      currentHeaderOpen = false;
      const match = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
      if (!match) {
        mismatch = true;
        break;
      }
      const oldStart = Number(match[1]);
      const oldCount = match[2] === undefined ? 1 : Number(match[2]);
      const newStart = Number(match[3]);
      const newCount = match[4] === undefined ? 1 : Number(match[4]);
      if (
        !Number.isSafeInteger(oldStart) ||
        !Number.isSafeInteger(oldCount) ||
        !Number.isSafeInteger(newStart) ||
        !Number.isSafeInteger(newCount) ||
        oldCount < 0 ||
        newCount < 0
      ) {
        mismatch = true;
        break;
      }
      current.sawHunk = true;
      push(line, "hunk", current.index);
      i++;
      let oldLine = oldStart;
      let newLine = newStart;
      let oldRem = oldCount;
      let newRem = newCount;
      while (oldRem > 0 || newRem > 0) {
        if (i >= rawLines.length) {
          mismatch = true;
          break outer;
        }
        const body = rawLines[i]!;
        if (body.startsWith("\\")) {
          push(body, "note", current.index);
          i++;
          continue;
        }
        if (oldRem > 0 && newRem > 0 && body.startsWith(" ")) {
          push(body, "context", current.index, { oldLine, newLine });
          oldLine++;
          newLine++;
          oldRem--;
          newRem--;
          i++;
          continue;
        }
        if (oldRem > 0 && body.startsWith("-")) {
          push(body, "del", current.index, { oldLine });
          oldLine++;
          oldRem--;
          i++;
          continue;
        }
        if (newRem > 0 && body.startsWith("+")) {
          push(body, "add", current.index, { newLine });
          newLine++;
          newRem--;
          i++;
          continue;
        }
        mismatch = true;
        break outer;
      }
      // A "\ No newline at end of file" marker may follow the last body line.
      while (i < rawLines.length && rawLines[i]!.startsWith("\\")) {
        push(rawLines[i]!, "note", current.index);
        i++;
      }
      continue;
    }
    if (!current) {
      if (line.startsWith("--- ")) {
        const file: WorkingFile = {
          index: files.length,
          path: null,
          oldPath: null,
          headerIndex: lines.length,
          gitOld: null,
          gitNew: null,
          sawOldHeader: false,
          sawNewHeader: false,
          sawHunk: false,
          newPath: null,
        };
        files.push(file);
        current = file;
        file.oldPath = pathFromHeader(line.slice(4), "a/");
        file.sawOldHeader = true;
        push(line, "header", file.index, { fileHeader: true });
        i++;
        continue;
      }
      push(line, "plain", null);
      i++;
      continue;
    }
    const file = current;
    if (
      (line.startsWith("--- ") && (file.sawOldHeader || file.sawHunk)) ||
      (line.startsWith("+++ ") && (file.sawNewHeader || file.sawHunk))
    ) {
      // A second path header would silently rename the file being shown.
      mismatch = true;
      break;
    }
    if (line.startsWith("--- ")) {
      file.oldPath = pathFromHeader(line.slice(4), "a/");
      file.sawOldHeader = true;
      push(line, "header", file.index, { fileHeader: currentHeaderOpen });
      currentHeaderOpen = false;
      i++;
      continue;
    }
    if (line.startsWith("+++ ")) {
      file.newPath = pathFromHeader(line.slice(4), "b/");
      file.sawNewHeader = true;
      push(line, "header", file.index, { fileHeader: currentHeaderOpen });
      currentHeaderOpen = false;
      i++;
      continue;
    }
    if (line.startsWith("rename from ")) {
      file.oldPath = pathFromHeader(line.slice("rename from ".length), "");
      push(line, "meta", file.index);
      i++;
      continue;
    }
    if (line.startsWith("rename to ")) {
      file.newPath = pathFromHeader(line.slice("rename to ".length), "");
      push(line, "meta", file.index);
      i++;
      continue;
    }
    if (
      line.startsWith("+") ||
      line.startsWith("-") ||
      (line.startsWith(" ") && line !== " ")
    ) {
      // A body line outside a hunk means the @@ counts did not add up.
      mismatch = true;
      break;
    }
    const kind: DiffLineKind = line.startsWith("\\") ? "note" : "meta";
    push(line, kind, file.index);
    i++;
  }

  if (mismatch) {
    return {
      ok: false,
      lines: fallbackLines(rawLines),
      reason: "Line counts in a hunk header did not match its lines.",
    };
  }

  const outFiles: DiffFileInfo[] = files.map((file) => {
    const oldPath = file.sawOldHeader ? file.oldPath : (file.oldPath ?? file.gitOld);
    const newPath = file.sawNewHeader ? file.newPath : (file.newPath ?? file.gitNew);
    const path = newPath ?? oldPath ?? file.gitNew ?? file.gitOld;
    return {
      index: file.index,
      path,
      oldPath,
      headerIndex: file.headerIndex,
    };
  });

  return { ok: true, lines, files: outFiles };
}

export interface DiffFindingRef {
  path: string;
  line: number;
  /** Shown to screen readers on the marker, as text only. */
  check?: string;
  message?: string;
}

/**
 * Returns, per finding, the index of the diff line it marks, or -1 when it
 * does not match. line > 0 matches the exact path and new-file line; line 0
 * is about the whole file and matches its header, by the old path too when the
 * file was renamed. Every entry for the path is searched: git writes two when a
 * file changes type.
 */
export function placeFindings(diff: ParsedDiff, findings: DiffFindingRef[]): number[] {
  return findings.map((finding) => findPlacement(diff, finding));
}

export function findPlacement(diff: ParsedDiff, finding: DiffFindingRef): number {
  if (!diff.ok) {
    return -1;
  }
  const files = diff.files.filter((item) => item.path !== null && item.path === finding.path);
  if (finding.line === 0) {
    const file = files[0] ?? diff.files.find((item) => item.oldPath === finding.path);
    return file ? file.headerIndex : -1;
  }
  if (files.length === 0 || !Number.isSafeInteger(finding.line) || finding.line < 1) {
    return -1;
  }
  const indexes = new Set(files.map((file) => file.index));
  return diff.lines.findIndex(
    (line) =>
      line.fileIndex !== null &&
      indexes.has(line.fileIndex) &&
      line.newLine === finding.line &&
      (line.kind === "context" || line.kind === "add"),
  );
}

/** How many diff lines to show: the first 2,000, stretched to a mark, capped at 10,000. */
export function visibleDiffLimit(
  totalLines: number,
  markedLineIndexes: number[],
  showAll: boolean,
): number {
  if (showAll || totalLines <= DIFF_FIRST_LINES) {
    return totalLines;
  }
  let limit = DIFF_FIRST_LINES;
  for (const index of markedLineIndexes) {
    if (index >= 0) {
      limit = Math.max(limit, Math.min(index + 1, DIFF_AUTO_MAX));
    }
  }
  return Math.min(limit, totalLines);
}

/** What a reader of this diff has to know about it, in words; null when it's fine. */
export interface DiffNotices {
  /** How many lines are on the page. */
  shown: number;
  unnumbered: string | null;
  hidden: string | null;
  short: string | null;
}

export function diffNotices(
  diff: ParsedDiff,
  markedLineIndexes: number[],
  findingCount: number,
  showAll: boolean,
): DiffNotices {
  const total = diff.lines.length;
  const shown = visibleDiffLimit(total, markedLineIndexes, showAll);
  const hidden = diffHiddenLineCount(diff);
  // Never claims marks on lines that aren't on the page.
  const rest = diff.lines.slice(shown).filter((line) => line.hidden).length;
  return {
    shown,
    unnumbered: diff.ok
      ? null
      : `Line numbers aren't available for this diff.${
          findingCount > 0 ? " Findings can't be marked on it." : ""
        }`,
    hidden:
      hidden === 0
        ? null
        : `${hidden === 1 ? "1 line has" : `${hidden} lines have`} hidden or direction-changing characters and ${
            hidden === 1 ? "is" : "are"
          } marked.${rest > 0 ? ` ${rest} of them ${rest === 1 ? "is" : "are"} past the lines shown.` : ""}`,
    short:
      shown < total
        ? `Showing ${shown.toLocaleString("en-US")} of ${total.toLocaleString("en-US")} lines`
        : null,
  };
}

export function diffHiddenLineCount(diff: ParsedDiff): number {
  return diff.lines.filter((line) => line.hidden).length;
}
