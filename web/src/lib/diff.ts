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

function unquoteGitPath(raw: string): string {
  const value = raw.trim();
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

function parseDiffGitHeader(line: string): { oldPath: string | null; newPath: string | null } {
  const rest = line.slice("diff --git ".length);
  const tokens: string[] = [];
  let i = 0;
  while (i < rest.length && tokens.length < 2) {
    while (i < rest.length && rest[i] === " ") {
      i++;
    }
    if (i >= rest.length) {
      break;
    }
    const start = i;
    if (rest[i] === '"') {
      i++;
      while (i < rest.length) {
        if (rest[i] === "\\") {
          i += 2;
          continue;
        }
        if (rest[i] === '"') {
          i++;
          break;
        }
        i++;
      }
    } else {
      while (i < rest.length && rest[i] !== " ") {
        i++;
      }
    }
    tokens.push(rest.slice(start, i));
  }
  const decode = (raw: string | undefined, prefix: "a/" | "b/") =>
    raw === undefined ? null : stripPrefix(unquoteGitPath(raw), prefix);
  return {
    oldPath: decode(tokens[0], "a/"),
    newPath: decode(tokens[1], "b/"),
  };
}

function pathFromHeader(raw: string, strip: "" | "a/" | "b/"): string | null {
  const token = unquoteGitPath(raw);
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
}

/**
 * Returns, per finding, the index of the diff line it marks, or -1 when it
 * does not match. line > 0 matches the exact path and new-file line; line 0
 * matches the file header.
 */
export function placeFindings(diff: ParsedDiff, findings: DiffFindingRef[]): number[] {
  return findings.map((finding) => findPlacement(diff, finding));
}

export function findPlacement(diff: ParsedDiff, finding: DiffFindingRef): number {
  if (!diff.ok) {
    return -1;
  }
  const file = diff.files.find((item) => item.path !== null && item.path === finding.path);
  if (!file) {
    return -1;
  }
  if (finding.line === 0) {
    return file.headerIndex >= 0 && file.headerIndex < diff.lines.length
      ? file.headerIndex
      : -1;
  }
  if (!Number.isSafeInteger(finding.line) || finding.line < 1) {
    return -1;
  }
  return diff.lines.findIndex(
    (line) =>
      line.fileIndex === file.index &&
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

export function diffHiddenLineCount(diff: ParsedDiff): number {
  return diff.lines.filter((line) => line.hidden).length;
}
