import type { PolicyDiffChange, PolicyDocument } from "../api/client";
import { escapeHiddenCharactersForJson, textHasHiddenCharacters } from "./text";

/** One value that differs between two rules documents; null where it isn't there. */
export interface PolicyLeafChange {
  path: string;
  before: string | null;
  after: string | null;
}

/** True when any text or name in the value has hidden characters. */
export function hasHiddenText(value: unknown): boolean {
  if (typeof value === "string") {
    return textHasHiddenCharacters(value);
  }
  return (
    typeof value === "object" &&
    value !== null &&
    Object.entries(value).some(([name, item]) => textHasHiddenCharacters(name) || hasHiddenText(item))
  );
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const ORDER = " (order)";

/**
 * Every value in a document by its path, named as policydiff names them: a check
 * by its id, a list of plain values as one value. It knows no field by name, so a
 * new one is found too. An empty object counts as a value.
 */
function leaves(value: unknown, path: string, found: Map<string, string>): Map<string, string> {
  const inside = (name: string) => (path === "" ? name : `${path}.${name}`);
  if (Array.isArray(value) && value.some((item) => typeof item === "object" && item !== null)) {
    const names = value.map((item) => (isRecord(item) && typeof item.id === "string" ? item.id : null));
    const named = !names.includes(null) && new Set(names).size === names.length;
    found.set(`${path}${ORDER}`, print(named ? names : value));
    value.forEach((item, index) => leaves(item, inside(named ? names[index]! : `#${index}`), found));
  } else if (isRecord(value) && Object.keys(value).length > 0) {
    for (const [name, item] of Object.entries(value)) {
      leaves(item, inside(name), found);
    }
  } else {
    found.set(path, print(value));
  }
  return found;
}

function print(value: unknown): string {
  return escapeHiddenCharactersForJson(JSON.stringify(value) ?? String(value));
}

/** What a record about a whole entry shows of it (internal/policydiff: checkSummary, endpointSummary, ruleSummary). */
const SHOWN_BY_ENTRY: ReadonlyArray<[entry: RegExp, shows: readonly string[]]> = [
  [/^checks\.[^.]+$/, ["id", "mode", "kind", "weight"]],
  [/^models\.[^.]+$/, ["provider", "model", "base_url", "key_name"]],
  [/^checks\.[^.]+\.rule$/, ["type", "classes"]],
];

function shows(record: PolicyDiffChange, path: string): boolean {
  if (record.path === path || `${record.path}${ORDER}` === path) {
    return true;
  }
  const entry = SHOWN_BY_ENTRY.find(([pattern]) => pattern.test(record.path));
  return entry !== undefined && entry[1].some((field) => path === `${record.path}.${field}`);
}

/**
 * The differences between two rules documents that no record of the gate's own list
 * shows, so that none is left out without a word. When in doubt it lists one twice.
 */
export function unlistedChanges(
  base: PolicyDocument,
  proposed: PolicyDocument,
  records: readonly PolicyDiffChange[],
): PolicyLeafChange[] {
  const before = leaves(base, "", new Map());
  const after = leaves(proposed, "", new Map());
  const gone = (path: string) => !before.has(path) || !after.has(path);
  /** It only went from empty to filled, or back: what is in it is listed itself. */
  const filled = (path: string) =>
    [...(before.has(path) ? after : before).keys()].some((other) => other.startsWith(`${path}.`));
  return [...new Set([...before.keys(), ...after.keys()])]
    .sort()
    .filter((path) => before.get(path) !== after.get(path))
    .filter((path) => (path.endsWith(ORDER) ? !gone(path) && reordered(before.get(path)!, after.get(path)!) : !(gone(path) && filled(path))))
    .filter((path) => !records.some((record) => shows(record, path)))
    .map((path) => ({ path, before: before.get(path) ?? null, after: after.get(path) ?? null }));
}

/** False when entries were only added or removed: each of those is listed itself. */
function reordered(before: string, after: string): boolean {
  const [old, now] = [JSON.parse(before) as unknown[], JSON.parse(after) as unknown[]];
  if (![...old, ...now].every((name) => typeof name === "string")) {
    return true;
  }
  return print(old.filter((name) => now.includes(name))) !== print(now.filter((name) => old.includes(name)));
}
