/**
 * Hidden or direction-changing characters that must be flagged in untrusted
 * text: controls, zero-width and bidi characters, blank fillers (U+115F,
 * U+1160, U+2800, U+3164, U+FFA0), variation selectors and tags. A carriage
 * return counts unless it ends a line, where it is an ordinary CRLF.
 */
const HIDDEN_CHARACTERS =
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\u2800\u3164\ufeff\uffa0\ufe00-\ufe0f\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]|\r(?!\n|$)/u;
const HIDDEN_CHARACTERS_ALL = new RegExp(HIDDEN_CHARACTERS.source, "gu");

export function textHasHiddenCharacters(value: string): boolean {
  return HIDDEN_CHARACTERS.test(value);
}

/** Counts the characters in a string that are hidden or direction-changing. */
export function hiddenCharacterCount(value: string): number {
  return value.match(HIDDEN_CHARACTERS_ALL)?.length ?? 0;
}

/**
 * Writes hidden and direction-changing characters as JSON \uXXXX escapes, one
 * escape per UTF-16 unit, so they never appear visually in raw JSON while the
 * parsed value stays the same.
 */
export function escapeHiddenCharactersForJson(value: string): string {
  return value.replace(HIDDEN_CHARACTERS_ALL, (match) => {
    let escaped = "";
    for (let index = 0; index < match.length; index += 1) {
      escaped += `\\u${match.charCodeAt(index).toString(16).padStart(4, "0")}`;
    }
    return escaped;
  });
}
