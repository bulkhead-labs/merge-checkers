/** Hidden or direction-changing characters that must be flagged in untrusted text. */
export const HIDDEN_CHARACTERS =
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\u3164\ufeff\ufe00-\ufe0f\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/u;

export function textHasHiddenCharacters(value: string): boolean {
  return HIDDEN_CHARACTERS.test(value);
}

/** Counts distinct characters in a string that are hidden or direction-changing. */
export function hiddenCharacterCount(value: string): number {
  let count = 0;
  for (const char of value) {
    if (HIDDEN_CHARACTERS.test(char)) {
      count += 1;
    }
  }
  return count;
}
