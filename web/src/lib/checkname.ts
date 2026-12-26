const PREFIX = "merge-checkers/";
const MAX_LEN = 100;
const HEX = "0123456789abcdef";

function allowedByte(b: number): boolean {
  return (
    (b >= 0x61 && b <= 0x7a) || // a-z
    (b >= 0x30 && b <= 0x39) || // 0-9
    b === 0x2e || // .
    b === 0x5f || // _
    b === 0x2f || // /
    b === 0x2d // -
  );
}

/** Per-base check context matching internal/checkname.ContextFor. */
export function checkContextFor(baseRef: string): string {
  if (!baseRef) {
    return "";
  }
  const bytes = new TextEncoder().encode(baseRef);
  let out = PREFIX;
  for (const b of bytes) {
    if (allowedByte(b)) {
      if (out.length + 1 > MAX_LEN) {
        return "";
      }
      out += String.fromCharCode(b);
    } else {
      if (out.length + 3 > MAX_LEN) {
        return "";
      }
      out += "%" + HEX[b >> 4] + HEX[b & 0x0f];
    }
  }
  return out;
}
