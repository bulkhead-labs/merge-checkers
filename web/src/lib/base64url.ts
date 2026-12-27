// Strict unpadded base64url helpers for WebAuthn binary fields.
//
// Encoding is canonical unpadded base64url. Decoding rejects padding,
// non-alphabet characters and non-canonical trailing bits.

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]*$/;

export function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function decodeBase64Url(input: string): Uint8Array {
  if (input.length % 4 === 1 || !BASE64URL_PATTERN.test(input)) {
    throw new Error("invalid base64url input");
  }
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new Error("invalid base64url input");
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  if (encodeBase64Url(bytes) !== input) {
    throw new Error("non-canonical base64url input");
  }
  return bytes;
}

export function isValidInviteToken(token: string): boolean {
  return /^[A-Za-z0-9_-]{43}$/.test(token);
}

const SETUP_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/**
 * Canonicalizes a first-admin setup code: case, spaces and dashes are ignored
 * and the remaining characters must be 20 symbols from the setup-code
 * alphabet. Returns the uppercase 20-character code with no separators.
 */
export function normalizeSetupCode(raw: string): string | null {
  let out = "";
  for (const ch of raw.toUpperCase()) {
    if (ch === "-" || /\s/.test(ch)) {
      continue;
    }
    if (!SETUP_CODE_ALPHABET.includes(ch)) {
      return null;
    }
    out += ch;
  }
  return out.length === 20 ? out : null;
}

export function isValidSetupCode(raw: string): boolean {
  return normalizeSetupCode(raw) !== null;
}

/** Formats a canonical setup code as XXXX-XXXX-XXXX-XXXX-XXXX. */
export function formatSetupCode(code: string): string {
  if (code.length !== 20) {
    return code;
  }
  return [0, 4, 8, 12, 16].map((i) => code.slice(i, i + 4)).join("-");
}
