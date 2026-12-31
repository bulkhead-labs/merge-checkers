// Shared Playwright/Chromium helpers for the browser tests.
//
// Chrome's virtual authenticator is driven directly through the Chrome
// DevTools Protocol (CDP) WebAuthn domain, so Chromium tests exercise the same
// navigator.credentials surface the product UI uses and no third-party
// WebAuthn or CBOR library is used. WebKit has no CDP domain; the WebKit run
// uses Playwright's own test passkeys in webkit_passkeys.ts instead.

import type { CDPSession, Page } from "playwright";

// Pinned browser and package versions. e2e/web/package-lock.json locks
// playwright 1.66.1, whose browsers.json pins Chromium revision 1260 (the
// revision cached for the browser tests).
export const PLAYWRIGHT_VERSION = "1.66.1";
export const CHROMIUM_REVISION = "1260";

// Headless Chromium uses the cached chrome-headless-shell, which runs as a
// non-root user.
export const chromiumLaunchOptions = {
  headless: true,
} as const;

export type Ctap2Version = "ctap2_0" | "ctap2_1" | "ctap2_2";
export type AuthenticatorTransport =
  | "usb"
  | "nfc"
  | "ble"
  | "cable"
  | "hybrid"
  | "smart-card"
  | "internal";

export interface VirtualAuthenticatorOptions {
  protocol: "u2f" | "ctap2";
  ctap2Version?: Ctap2Version;
  transport: AuthenticatorTransport;
  hasResidentKey?: boolean;
  hasUserVerification?: boolean;
  isUserVerified?: boolean;
  automaticPresenceSimulation?: boolean;
  defaultBackupEligibility?: boolean;
  defaultBackupState?: boolean;
}

// The virtual authenticator options pinned by the S-52-2 spike for M2 tests:
// CTAP2.1 on the internal transport, discoverable credentials with user
// verification, backup flags off by default (the "hardware keys only" shape;
// passkey-policy tests flip defaultBackupEligibility/defaultBackupState).
export const PINNED_AUTHENTICATOR_OPTIONS: VirtualAuthenticatorOptions = {
  protocol: "ctap2",
  ctap2Version: "ctap2_1",
  transport: "internal",
  hasResidentKey: true,
  hasUserVerification: true,
  isUserVerified: true,
  automaticPresenceSimulation: true,
  defaultBackupEligibility: false,
  defaultBackupState: false,
};

export interface VirtualCredential {
  credentialId: string; // base64url
  isResidentCredential: boolean;
  rpId: string;
  signCount: number;
  userHandle: string | null; // base64url
  backupEligibility?: boolean;
  backupState?: boolean;
  userName?: string;
  userDisplayName?: string;
}

export interface CredentialCreationOutcome {
  ok: boolean;
  errorName?: string;
  errorMessage?: string;
  credential?: {
    id: string;
    rawId: string;
    type: string;
    authenticatorAttachment: string | null;
    clientDataJSON: string; // base64url
    attestationObject: string; // base64url
    authenticatorData?: string; // base64url (AuthenticatorAttestationResponse.getAuthenticatorData)
    publicKeyAlgorithm?: number;
    publicKey?: string; // base64url SPKI
    transports?: string[];
  };
}

export interface CredentialAssertionOutcome {
  ok: boolean;
  errorName?: string;
  errorMessage?: string;
  credential?: {
    id: string;
    rawId: string;
    type: string;
    authenticatorAttachment: string | null;
    clientDataJSON: string; // base64url
    authenticatorData: string; // base64url
    signature: string; // base64url
    userHandle: string | null; // base64url
  };
}

export interface AuthenticatorFlags {
  up: boolean;
  uv: boolean;
  be: boolean;
  bs: boolean;
  at: boolean;
  ed: boolean;
}

export interface ParsedAuthenticatorData {
  length: number;
  rpIdHash: string; // hex
  flags: AuthenticatorFlags;
  signCount: number;
  aaguid?: string; // lowercase hyphenated UUID
  aaguidHex?: string;
  credentialId?: string; // base64url
  credentialIdLength?: number;
  credentialPublicKeyRaw?: Uint8Array;
  credentialPublicKey?: Map<unknown, unknown>;
  extensionDataRaw?: Uint8Array;
}

export interface ParsedAttestationObject {
  fmt: string;
  authData: Uint8Array;
  attStmt: Map<unknown, unknown>;
}

export function base64urlToBytes(value: string): Uint8Array {
  const pad = "=".repeat((4 - (value.length % 4)) % 4);
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const buf = Buffer.from(b64, "base64");
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

export function bytesToBase64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

function cdpBase64ToBase64url(value: string): string {
  return Buffer.from(value, "base64").toString("base64url");
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function uuidFromBytes(bytes: Uint8Array): string {
  const h = hex(bytes);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

// Minimal CBOR decoder, just enough for WebAuthn attestation objects, COSE
// public keys and extension maps. Keeps the project free of third-party CBOR
// or WebAuthn libraries.
export function decodeCBOR(bytes: Uint8Array, start = 0): { value: unknown; next: number } {
  let offset = start;

  const need = (n: number) => {
    if (offset + n > bytes.length) {
      throw new Error("truncated CBOR input");
    }
  };

  const readUint = (n: number): number => {
    need(n);
    let out = 0;
    for (let i = 0; i < n; i++) {
      out = out * 256 + (bytes[offset + i] ?? 0);
    }
    offset += n;
    return out;
  };

  const readLength = (ai: number): number => {
    if (ai < 24) return ai;
    if (ai === 24) return readUint(1);
    if (ai === 25) return readUint(2);
    if (ai === 26) return readUint(4);
    if (ai === 27) return readUint(8);
    throw new Error(`unsupported CBOR additional info ${ai}`);
  };

  const readItem = (): unknown => {
    need(1);
    const initial = bytes[offset] ?? 0;
    offset += 1;
    const major = initial >> 5;
    const ai = initial & 0x1f;
    switch (major) {
      case 0:
        return readLength(ai);
      case 1:
        return -1 - readLength(ai);
      case 2: {
        const len = readLength(ai);
        need(len);
        const out = bytes.slice(offset, offset + len);
        offset += len;
        return out;
      }
      case 3: {
        const len = readLength(ai);
        need(len);
        const out = new TextDecoder().decode(bytes.slice(offset, offset + len));
        offset += len;
        return out;
      }
      case 4: {
        const len = readLength(ai);
        const out: unknown[] = [];
        for (let i = 0; i < len; i++) out.push(readItem());
        return out;
      }
      case 5: {
        const len = readLength(ai);
        const out = new Map<unknown, unknown>();
        for (let i = 0; i < len; i++) {
          const key = readItem();
          const value = readItem();
          out.set(key, value);
        }
        return out;
      }
      case 6: {
        // Tag: ignore and return the tagged item.
        readLength(ai);
        return readItem();
      }
      case 7:
        switch (ai) {
          case 20:
            return false;
          case 21:
            return true;
          case 22:
          case 23:
            return null;
          case 24: {
            const simple = readUint(1);
            if (simple === 20) return false;
            if (simple === 21) return true;
            if (simple === 22 || simple === 23) return null;
            return { simple };
          }
          case 25:
          case 26:
          case 27: {
            // Floats are not needed for the fields the tests read.
            const n = ai === 25 ? 2 : ai === 26 ? 4 : 8;
            need(n);
            offset += n;
            return null;
          }
          default:
            throw new Error(`unsupported CBOR simple value ${ai}`);
        }
      default:
        throw new Error(`unsupported CBOR major type ${major}`);
    }
  };

  const value = readItem();
  return { value, next: offset };
}

export function parseAttestationObject(bytes: Uint8Array): ParsedAttestationObject {
  const { value } = decodeCBOR(bytes);
  if (!(value instanceof Map)) {
    throw new Error("attestation object is not a CBOR map");
  }
  const fmt = value.get("fmt");
  const authData = value.get("authData");
  const attStmt = value.get("attStmt");
  if (typeof fmt !== "string") throw new Error("attestation object has no fmt string");
  if (!(authData instanceof Uint8Array)) throw new Error("attestation object has no authData bytes");
  if (!(attStmt instanceof Map)) throw new Error("attestation object has no attStmt map");
  return { fmt, authData, attStmt };
}

export function parseAuthenticatorData(bytes: Uint8Array): ParsedAuthenticatorData {
  if (bytes.length < 37) {
    throw new Error(`authenticator data is ${bytes.length} bytes, want at least 37`);
  }
  const flagsByte = bytes[32] ?? 0;
  const flags: AuthenticatorFlags = {
    up: (flagsByte & 0x01) !== 0,
    uv: (flagsByte & 0x04) !== 0,
    be: (flagsByte & 0x08) !== 0,
    bs: (flagsByte & 0x10) !== 0,
    at: (flagsByte & 0x40) !== 0,
    ed: (flagsByte & 0x80) !== 0,
  };
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const parsed: ParsedAuthenticatorData = {
    length: bytes.length,
    rpIdHash: hex(bytes.slice(0, 32)),
    flags,
    signCount: view.getUint32(33, false),
  };
  let offset = 37;
  if (flags.at) {
    if (bytes.length < 55) {
      throw new Error("attested credential data is truncated");
    }
    const aaguidBytes = bytes.slice(offset, offset + 16);
    parsed.aaguidHex = hex(aaguidBytes);
    parsed.aaguid = uuidFromBytes(aaguidBytes);
    offset += 16;
    const idLen = ((bytes[offset] ?? 0) << 8) | (bytes[offset + 1] ?? 0);
    offset += 2;
    if (offset + idLen > bytes.length) {
      throw new Error("credential id is truncated");
    }
    const credentialId = bytes.slice(offset, offset + idLen);
    parsed.credentialIdLength = idLen;
    parsed.credentialId = bytesToBase64url(credentialId);
    offset += idLen;
    if (!flags.ed) {
      const decoded = decodeCBOR(bytes, offset);
      if (decoded.value instanceof Map) {
        parsed.credentialPublicKey = decoded.value;
      }
      parsed.credentialPublicKeyRaw = bytes.slice(offset, decoded.next);
      offset = decoded.next;
    }
  }
  if (flags.ed) {
    const decoded = decodeCBOR(bytes, offset);
    if (decoded.value instanceof Map) {
      parsed.extensionDataRaw = bytes.slice(offset, decoded.next);
    }
    offset = decoded.next;
  }
  return parsed;
}

class VirtualAuthenticator {
  constructor(
    private readonly cdp: CdpWebAuthn,
    readonly id: string,
    readonly options: VirtualAuthenticatorOptions,
  ) {}

  async getCredentials(): Promise<VirtualCredential[]> {
    const response = (await this.cdp.session.send("WebAuthn.getCredentials", {
      authenticatorId: this.id,
    })) as unknown as { credentials?: Array<Record<string, unknown>> };
    return (response.credentials ?? []).map((raw) => ({
      credentialId: cdpBase64ToBase64url(String(raw.credentialId ?? "")),
      isResidentCredential: Boolean(raw.isResidentCredential),
      rpId: String(raw.rpId ?? ""),
      signCount: Number(raw.signCount ?? 0),
      userHandle: raw.userHandle == null ? null : cdpBase64ToBase64url(String(raw.userHandle)),
      backupEligibility: raw.backupEligibility as boolean | undefined,
      backupState: raw.backupState as boolean | undefined,
      userName: raw.userName as string | undefined,
      userDisplayName: raw.userDisplayName as string | undefined,
    }));
  }

  async remove(): Promise<void> {
    await this.cdp.removeAuthenticator(this.id);
  }
}

export class CdpWebAuthn {
  private readonly authenticators = new Set<string>();
  private disabled = false;

  private constructor(readonly session: CDPSession) {}

  static async enable(page: Page): Promise<CdpWebAuthn> {
    const session = await page.context().newCDPSession(page);
    await session.send("WebAuthn.enable", { enableUI: false });
    return new CdpWebAuthn(session);
  }

  async addAuthenticator(
    options: VirtualAuthenticatorOptions = PINNED_AUTHENTICATOR_OPTIONS,
  ): Promise<VirtualAuthenticator> {
    const cleanOptions: VirtualAuthenticatorOptions = { ...options };
    const response = (await this.session.send("WebAuthn.addVirtualAuthenticator", {
      options: cleanOptions,
    })) as { authenticatorId?: string };
    const id = response.authenticatorId;
    if (!id) throw new Error("WebAuthn.addVirtualAuthenticator returned no authenticatorId");
    this.authenticators.add(id);
    return new VirtualAuthenticator(this, id, options);
  }

  async removeAuthenticator(id: string): Promise<void> {
    if (!this.authenticators.has(id)) return;
    await this.session.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: id });
    this.authenticators.delete(id);
  }

  async close(): Promise<void> {
    if (this.disabled) return;
    this.disabled = true;
    try {
      for (const id of [...this.authenticators]) {
        try {
          await this.session.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: id });
        } catch {
          // The domain may already be gone with the page.
        }
      }
      this.authenticators.clear();
      try {
        await this.session.send("WebAuthn.disable");
      } catch {
        // Closing the session/page disables the domain too.
      }
    } finally {
      try {
        await this.session.detach();
      } catch {
        // Already detached.
      }
    }
  }
}

export interface CreateCredentialOptions {
  rpId: string;
  rpName?: string;
  userId?: string;
  userName?: string;
  userDisplayName?: string;
  challenge?: string; // base64url; random 32 bytes when omitted
  residentKey?: "discouraged" | "preferred" | "required";
  userVerification?: "discouraged" | "preferred" | "required";
  authenticatorAttachment?: "platform" | "cross-platform";
  attestation?: "none" | "direct" | "indirect" | "enterprise";
  alg?: number;
}

export async function createCredential(
  page: Page,
  options: CreateCredentialOptions,
): Promise<CredentialCreationOutcome> {
  const payload = {
    rpId: options.rpId,
    rpName: options.rpName ?? "Merge Checkers Test",
    userId: options.userId ?? "alice",
    userName: options.userName ?? "alice@example.test",
    userDisplayName: options.userDisplayName ?? "Alice",
    challenge: options.challenge ?? bytesToBase64url(crypto.getRandomValues(new Uint8Array(32))),
    residentKey: options.residentKey ?? "required",
    userVerification: options.userVerification ?? "required",
    authenticatorAttachment: options.authenticatorAttachment ?? "platform",
    attestation: options.attestation ?? "none",
    alg: options.alg ?? -7,
  };
  return page.evaluate(async (opts) => {
    const b64urlToBytes = (value: string): ArrayBuffer => {
      const pad = "=".repeat((4 - (value.length % 4)) % 4);
      const b64 = value.replace(/-/g, "+").replace(/_/g, "/") + pad;
      const bin = atob(b64);
      const out = new Uint8Array(new ArrayBuffer(bin.length));
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out.buffer;
    };
    const bytesToB64url = (input: ArrayBuffer | Uint8Array): string => {
      const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
      let bin = "";
      for (const b of bytes) bin += String.fromCharCode(b);
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    };
    try {
      const credential = (await navigator.credentials.create({
        publicKey: {
          rp: { id: opts.rpId, name: opts.rpName },
          user: {
            id: new TextEncoder().encode(opts.userId),
            name: opts.userName,
            displayName: opts.userDisplayName,
          },
          challenge: b64urlToBytes(opts.challenge),
          pubKeyCredParams: [{ type: "public-key", alg: opts.alg }],
          timeout: 10_000,
          attestation: opts.attestation,
          authenticatorSelection: {
            authenticatorAttachment: opts.authenticatorAttachment,
            residentKey: opts.residentKey,
            requireResidentKey: opts.residentKey === "required",
            userVerification: opts.userVerification,
          },
        },
      })) as PublicKeyCredential | null;
      if (!credential) return { ok: false, errorName: "NullCredential", errorMessage: "no credential" };
      const response = credential.response as AuthenticatorAttestationResponse;
      const out: {
        id: string;
        rawId: string;
        type: string;
        authenticatorAttachment: string | null;
        clientDataJSON: string;
        attestationObject: string;
        authenticatorData?: string;
        publicKeyAlgorithm?: number;
        publicKey?: string;
        transports?: string[];
      } = {
        id: credential.id,
        rawId: bytesToB64url(credential.rawId),
        type: credential.type,
        authenticatorAttachment: credential.authenticatorAttachment ?? null,
        clientDataJSON: bytesToB64url(response.clientDataJSON),
        attestationObject: bytesToB64url(response.attestationObject),
      };
      if (typeof response.getAuthenticatorData === "function") {
        out.authenticatorData = bytesToB64url(response.getAuthenticatorData());
      }
      if (typeof response.getPublicKeyAlgorithm === "function") {
        out.publicKeyAlgorithm = response.getPublicKeyAlgorithm();
      }
      if (typeof response.getPublicKey === "function") {
        const publicKey = response.getPublicKey();
        if (publicKey) out.publicKey = bytesToB64url(publicKey);
      }
      if (typeof response.getTransports === "function") {
        out.transports = response.getTransports();
      }
      return { ok: true, credential: out };
    } catch (error) {
      const err = error as { name?: string; message?: string };
      return {
        ok: false,
        errorName: err?.name ?? "Error",
        errorMessage: err?.message ?? String(error),
      };
    }
  }, payload);
}

export interface GetAssertionOptions {
  rpId: string;
  challenge?: string; // base64url; random 32 bytes when omitted
  allowCredentials?: Array<{ id: string }>;
  userVerification?: "discouraged" | "preferred" | "required";
}

export async function getAssertion(
  page: Page,
  options: GetAssertionOptions,
): Promise<CredentialAssertionOutcome> {
  const payload = {
    rpId: options.rpId,
    challenge: options.challenge ?? bytesToBase64url(crypto.getRandomValues(new Uint8Array(32))),
    allowCredentials: options.allowCredentials ?? [],
    userVerification: options.userVerification ?? "required",
  };
  return page.evaluate(async (opts) => {
    const b64urlToBytes = (value: string): ArrayBuffer => {
      const pad = "=".repeat((4 - (value.length % 4)) % 4);
      const b64 = value.replace(/-/g, "+").replace(/_/g, "/") + pad;
      const bin = atob(b64);
      const out = new Uint8Array(new ArrayBuffer(bin.length));
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out.buffer;
    };
    const bytesToB64url = (input: ArrayBuffer | Uint8Array): string => {
      const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
      let bin = "";
      for (const b of bytes) bin += String.fromCharCode(b);
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    };
    try {
      const credential = (await navigator.credentials.get({
        publicKey: {
          rpId: opts.rpId,
          challenge: b64urlToBytes(opts.challenge),
          timeout: 10_000,
          allowCredentials: opts.allowCredentials.map((item) => ({
            type: "public-key" as const,
            id: b64urlToBytes(item.id),
          })),
          userVerification: opts.userVerification,
        },
      })) as PublicKeyCredential | null;
      if (!credential) return { ok: false, errorName: "NullCredential", errorMessage: "no credential" };
      const response = credential.response as AuthenticatorAssertionResponse;
      return {
        ok: true,
        credential: {
          id: credential.id,
          rawId: bytesToB64url(credential.rawId),
          type: credential.type,
          authenticatorAttachment: credential.authenticatorAttachment ?? null,
          clientDataJSON: bytesToB64url(response.clientDataJSON),
          authenticatorData: bytesToB64url(response.authenticatorData),
          signature: bytesToB64url(response.signature),
          userHandle: response.userHandle ? bytesToB64url(response.userHandle) : null,
        },
      };
    } catch (error) {
      const err = error as { name?: string; message?: string };
      return {
        ok: false,
        errorName: err?.name ?? "Error",
        errorMessage: err?.message ?? String(error),
      };
    }
  }, payload);
}
