import type {
  WebAuthnAssertion,
  WebAuthnAttestation,
  WebAuthnCreationOptions,
  WebAuthnRequestOptions,
} from "../api/client";
import { decodeBase64Url, encodeBase64Url } from "../lib/base64url";

export type WebAuthnErrorCode =
  | "unavailable"
  | "cancelled"
  | "already_registered"
  | "failed";

export class WebAuthnError extends Error {
  readonly code: WebAuthnErrorCode;

  constructor(code: WebAuthnErrorCode, message: string) {
    super(message);
    this.name = "WebAuthnError";
    this.code = code;
  }
}

export interface WebAuthnContext {
  credentials: Pick<CredentialsContainer, "get" | "create">;
  secure: boolean;
}

function requireContext(ctx?: WebAuthnContext): WebAuthnContext {
  if (ctx) {
    if (!ctx.secure || !ctx.credentials) {
      throw new WebAuthnError("unavailable", "Passkeys need a secure browser context.");
    }
    return ctx;
  }
  if (
    typeof navigator === "undefined" ||
    !navigator.credentials ||
    typeof PublicKeyCredential === "undefined" ||
    globalThis.isSecureContext !== true
  ) {
    throw new WebAuthnError("unavailable", "Passkeys are not available in this browser or origin.");
  }
  return { credentials: navigator.credentials, secure: true };
}

function mapError(error: unknown): WebAuthnError {
  if (error instanceof WebAuthnError) {
    return error;
  }
  const name = error instanceof Error ? error.name : "";
  switch (name) {
    case "NotAllowedError":
      return new WebAuthnError("cancelled", "The passkey request was cancelled, refused, or timed out.");
    case "AbortError":
      return new WebAuthnError("cancelled", "The passkey request was aborted.");
    case "InvalidStateError":
      return new WebAuthnError(
        "already_registered",
        "This authenticator already has a passkey for this account.",
      );
    case "ConstraintError":
      return new WebAuthnError("failed", "This authenticator cannot satisfy the required options.");
    case "SecurityError":
      return new WebAuthnError("unavailable", "Passkeys are not available on this origin.");
    default:
      return new WebAuthnError("failed", "The passkey request failed. Try again.");
  }
}

function bufferFromBase64Url(value: string): ArrayBuffer {
  try {
    const bytes = decodeBase64Url(value);
    const copy = new Uint8Array(bytes.length);
    copy.set(bytes);
    return copy.buffer;
  } catch {
    throw new WebAuthnError("failed", "Invalid passkey options from the server.");
  }
}

function bytesOf(value: ArrayBuffer | ArrayBufferView): Uint8Array {
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  return new Uint8Array(value);
}

function encodeBytes(value: ArrayBuffer | ArrayBufferView): string {
  return encodeBase64Url(bytesOf(value));
}

export function buildSignInRequestOptions(
  options: WebAuthnRequestOptions,
): PublicKeyCredentialRequestOptions {
  // Discoverable sign-in: allowCredentials is intentionally omitted and UV is
  // always required.
  return {
    challenge: bufferFromBase64Url(options.challenge),
    rpId: options.rp_id,
    timeout: options.timeout_ms,
    userVerification: "required",
  };
}

export function buildEnrollCreationOptions(
  options: WebAuthnCreationOptions,
): PublicKeyCredentialCreationOptions {
  return {
    challenge: bufferFromBase64Url(options.challenge),
    rp: { id: options.rp_id, name: options.rp_name },
    user: {
      id: bufferFromBase64Url(options.user_id),
      name: options.user_name,
      displayName: options.user_display_name,
    },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    timeout: options.timeout_ms,
    attestation: "none",
    authenticatorSelection: {
      residentKey: "required",
      requireResidentKey: true,
      userVerification: "required",
    },
    excludeCredentials: options.exclude_credential_ids.map((id) => ({
      type: "public-key" as const,
      id: bufferFromBase64Url(id),
    })),
  };
}

export interface FreshAssertionOptions {
  /** Server digest (unpadded base64url) the assertion signs. */
  digest: string;
  rpId: string;
  /** The session credential id, when remembered; omitted = discoverable. */
  credentialId?: string;
  /** Every key that may answer, when the gate named them. It replaces credentialId. */
  credentialIds?: readonly string[];
  timeoutMs?: number;
  /** Closes the key prompt when aborted; the call then fails as cancelled. */
  signal?: AbortSignal;
}

export function buildFreshAssertionOptions(
  options: FreshAssertionOptions,
): PublicKeyCredentialRequestOptions {
  const ids = options.credentialIds ?? (options.credentialId ? [options.credentialId] : null);
  const allowCredentials = ids?.map((id) => ({ type: "public-key" as const, id: bufferFromBase64Url(id) }));
  return {
    challenge: bufferFromBase64Url(options.digest),
    rpId: options.rpId,
    timeout: options.timeoutMs ?? 60000,
    userVerification: "required",
    ...(allowCredentials ? { allowCredentials } : {}),
  };
}

function mapAssertion(credential: Credential | null): WebAuthnAssertion {
  if (!credential || credential.type !== "public-key") {
    throw new WebAuthnError("cancelled", "No passkey was selected.");
  }
  const publicKeyCredential = credential as PublicKeyCredential;
  const response = publicKeyCredential.response as AuthenticatorAssertionResponse;
  const assertion: WebAuthnAssertion = {
    credential_id: encodeBytes(publicKeyCredential.rawId),
    authenticator_data: encodeBytes(response.authenticatorData),
    client_data_json: encodeBytes(response.clientDataJSON),
    signature: encodeBytes(response.signature),
  };
  if (response.userHandle && response.userHandle.byteLength > 0) {
    assertion.user_handle = encodeBytes(response.userHandle);
  }
  return assertion;
}

export async function getSignInAssertion(
  options: WebAuthnRequestOptions,
  ctx?: WebAuthnContext,
): Promise<WebAuthnAssertion> {
  const context = requireContext(ctx);
  const publicKey = buildSignInRequestOptions(options);
  try {
    const credential = await context.credentials.get({ publicKey });
    return mapAssertion(credential);
  } catch (error) {
    throw mapError(error);
  }
}

const ALLOWED_TRANSPORTS = new Set(["usb", "nfc", "ble", "internal"]);

export async function createEnrollmentAttestation(
  options: WebAuthnCreationOptions,
  ctx?: WebAuthnContext,
  signal?: AbortSignal,
): Promise<WebAuthnAttestation> {
  const context = requireContext(ctx);
  const publicKey = buildEnrollCreationOptions(options);
  try {
    const credential = await context.credentials.create({ publicKey, ...(signal ? { signal } : {}) });
    if (!credential || credential.type !== "public-key") {
      throw new WebAuthnError("failed", "The authenticator did not create a passkey.");
    }
    const publicKeyCredential = credential as PublicKeyCredential;
    const response = publicKeyCredential.response as AuthenticatorAttestationResponse;
    const attestation: WebAuthnAttestation = {
      credential_id: encodeBytes(publicKeyCredential.rawId),
      client_data_json: encodeBytes(response.clientDataJSON),
      attestation_object: encodeBytes(response.attestationObject),
    };
    if (typeof response.getTransports === "function") {
      const transports = response.getTransports().filter((t): t is "usb" | "nfc" | "ble" | "internal" =>
        ALLOWED_TRANSPORTS.has(t),
      );
      if (transports.length > 0) {
        attestation.transports = Array.from(new Set(transports));
      }
    }
    return attestation;
  } catch (error) {
    throw mapError(error);
  }
}

export async function getFreshAssertion(
  options: FreshAssertionOptions,
  ctx?: WebAuthnContext,
): Promise<WebAuthnAssertion> {
  const context = requireContext(ctx);
  const publicKey = buildFreshAssertionOptions(options);
  const { signal } = options;
  try {
    const credential = await context.credentials.get({ publicKey, ...(signal ? { signal } : {}) });
    return mapAssertion(credential);
  } catch (error) {
    throw mapError(error);
  }
}

export interface WebAuthnClient {
  signIn(options: WebAuthnRequestOptions): Promise<WebAuthnAssertion>;
  /** Aborting closes the key prompt; the call then fails as cancelled. */
  createEnrollment(options: WebAuthnCreationOptions, signal?: AbortSignal): Promise<WebAuthnAttestation>;
  freshAssertion(options: FreshAssertionOptions): Promise<WebAuthnAssertion>;
}

export const browserWebAuthn: WebAuthnClient = {
  signIn: (options) => getSignInAssertion(options),
  createEnrollment: (options, signal) => createEnrollmentAttestation(options, undefined, signal),
  freshAssertion: (options) => getFreshAssertion(options),
};
