import { describe, expect, it, vi } from "vitest";
import { decodeBase64Url, encodeBase64Url } from "../lib/base64url";
import {
  WebAuthnError,
  buildEnrollCreationOptions,
  buildFreshAssertionOptions,
  buildSignInRequestOptions,
  createEnrollmentAttestation,
  getFreshAssertion,
  getSignInAssertion,
  type WebAuthnContext,
} from "./webauthn";

const CHALLENGE = encodeBase64Url(new Uint8Array(32).fill(7));
const USER_ID = encodeBase64Url(new TextEncoder().encode("per_0123456789abcdef0123456789abcdef"));
const DIGEST = encodeBase64Url(new Uint8Array(32).fill(9));

function bytes(value: ArrayBuffer | ArrayBufferView): Uint8Array {
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  return new Uint8Array(value);
}

function fakeContext(handlers: {
  get?: (options: CredentialRequestOptions) => Promise<Credential | null>;
  create?: (options: CredentialCreationOptions) => Promise<Credential | null>;
}): WebAuthnContext {
  return {
    secure: true,
    credentials: {
      get: vi.fn(handlers.get ?? (async () => null)),
      create: vi.fn(handlers.create ?? (async () => null)),
    },
  };
}

function fakeAssertionCredential(parts: {
  rawId: Uint8Array;
  authenticatorData: Uint8Array;
  clientDataJSON: Uint8Array;
  signature: Uint8Array;
  userHandle?: Uint8Array | null;
}): Credential {
  return {
    type: "public-key",
    rawId: parts.rawId.buffer,
    response: {
      authenticatorData: parts.authenticatorData.buffer,
      clientDataJSON: parts.clientDataJSON.buffer,
      signature: parts.signature.buffer,
      userHandle: parts.userHandle ? parts.userHandle.buffer : null,
    },
  } as unknown as Credential;
}

function fakeAttestationCredential(parts: {
  rawId: Uint8Array;
  clientDataJSON: Uint8Array;
  attestationObject: Uint8Array;
  transports?: string[];
}): Credential {
  return {
    type: "public-key",
    rawId: parts.rawId.buffer,
    response: {
      clientDataJSON: parts.clientDataJSON.buffer,
      attestationObject: parts.attestationObject.buffer,
      getTransports: () => parts.transports ?? [],
    },
  } as unknown as Credential;
}

describe("S-59-1 WebAuthn request and creation option mapping", () => {
  it("maps discoverable sign-in with UV required and no allowCredentials", () => {
    const options = buildSignInRequestOptions({
      challenge: CHALLENGE,
      rp_id: "gate.example.com",
      timeout_ms: 60000,
      user_verification: "required",
    });
    expect(Array.from(bytes(options.challenge as ArrayBuffer))).toEqual(
      Array.from(new Uint8Array(32).fill(7)),
    );
    expect(options.rpId).toBe("gate.example.com");
    expect(options.timeout).toBe(60000);
    expect(options.userVerification).toBe("required");
    expect(options.allowCredentials).toBeUndefined();
  });

  it("maps enrollment registration to resident ES256 none-attestation UV options", () => {
    const options = buildEnrollCreationOptions({
      challenge: CHALLENGE,
      rp_id: "gate.example.com",
      rp_name: "Merge Checkers",
      user_id: USER_ID,
      user_name: "alice",
      user_display_name: "alice",
      timeout_ms: 60000,
      attestation: "none",
      resident_key: "required",
      user_verification: "required",
      exclude_credential_ids: ["AQID", "BAUG"],
    });
    expect(Array.from(bytes(options.challenge as ArrayBuffer))).toEqual(
      Array.from(new Uint8Array(32).fill(7)),
    );
    expect(options.rp).toEqual({ id: "gate.example.com", name: "Merge Checkers" });
    expect(options.user.name).toBe("alice");
    expect(options.user.displayName).toBe("alice");
    expect(new TextDecoder().decode(bytes(options.user.id as ArrayBuffer))).toBe(
      "per_0123456789abcdef0123456789abcdef",
    );
    expect(options.pubKeyCredParams).toEqual([{ type: "public-key", alg: -7 }]);
    expect(options.attestation).toBe("none");
    expect(options.authenticatorSelection).toEqual({
      residentKey: "required",
      requireResidentKey: true,
      userVerification: "required",
    });
    expect(
      (options.excludeCredentials ?? []).map((item) => Array.from(bytes(item.id as ArrayBuffer))),
    ).toEqual([
      [1, 2, 3],
      [4, 5, 6],
    ]);
  });

  it("maps fresh approval assertions over digest bytes with UV required", () => {
    const discoverable = buildFreshAssertionOptions({ digest: DIGEST, rpId: "gate.example.com" });
    expect(Array.from(bytes(discoverable.challenge as ArrayBuffer))).toEqual(
      Array.from(new Uint8Array(32).fill(9)),
    );
    expect(discoverable.rpId).toBe("gate.example.com");
    expect(discoverable.userVerification).toBe("required");
    expect(discoverable.allowCredentials).toBeUndefined();

    const bound = buildFreshAssertionOptions({
      digest: DIGEST,
      rpId: "gate.example.com",
      credentialId: "AQID",
    });
    expect(bound.allowCredentials?.map((c) => Array.from(bytes(c.id as ArrayBuffer)))).toEqual([
      [1, 2, 3],
    ]);
  });
});

describe("S-59-1 WebAuthn browser wrapper assertions and attestations", () => {
  it("returns discoverable sign-in assertions as unpadded base64url", async () => {
    const credential = fakeAssertionCredential({
      rawId: new Uint8Array([1, 2, 3]),
      authenticatorData: new Uint8Array([4, 5]),
      clientDataJSON: new Uint8Array([6, 7]),
      signature: new Uint8Array([8, 9]),
      userHandle: new Uint8Array([10, 11]),
    });
    const ctx = fakeContext({ get: async () => credential });
    const assertion = await getSignInAssertion(
      {
        challenge: CHALLENGE,
        rp_id: "gate.example.com",
        timeout_ms: 60000,
        user_verification: "required",
      },
      ctx,
    );
    expect(assertion).toEqual({
      credential_id: "AQID",
      authenticator_data: "BAU",
      client_data_json: "Bgc",
      signature: "CAk",
      user_handle: "Cgs",
    });
    const call = (ctx.credentials.get as unknown as ReturnType<typeof vi.fn>).mock.calls[0]?.[0] as
      | CredentialRequestOptions
      | undefined;
    expect(call?.publicKey?.allowCredentials).toBeUndefined();
    expect(call?.publicKey?.userVerification).toBe("required");
    expect(call?.publicKey?.rpId).toBe("gate.example.com");
  });

  it("omits an empty user handle on assertions", async () => {
    const credential = fakeAssertionCredential({
      rawId: new Uint8Array([1]),
      authenticatorData: new Uint8Array([2]),
      clientDataJSON: new Uint8Array([3]),
      signature: new Uint8Array([4]),
      userHandle: null,
    });
    const ctx = fakeContext({ get: async () => credential });
    const assertion = await getSignInAssertion(
      {
        challenge: CHALLENGE,
        rp_id: "gate.example.com",
        timeout_ms: 60000,
        user_verification: "required",
      },
      ctx,
    );
    expect(assertion.user_handle).toBeUndefined();
    expect(Object.keys(assertion).sort()).toEqual([
      "authenticator_data",
      "client_data_json",
      "credential_id",
      "signature",
    ]);
  });

  it("maps attestations, filters transports to schema values and calls create with resident options", async () => {
    const credential = fakeAttestationCredential({
      rawId: new Uint8Array([1, 2, 3]),
      clientDataJSON: new Uint8Array([4, 5]),
      attestationObject: new Uint8Array([6, 7]),
      transports: ["internal", "hybrid", "usb", "internal", "cable"],
    });
    const ctx = fakeContext({ create: async () => credential });
    const attestation = await createEnrollmentAttestation(
      {
        challenge: CHALLENGE,
        rp_id: "gate.example.com",
        rp_name: "Merge Checkers",
        user_id: USER_ID,
        user_name: "alice",
        user_display_name: "alice",
        timeout_ms: 60000,
        attestation: "none",
        resident_key: "required",
        user_verification: "required",
        exclude_credential_ids: [],
      },
      ctx,
    );
    expect(attestation).toEqual({
      credential_id: "AQID",
      client_data_json: "BAU",
      attestation_object: "Bgc",
      transports: ["internal", "usb"],
    });
    const call = (ctx.credentials.create as unknown as ReturnType<typeof vi.fn>).mock.calls[0]?.[0] as
      | CredentialCreationOptions
      | undefined;
    expect(call?.publicKey?.authenticatorSelection?.residentKey).toBe("required");
    expect(call?.publicKey?.authenticatorSelection?.requireResidentKey).toBe(true);
    expect(call?.publicKey?.authenticatorSelection?.userVerification).toBe("required");
    expect(call?.publicKey?.attestation).toBe("none");
  });

  it("passes allowCredentials for fresh approvals when the session credential is known", async () => {
    const credential = fakeAssertionCredential({
      rawId: new Uint8Array([1, 2, 3]),
      authenticatorData: new Uint8Array([2]),
      clientDataJSON: new Uint8Array([3]),
      signature: new Uint8Array([4]),
    });
    const ctx = fakeContext({ get: async () => credential });
    await getFreshAssertion(
      { digest: DIGEST, rpId: "gate.example.com", credentialId: "AQID" },
      ctx,
    );
    const call = (ctx.credentials.get as unknown as ReturnType<typeof vi.fn>).mock.calls[0]?.[0] as
      | CredentialRequestOptions
      | undefined;
    expect(call?.publicKey?.allowCredentials?.map((c) => c.type)).toEqual(["public-key"]);
    expect(call?.publicKey?.userVerification).toBe("required");
  });

  it("S-436-2 lets any of the keys that the gate named sign a deny, and no other", async () => {
    const credential = fakeAssertionCredential({
      rawId: new Uint8Array([4, 5, 6]),
      authenticatorData: new Uint8Array([2]),
      clientDataJSON: new Uint8Array([3]),
      signature: new Uint8Array([4]),
    });
    const ctx = fakeContext({ get: async () => credential });
    await getFreshAssertion(
      { digest: DIGEST, rpId: "gate.example.com", credentialId: "CQkJ", credentialIds: ["AQID", "BAUG"] },
      ctx,
    );
    const call = (ctx.credentials.get as unknown as ReturnType<typeof vi.fn>).mock.calls[0]?.[0] as
      | CredentialRequestOptions
      | undefined;
    expect(call?.publicKey?.allowCredentials?.map(({ id }) => Array.from(bytes(id as ArrayBuffer)))).toEqual([
      [1, 2, 3],
      [4, 5, 6],
    ]);
  });

  it("S-364-N3 hands the abort signal to the key prompt and reports an abort as cancelled", async () => {
    const controller = new AbortController();
    const ctx = fakeContext({
      get: ({ signal }) =>
        new Promise((_, reject) => {
          signal?.addEventListener("abort", () => reject(signal.reason));
        }),
    });
    const prompt = getFreshAssertion(
      { digest: DIGEST, rpId: "gate.example.com", signal: controller.signal },
      ctx,
    );
    const get = ctx.credentials.get as unknown as ReturnType<typeof vi.fn>;
    expect(get.mock.calls[0]?.[0]?.signal).toBe(controller.signal);
    controller.abort();
    await expect(prompt).rejects.toMatchObject({ name: "WebAuthnError", code: "cancelled" });
  });

  it("maps refused, aborted, already-registered and unavailable errors to friendly messages", async () => {
    const cases: Array<[string, string, string]> = [
      ["NotAllowedError", "cancelled", "cancelled"],
      ["AbortError", "cancelled", "aborted"],
      ["InvalidStateError", "already_registered", "already has a passkey"],
      ["SecurityError", "unavailable", "not available"],
      ["UnknownError", "failed", "failed"],
    ];
    for (const [name, code, text] of cases) {
      const ctx = fakeContext({
        get: async () => {
          const err = new Error("secret detail should not leak");
          err.name = name;
          throw err;
        },
      });
      const err = await getSignInAssertion(
        {
          challenge: CHALLENGE,
          rp_id: "gate.example.com",
          timeout_ms: 60000,
          user_verification: "required",
        },
        ctx,
      ).catch((error: unknown) => error);
      expect(err).toBeInstanceOf(WebAuthnError);
      expect((err as WebAuthnError).code).toBe(code);
      expect((err as Error).message.toLowerCase()).toContain(text);
      expect((err as Error).message).not.toContain("secret detail");
    }

    const insecure = fakeContext({});
    await expect(
      getSignInAssertion(
        {
          challenge: CHALLENGE,
          rp_id: "gate.example.com",
          timeout_ms: 60000,
          user_verification: "required",
        },
        { ...insecure, secure: false },
      ),
    ).rejects.toMatchObject({ code: "unavailable" });

    const cancelled = fakeContext({ get: async () => null });
    await expect(
      getSignInAssertion(
        {
          challenge: CHALLENGE,
          rp_id: "gate.example.com",
          timeout_ms: 60000,
          user_verification: "required",
        },
        cancelled,
      ),
    ).rejects.toMatchObject({ code: "cancelled" });
  });

  it("uses strict unpadded base64url helpers", () => {
    expect(encodeBase64Url(new Uint8Array([1, 2, 3]))).toBe("AQID");
    expect(Array.from(decodeBase64Url("AQID"))).toEqual([1, 2, 3]);
    expect(() => decodeBase64Url("AQID=")).toThrow();
    expect(() => decodeBase64Url("AQ==")).toThrow();
    expect(() => decodeBase64Url("AB")).toThrow();
    expect(() => decodeBase64Url("a+b")).toThrow();
  });
});
