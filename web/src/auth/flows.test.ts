import { describe, expect, it, vi } from "vitest";
import { ApiClient, type WebAuthnAssertion, type WebAuthnAttestation } from "../api/client";
import {
  ENROLL_TOKEN_KEY,
  FlowError,
  SESSION_CREDENTIAL_KEY,
  clearInviteToken,
  errorMessage,
  finishGitHubLink,
  freshAssertionForDigest,
  httpAuthorizeUrl,
  loadSession,
  loadStoredInviteToken,
  parseGitHubCallback,
  parseInviteTokenFromHash,
  redeemEnrollInvite,
  registerWithPasskey,
  rememberCredentialId,
  rememberedCredentialId,
  signInWithPasskey,
  signOut,
  startGitHubLink,
  storeInviteToken,
  type StorageLike,
} from "./flows";
import type { WebAuthnClient } from "./webauthn";

const TOKEN = "A".repeat(43);
const PERSON_ID = "per_0123456789abcdef0123456789abcdef";
const CREDENTIAL_ID = "ZVoJ9f0_ykKAzlHb2WA5piQs3OXP-NgTbTT6Z8U7WLg";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function problemResponse(status: number, code: string, detail?: string): Response {
  return new Response(
    JSON.stringify({
      type: "about:blank",
      title: "Error",
      status,
      code,
      ...(detail ? { detail } : {}),
    }),
    { status, headers: { "Content-Type": "application/problem+json" } },
  );
}

class MemoryStorage implements StorageLike {
  readonly values = new Map<string, string>();
  getItem(key: string): string | null {
    return this.values.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    this.values.set(key, value);
  }
  removeItem(key: string): void {
    this.values.delete(key);
  }
}

const SESSION = {
  person: { person_id: PERSON_ID, github_login: "alice", github_id: 42, roles: ["admin"] },
  expires_at: "2026-12-21T00:00:00Z",
};

const ASSERTION: WebAuthnAssertion = {
  credential_id: CREDENTIAL_ID,
  authenticator_data: "AQID",
  client_data_json: "AQID",
  signature: "AQID",
};

const ATTESTATION: WebAuthnAttestation = {
  credential_id: CREDENTIAL_ID,
  client_data_json: "AQID",
  attestation_object: "AQID",
};

const REDEEM = {
  person: { person_id: PERSON_ID, github_login: "alice" },
  expires_at: "2026-12-21T00:00:00Z",
  challenge_id: "chl_" + "a".repeat(32),
  options: {
    challenge: "A".repeat(43),
    rp_id: "gate.example.com",
    rp_name: "Merge Checkers",
    user_id: "AQID",
    user_name: "alice",
    user_display_name: "alice",
    timeout_ms: 60000,
    attestation: "none" as const,
    resident_key: "required" as const,
    user_verification: "required" as const,
    exclude_credential_ids: [],
  },
};

function fakeWebAuthn(overrides: Partial<WebAuthnClient> = {}): WebAuthnClient {
  return {
    signIn: vi.fn(async () => ASSERTION),
    createEnrollment: vi.fn(async () => ATTESTATION),
    freshAssertion: vi.fn(async () => ASSERTION),
    ...overrides,
  };
}

describe("S-59-1 sign-in and session flows", () => {
  it("runs begin → discoverable assertion → finish and remembers the credential hint", async () => {
    const storage = new MemoryStorage();
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/v1/auth/sign-in/begin") {
        return jsonResponse({
          challenge_id: "chl_" + "a".repeat(32),
          options: {
            challenge: "A".repeat(43),
            rp_id: "gate.example.com",
            timeout_ms: 60000,
            user_verification: "required",
          },
        });
      }
      if (url === "/v1/auth/sign-in/finish" && init?.method === "POST") {
        return jsonResponse(SESSION);
      }
      throw new Error(`unexpected ${init?.method} ${url}`);
    });
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    const webauthn = fakeWebAuthn();
    const session = await signInWithPasskey({ client, webauthn, storage });
    expect(session).toEqual(SESSION);
    expect(webauthn.signIn).toHaveBeenCalledWith({
      challenge: "A".repeat(43),
      rp_id: "gate.example.com",
      timeout_ms: 60000,
      user_verification: "required",
    });
    const calls = fetchMock.mock.calls as unknown as [string, RequestInit][];
    expect(calls[0]![0]).toBe("/v1/auth/sign-in/begin");
    expect(calls[0]![1].body).toBeUndefined();
    expect(calls[1]![0]).toBe("/v1/auth/sign-in/finish");
    expect(JSON.parse(String(calls[1]![1].body))).toEqual({ assertion: ASSERTION });
    expect(JSON.stringify(calls[1]![1].headers)).not.toContain("Authorization");
    expect(storage.getItem(SESSION_CREDENTIAL_KEY)).toBe(CREDENTIAL_ID);
  });

  it("shows a cancellation error without clearing state", async () => {
    const storage = new MemoryStorage();
    const fetchMock = vi.fn(async () =>
      jsonResponse({
        challenge_id: "chl_" + "a".repeat(32),
        options: {
          challenge: "A".repeat(43),
          rp_id: "gate.example.com",
          timeout_ms: 60000,
          user_verification: "required",
        },
      }),
    );
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    const webauthn = fakeWebAuthn({
      signIn: vi.fn(async () => {
        const err = new Error("cancelled");
        err.name = "NotAllowedError";
        throw err;
      }),
    });
    await expect(signInWithPasskey({ client, webauthn, storage })).rejects.toMatchObject({
      name: "FlowError",
      message: expect.stringContaining("cancelled"),
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("loads, signs out and clears the remembered credential hint", async () => {
    const storage = new MemoryStorage();
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/v1/session" && (!init?.method || init.method === "GET")) {
        return jsonResponse(SESSION);
      }
      if (url === "/v1/session" && init?.method === "DELETE") {
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected ${url}`);
    });
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    expect(await loadSession(client)).toEqual(SESSION);
    rememberCredentialId(CREDENTIAL_ID, storage);
    expect(rememberedCredentialId(storage)).toBe(CREDENTIAL_ID);
    await signOut({ client, webauthn: fakeWebAuthn(), storage });
    expect(storage.getItem(SESSION_CREDENTIAL_KEY)).toBeNull();
    const deleteInit = (fetchMock.mock.calls[1] as unknown as [string, RequestInit])[1];
    expect(deleteInit.method).toBe("DELETE");
    expect(deleteInit.credentials).toBe("same-origin");
  });

  it("treats 401 session as signed out and propagates other failures", async () => {
    const unauth = new ApiClient({
      fetch: (async () =>
        problemResponse(401, "unauthenticated", "authentication required")) as unknown as typeof fetch,
    });
    expect(await loadSession(unauth)).toBeNull();

    const failing = new ApiClient({
      fetch: (async () => problemResponse(500, "internal", "boom")) as unknown as typeof fetch,
    });
    await expect(loadSession(failing)).rejects.toMatchObject({ status: 500 });

    const signOutStorage = new MemoryStorage();
    rememberCredentialId(CREDENTIAL_ID, signOutStorage);
    const signOutUnauth = new ApiClient({
      fetch: (async () =>
        problemResponse(401, "unauthenticated", "gone")) as unknown as typeof fetch,
    });
    await expect(
      signOut({ client: signOutUnauth, webauthn: fakeWebAuthn(), storage: signOutStorage }),
    ).resolves.toBeUndefined();
    expect(signOutStorage.getItem(SESSION_CREDENTIAL_KEY)).toBeNull();
  });

  it("keeps the credential hint and rejects on non-401 sign-out failure so the user can retry", async () => {
    const storage = new MemoryStorage();
    rememberCredentialId(CREDENTIAL_ID, storage);
    const failing = new ApiClient({
      fetch: (async () => problemResponse(500, "internal", "try later")) as unknown as typeof fetch,
    });
    await expect(
      signOut({ client: failing, webauthn: fakeWebAuthn(), storage }),
    ).rejects.toMatchObject({ name: "FlowError", status: 500 });
    expect(storage.getItem(SESSION_CREDENTIAL_KEY)).toBe(CREDENTIAL_ID);
  });
});

describe("S-59-1 enrollment flows and invite token handling", () => {
  it("starts GitHub linking, stores the invite token and follows only http(s) URLs", async () => {
    const storage = new MemoryStorage();
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      expect(url).toBe("/v1/enroll/github/start");
      expect(JSON.parse(String(init?.body))).toEqual({ invite_token: TOKEN });
      expect(url).not.toContain(TOKEN);
      return jsonResponse({ authorize_url: "https://github.example/oauth?state=abc" });
    });
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    const navigate = vi.fn();
    await startGitHubLink(TOKEN, { client, webauthn: fakeWebAuthn(), storage, navigate });
    expect(storage.getItem(ENROLL_TOKEN_KEY)).toBe(TOKEN);
    expect(navigate).toHaveBeenCalledWith("https://github.example/oauth?state=abc");

    const badUrl = new ApiClient({
      fetch: (async () => jsonResponse({ authorize_url: "javascript:alert(1)" })) as unknown as typeof fetch,
    });
    const badStorage = new MemoryStorage();
    const badNavigate = vi.fn();
    await expect(
      startGitHubLink(TOKEN, { client: badUrl, webauthn: fakeWebAuthn(), storage: badStorage, navigate: badNavigate }),
    ).rejects.toMatchObject({ name: "FlowError" });
    expect(badNavigate).not.toHaveBeenCalled();
    expect(badStorage.getItem(ENROLL_TOKEN_KEY)).toBeNull();

    expect(httpAuthorizeUrl("https://ok.example/a")).toBe("https://ok.example/a");
    expect(httpAuthorizeUrl("http://localhost:8080/a")).toBe("http://localhost:8080/a");
    expect(httpAuthorizeUrl("javascript:alert(1)")).toBeNull();
    expect(httpAuthorizeUrl("data:text/html,hi")).toBeNull();
    expect(httpAuthorizeUrl("not a url")).toBeNull();
  });

  it("finishes GitHub linking and never echoes the token in errors", async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      expect(url).toBe("/v1/enroll/github/finish");
      expect(JSON.parse(String(init?.body))).toEqual({
        invite_token: TOKEN,
        code: "code-1",
        state: "state-1",
      });
      return jsonResponse({
        person: { person_id: PERSON_ID, github_login: "alice", github_id: 42, roles: ["admin"] },
      });
    });
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    const result = await finishGitHubLink(TOKEN, "code-1", "state-1", {
      client,
      webauthn: fakeWebAuthn(),
      storage: new MemoryStorage(),
    });
    expect(result.person.github_login).toBe("alice");

    const leaky = new ApiClient({
      fetch: (async () =>
        problemResponse(403, "forbidden", `refused ${TOKEN}`)) as unknown as typeof fetch,
    });
    const err = await finishGitHubLink(TOKEN, "code", "state", {
      client: leaky,
      webauthn: fakeWebAuthn(),
      storage: new MemoryStorage(),
    }).catch((error: unknown) => error);
    expect(err).toBeInstanceOf(FlowError);
    expect((err as FlowError).status).toBe(403);
    expect((err as Error).message).not.toContain(TOKEN);
    expect((err as Error).message).toContain("[redacted]");
    expect(errorMessage(err, TOKEN)).not.toContain(TOKEN);
  });

  it("redeems an invite and registers a key with attestation, reusing only fresh options", async () => {
    const storage = new MemoryStorage();
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      expect(url).not.toContain(TOKEN);
      if (url === "/v1/enroll/redeem") {
        expect(JSON.parse(String(init?.body))).toEqual({ invite_token: TOKEN });
        return jsonResponse(REDEEM);
      }
      if (url === "/v1/enroll/register") {
        expect(JSON.parse(String(init?.body))).toEqual({
          invite_token: TOKEN,
          challenge_id: REDEEM.challenge_id,
          attestation: ATTESTATION,
        });
        return jsonResponse(
          {
            person: { person_id: PERSON_ID, github_login: "alice", github_id: 42, roles: ["admin"] },
            credential: {
              credential_id: CREDENTIAL_ID,
              person: { person_id: PERSON_ID, github_login: "alice" },
              algorithm: "ES256",
              aaguid: "0".repeat(32),
              backup_eligible: false,
              sign_count: 0,
              enrolled_at: "2026-12-20T12:00:00Z",
              usable_after: "2026-12-21T12:00:00Z",
              status: "active",
              revoked_at: null,
            },
          },
          201,
        );
      }
      throw new Error(`unexpected ${url}`);
    });
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    const webauthn = fakeWebAuthn();
    storeInviteToken(TOKEN, storage);
    const redeem = await redeemEnrollInvite(TOKEN, { client, webauthn, storage });
    expect(redeem.person.github_login).toBe("alice");
    const result = await registerWithPasskey(TOKEN, redeem, { client, webauthn, storage });
    expect(result.credential.credential_id).toBe(CREDENTIAL_ID);
    expect(webauthn.createEnrollment).toHaveBeenCalledWith(REDEEM.options);
    clearInviteToken(storage);
    expect(storage.getItem(ENROLL_TOKEN_KEY)).toBeNull();
  });

  it("maps enrollment refusals to safe errors without the token", async () => {
    const client = new ApiClient({
      fetch: (async () =>
        problemResponse(401, "unauthenticated", `token ${TOKEN} expired`)) as unknown as typeof fetch,
    });
    const err = await redeemEnrollInvite(TOKEN, {
      client,
      webauthn: fakeWebAuthn(),
      storage: new MemoryStorage(),
    }).catch((error: unknown) => error);
    expect(err).toBeInstanceOf(FlowError);
    expect((err as FlowError).status).toBe(401);
    expect((err as FlowError).code).toBe("unauthenticated");
    expect((err as Error).message).not.toContain(TOKEN);

    const webauthnFailure = fakeWebAuthn({
      createEnrollment: vi.fn(async () => {
        throw new Error(`boom ${TOKEN}`);
      }),
    });
    const okClient = new ApiClient({
      fetch: (async () => jsonResponse({})) as unknown as typeof fetch,
    });
    const createErr = await registerWithPasskey(TOKEN, REDEEM, {
      client: okClient,
      webauthn: webauthnFailure,
      storage: new MemoryStorage(),
    }).catch((error: unknown) => error);
    expect(createErr).toBeInstanceOf(FlowError);
    expect((createErr as Error).message).not.toContain(TOKEN);
  });

  it("parses invite fragments and GitHub callback parameters strictly", () => {
    expect(parseInviteTokenFromHash(`#token=${TOKEN}`)).toBe(TOKEN);
    expect(parseInviteTokenFromHash(`#token=${TOKEN}extra`)).toBeNull();
    expect(parseInviteTokenFromHash(`#token=short`)).toBeNull();
    expect(parseInviteTokenFromHash(`?token=${TOKEN}`)).toBeNull();
    expect(parseInviteTokenFromHash("")).toBeNull();
    expect(loadStoredInviteToken(new MemoryStorage())).toBeNull();
    const storage = new MemoryStorage();
    storage.setItem(ENROLL_TOKEN_KEY, "not-valid");
    expect(loadStoredInviteToken(storage)).toBeNull();

    expect(parseGitHubCallback("?code=c1&state=s1")).toEqual({ code: "c1", state: "s1" });
    expect(parseGitHubCallback("code=c1&state=s1")).toEqual({ code: "c1", state: "s1" });
    expect(parseGitHubCallback("?code=c1")).toBeNull();
    expect(parseGitHubCallback("?state=s1")).toBeNull();
    expect(parseGitHubCallback("?code=&state=s1")).toBeNull();
  });

  it("builds fresh assertions over the digest with the remembered credential hint", async () => {
    const storage = new MemoryStorage();
    const webauthn = fakeWebAuthn();
    const client = new ApiClient({ fetch: (async () => jsonResponse({})) as unknown as typeof fetch });
    const assertion = await freshAssertionForDigest("A".repeat(43), { client, webauthn, storage }, "gate.example.com");
    expect(assertion).toEqual(ASSERTION);
    expect(webauthn.freshAssertion).toHaveBeenCalledWith({
      digest: "A".repeat(43),
      rpId: "gate.example.com",
      credentialId: undefined,
    });

    rememberCredentialId(CREDENTIAL_ID, storage);
    await freshAssertionForDigest("A".repeat(43), { client, webauthn, storage }, "gate.example.com");
    expect(webauthn.freshAssertion).toHaveBeenLastCalledWith({
      digest: "A".repeat(43),
      rpId: "gate.example.com",
      credentialId: CREDENTIAL_ID,
    });
  });
});
