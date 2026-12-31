import { describe, expect, it, onTestFinished, vi } from "vitest";
import {
  ApiClient,
  type PolicyDocument,
  type PRDetail,
  type PRSummary,
  type Proposal,
  type ReleaseRequest,
  type WebAuthnAssertion,
  type WebAuthnAttestation,
  ApiError,
} from "../api/client";
import { decodeBase64Url } from "../lib/base64url";
import {
  ENROLL_TOKEN_KEY,
  FlowError,
  SESSION_CREDENTIAL_KEY,
  approveProposalFlow,
  approveReleaseRequestFlow,
  clearInviteToken,
  createEnrollInviteFlow,
  errorMessage,
  finishGitHubLink,
  freshAssertionForDigest,
  httpAuthorizeUrl,
  keyRevokeStartPath,
  gateErrorMessage,
  loadEventHead,
  loadEventsPage,
  loadExplain,
  loadHoldsPage,
  loadPeopleNames,
  loadPolicy,
  loadPolicyProposals,
  loadPRDetailContent,
  loadPRsPage,
  loadProposal,
  loadProposalPolicy,
  loadReleaseRequest,
  loadSession,
  loadStoredInviteToken,
  parseGitHubCallback,
  parseInviteTokenFromHash,
  parseSetupCodeFromHash,
  policyChangeStartPath,
  redactInviteMaterial,
  redeemEnrollInvite,
  registerWithPasskey,
  releaseStartPath,
  rememberCredentialId,
  rememberedCredentialId,
  requestKeyRevokeFlow,
  signInWithPasskey,
  signOut,
  startGitHubLink,
  signingFailure,
  startReleaseRequest,
  storeInviteToken,
  toFlowError,
  submitPolicyChangeFlow,
  type StorageLike,
} from "./flows";
import {
  buildFreshAssertionOptions,
  WebAuthnError,
  type WebAuthnClient,
} from "./webauthn";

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
  org: "acme",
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

  function startClient(authorizeUrl: string): ApiClient {
    return new ApiClient({
      fetch: (async () => jsonResponse({ authorize_url: authorizeUrl })) as unknown as typeof fetch,
    });
  }

  it("S-357-2 stops before GitHub when it would return to another origin", async () => {
    const callback = encodeURIComponent("http://localhost:8080/enroll/github/callback");
    const authorize = `https://github.example/login/oauth/authorize?state=secret-state&redirect_uri=${callback}`;
    const start = async (authorizeUrl: string, pageOrigin: string | null) => {
      const navigate = vi.fn();
      const error = await startGitHubLink(TOKEN, {
        client: startClient(authorizeUrl),
        webauthn: fakeWebAuthn(),
        storage: new MemoryStorage(),
        navigate,
        pageOrigin,
      }).then(
        () => null,
        (err: unknown) => err as FlowError,
      );
      return { navigate, error };
    };

    const wrong = await start(authorize, "http://127.0.0.1:8080");
    expect(wrong.navigate).not.toHaveBeenCalled();
    // The whole text: two origins, never the authorize URL, state or invite.
    expect(wrong.error?.message).toBe(
      "This page is open at http://127.0.0.1:8080, but this gate signs in at http://localhost:8080. Open your link again with http://localhost:8080 at the start.",
    );

    // Same origin, or nothing to compare: carry on.
    for (const [url, origin] of [
      [authorize, "http://localhost:8080"],
      [authorize, null],
      ["https://github.example/login/oauth/authorize?state=abc", "http://127.0.0.1:8080"],
      ["https://github.example/login/oauth/authorize?redirect_uri=nope", "http://127.0.0.1:8080"],
    ] as const) {
      const ok = await start(url, origin);
      expect(ok.error, url).toBeNull();
      expect(ok.navigate, url).toHaveBeenCalledWith(url);
    }
  });

  it("S-357-3 stops before GitHub when storage is blocked, throws or drops writes", async () => {
    // With all site data blocked, even reading window.sessionStorage throws.
    const before = Object.getOwnPropertyDescriptor(globalThis, "sessionStorage");
    Object.defineProperty(globalThis, "sessionStorage", {
      configurable: true,
      get: () => {
        throw new Error("SecurityError");
      },
    });
    onTestFinished(() => {
      Reflect.deleteProperty(globalThis, "sessionStorage");
      if (before) {
        Object.defineProperty(globalThis, "sessionStorage", before);
      }
    });
    const throwing: StorageLike = {
      getItem: () => {
        throw new Error("SecurityError");
      },
      setItem: () => {
        throw new Error("SecurityError");
      },
      removeItem: () => undefined,
    };
    const dropping: StorageLike = {
      getItem: () => null,
      setItem: () => undefined,
      removeItem: () => undefined,
    };
    // A full store keeps an older invite and refuses this one.
    const stale: StorageLike = {
      getItem: () => "B".repeat(43),
      setItem: () => {
        throw new Error("QuotaExceededError");
      },
      removeItem: () => undefined,
    };
    for (const [name, storage] of Object.entries({ throwing, dropping, stale, blocked: null })) {
      const navigate = vi.fn();
      const error = await startGitHubLink(TOKEN, {
        client: startClient("https://github.example/oauth?state=abc"),
        webauthn: fakeWebAuthn(),
        storage,
        navigate,
      }).then(
        () => null,
        (err: unknown) => err as FlowError,
      );
      expect(navigate, name).not.toHaveBeenCalled();
      expect(error?.message, name).toBe(
        "This browser isn't letting this site save data, so GitHub sign-in can't finish. Allow cookies and site data for this site, then open your link again.",
      );
    }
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
    expect(parseSetupCodeFromHash("#code=abcd-efgh-jkmn-pqrs-tvwx")).toBe(
      "ABCDEFGHJKMNPQRSTVWX",
    );
    expect(parseSetupCodeFromHash("#code=ABCD EFGH JKMN PQRS TVWX")).toBe(
      "ABCDEFGHJKMNPQRSTVWX",
    );
    expect(parseSetupCodeFromHash("#code=ABCD-EFGH-JKMN-PQRS-TVWI")).toBeNull();
    expect(parseSetupCodeFromHash("#code=short")).toBeNull();
    expect(parseSetupCodeFromHash("#token=ABCD-EFGH-JKMN-PQRS-TVWX")).toBeNull();
    expect(parseSetupCodeFromHash("")).toBeNull();
    expect(loadStoredInviteToken(new MemoryStorage())).toBeNull();
    const codeStorage = new MemoryStorage();
    codeStorage.setItem(ENROLL_TOKEN_KEY, "abcd efgh jkmn pqrs tvwx");
    expect(loadStoredInviteToken(codeStorage)).toBe("ABCDEFGHJKMNPQRSTVWX");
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


function releaseRequestFixture(overrides: Partial<ReleaseRequest> = {}): ReleaseRequest {
  const id = "rrq_" + "c".repeat(32);
  return {
    release_request_id: id,
    action: {
      overrules: "",
      action: "release",
      org: "acme",
      repo: "app",
      pr: 7,
      head: "1".repeat(40),
      base: "2".repeat(40),
      base_ref: "main",
      decision: "d".repeat(64),
      policy_hash: "p".repeat(64),
      nonce: "n".repeat(43),
      expires: 1800000000,
    },
    digest: "A".repeat(43),
    display: "release action",
    approve_url: `/release-requests/${id}`,
    created_at: "2026-12-21T12:00:00Z",
    expires_at: "2027-01-15T08:00:00Z",
    status: "open",
    approvals: [],
    quorum: { required_people: 1, approved_people: 0, satisfied: false },
    overrules: [],
    ...overrides,
  };
}

describe("S-125-2 policy read flows", () => {
  const policyView = {
    policy_hash: "a".repeat(64),
    policy_seq: 4,
    policy: {
      checks: [{ id: "ci-workflow-edits", mode: "required", weight: 1, class_weights: null }],
      thresholds: {
        ordinary: { hold: 1, pass: 1 },
        sensitive: { hold: 1, pass: 1 },
        privileged: { hold: 1, pass: 1 },
      },
      release: {
        required: 1,
        approvers: ["per_" + "1".repeat(32)],
        allow_initiators: false,
        allow_synced_passkeys: false,
        aaguids: null,
      },
    },
  };

  it("loads the verified policy and treats 404 as no policy yet", async () => {
    const urls: string[] = [];
    const client = new ApiClient({
      fetch: (async (url: string) => {
        urls.push(url);
        return jsonResponse(policyView);
      }) as unknown as typeof fetch,
    });
    expect(await loadPolicy(client)).toEqual(policyView);
    expect(urls).toEqual(["/v1/policy"]);

    const missing = new ApiClient({
      fetch: (async () => problemResponse(404, "not_found")) as unknown as typeof fetch,
    });
    expect(await loadPolicy(missing)).toBeNull();

    for (const [status, code] of [
      [401, "unauthenticated"],
      [500, "internal"],
    ] as const) {
      const failing = new ApiClient({
        fetch: (async () => problemResponse(status, code, "nope")) as unknown as typeof fetch,
      });
      await expect(loadPolicy(failing)).rejects.toMatchObject({ status, code });
    }
  });

  it("loads proposals newest first with cursor pagination and propagates errors", async () => {
    const urls: string[] = [];
    const client = new ApiClient({
      fetch: (async (url: string) => {
        urls.push(url);
        if (url === "/v1/proposals") {
          return jsonResponse({ items: [{ proposal_id: "prp_" + "b".repeat(32) }], next_cursor: "cur1" });
        }
        return jsonResponse({ items: [], next_cursor: null });
      }) as unknown as typeof fetch,
    });
    const first = await loadPolicyProposals(client);
    expect(first.items).toHaveLength(1);
    expect(first.nextCursor).toBe("cur1");
    const second = await loadPolicyProposals(client, "cur1");
    expect(second.items).toEqual([]);
    expect(second.nextCursor).toBeNull();
    expect(urls).toEqual(["/v1/proposals", "/v1/proposals?cursor=cur1"]);

    const failing = new ApiClient({
      fetch: (async () => problemResponse(401, "unauthenticated")) as unknown as typeof fetch,
    });
    await expect(loadPolicyProposals(failing)).rejects.toMatchObject({ status: 401 });
  });
});

describe("S-195-10 proposal policy data flow", () => {
  it("loads getProposalPolicy for the proposal id and maps errors", async () => {
    const id = "prp_" + "a".repeat(32);
    const policy = {
      base_policy_hash: "b".repeat(64),
      policy_hash: "c".repeat(64),
      base: { checks: [], thresholds: {}, release: { required: 1, approvers: [] } },
      proposed: { checks: [], thresholds: {}, release: { required: 1, approvers: [] } },
    };
    const urls: string[] = [];
    const client = new ApiClient({
      fetch: (async (url: string) => {
        urls.push(url);
        return jsonResponse(policy);
      }) as unknown as typeof fetch,
    });
    expect(await loadProposalPolicy(id, { client })).toEqual(policy);
    expect(urls).toEqual([`/v1/proposals/${id}/policy`]);

    for (const [status, code] of [
      [401, "unauthenticated"],
      [404, "not_found"],
      [500, "chain_invalid"],
    ] as const) {
      const failing = new ApiClient({
        fetch: (async () => problemResponse(status, code, "nope")) as unknown as typeof fetch,
      });
      await expect(loadProposalPolicy(id, { client: failing })).rejects.toMatchObject({
        name: "FlowError",
        status,
        code,
      });
    }
  });
});

describe("S-59-1 release screens data flows", () => {
  it("loads pull requests that need a release with cursor pagination", async () => {
    const calls: string[] = [];
    const fetchMock = vi.fn(async (url: string) => {
      calls.push(url);
      if (url === "/v1/prs?status=needs_release") {
        return jsonResponse({
          items: [
            {
              owner: "acme",
              repo: "app",
              number: 7,
              title: "Edit CI",
              passes: false,
              decision: {
                decision_id: "d".repeat(64),
                head_sha: "1".repeat(40),
                base_sha: "2".repeat(40),
            base_ref: "main",
                policy_hash: "p".repeat(64),
                class: "ordinary",
                status: "held",
                complete: true,
                valid: true,
                opened_seq: 12,
                recorded_seq: 15,
                verdicts: [{ check: "ci-workflow-edits", kind: "deny" }],
              },
            },
          ],
          next_cursor: "cur1",
        });
      }
      if (url === "/v1/prs?status=needs_release&cursor=cur1") {
        return jsonResponse({ items: [], next_cursor: null });
      }
      throw new Error(`unexpected ${url}`);
    });
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    const first = await loadHoldsPage(client);
    expect(first.items).toHaveLength(1);
    expect(first.items[0]!.number).toBe(7);
    expect(first.nextCursor).toBe("cur1");
    const second = await loadHoldsPage(client, "cur1");
    expect(second.items).toEqual([]);
    expect(second.nextCursor).toBeNull();
    expect(calls).toEqual(["/v1/prs?status=needs_release", "/v1/prs?status=needs_release&cursor=cur1"]);

    const unauth = new ApiClient({
      fetch: (async () => problemResponse(401, "unauthenticated")) as unknown as typeof fetch,
    });
    await expect(loadHoldsPage(unauth)).rejects.toMatchObject({ status: 401 });
  });

  it("loads getPR and getPRContent in parallel and treats 404 content as no recorded input", async () => {
    const detail = {
      owner: "acme",
      repo: "app",
      number: 7,
      snapshot: null,
      input: null,
      current: true,
      decision: null,
      history: [],
      history_truncated: false,
      viewer_deny: null,
      denies: { state: "none", needed: 0, people: 0, items: [] },
    } satisfies PRDetail;
    const content = {
      owner: "acme",
      repo: "app",
      number: 7,
      input_hash: "f".repeat(64),
      head: "1".repeat(40),
      base: "2".repeat(40),
      base_ref: "main",
      title: "title",
      body: "body",
      title_truncated: false,
      body_truncated: false,
      diff: { state: "ok" as const, text: "diff", truncated: false },
      runs: [],
    };
    const urls: string[] = [];
    const client = new ApiClient({
      fetch: (async (url: string) => {
        urls.push(url);
        if (url === "/v1/prs/acme/app/7") {
          return jsonResponse(detail);
        }
        if (url === "/v1/prs/acme/app/7/content") {
          return jsonResponse(content);
        }
        throw new Error(`unexpected ${url}`);
      }) as unknown as typeof fetch,
    });
    const result = await loadPRDetailContent(client, { owner: "acme", repo: "app", number: 7 });
    expect(result.detail).toEqual(detail);
    expect(result.content).toEqual(content);
    expect(urls.sort()).toEqual(["/v1/prs/acme/app/7", "/v1/prs/acme/app/7/content"]);

    const noInput = new ApiClient({
      fetch: (async (url: string) => {
        if (url === "/v1/prs/acme/app/7") {
          return jsonResponse(detail);
        }
        return problemResponse(404, "not_found", "no recorded input");
      }) as unknown as typeof fetch,
    });
    const missing = await loadPRDetailContent(noInput, { owner: "acme", repo: "app", number: 7 });
    expect(missing.detail).toEqual(detail);
    expect(missing.content).toBeNull();

    for (const status of [500, 401]) {
      const failing = new ApiClient({
        fetch: (async (url: string) => {
          if (url === "/v1/prs/acme/app/7") {
            return jsonResponse(detail);
          }
          return problemResponse(status, status === 401 ? "unauthenticated" : "internal", "nope");
        }) as unknown as typeof fetch,
      });
      await expect(
        loadPRDetailContent(failing, { owner: "acme", repo: "app", number: 7 }),
      ).rejects.toMatchObject({ status });
    }
  });

  it("starts a release request and navigates only to same-origin approve URLs", async () => {
    const request = releaseRequestFixture();
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      expect(url).toBe("/v1/release-requests");
      expect(init?.method).toBe("POST");
      expect(init?.credentials).toBe("same-origin");
      expect(JSON.parse(String(init?.body))).toEqual({ decision_id: "d".repeat(64) });
      return jsonResponse(request, 201);
    });
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    const created = await startReleaseRequest("d".repeat(64), { client });
    expect(created).toEqual(request);
    expect(releaseStartPath(created)).toBe(`/release-requests/${request.release_request_id}`);
    expect(
      releaseStartPath(
        releaseRequestFixture({
          approve_url: `https://gate.invalid/release-requests/${request.release_request_id}`,
        }),
      ),
    ).toBe(`/release-requests/${request.release_request_id}`);
    for (const evil of [
      `https://evil.example/release-requests/${request.release_request_id}`,
      `//evil.example/release-requests/${request.release_request_id}`,
      "javascript:alert(1)",
      `data:text/html,<script>alert(1)</script>`,
      "https://gate.invalid/elsewhere",
    ]) {
      expect(releaseStartPath(releaseRequestFixture({ approve_url: evil }))).toBe(
        `/release-requests/${request.release_request_id}`,
      );
    }
    const conflict = new ApiClient({
      fetch: (async () =>
        problemResponse(409, "invalid_state", "stale decision")) as unknown as typeof fetch,
    });
    await expect(startReleaseRequest("d".repeat(64), { client: conflict })).rejects.toMatchObject({
      name: "FlowError",
      status: 409,
      code: "invalid_state",
    });
  });

  it("loads a release request and approves it with a fresh digest assertion", async () => {
    const request = releaseRequestFixture();
    const released = releaseRequestFixture({
      status: "released",
      quorum: { required_people: 1, approved_people: 1, satisfied: true },
      approvals: [
        {
          person_id: PERSON_ID,
          credential_id: CREDENTIAL_ID,
          signed_at: "2026-12-21T12:05:00Z",
          seq: 99,
        },
      ],
    });
    const storage = new MemoryStorage();
    rememberCredentialId(CREDENTIAL_ID, storage);
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === `/v1/release-requests/${request.release_request_id}` && (!init?.method || init.method === "GET")) {
        return jsonResponse(request);
      }
      if (url === `/v1/release-requests/${request.release_request_id}/approve` && init?.method === "POST") {
        expect(JSON.parse(String(init.body))).toEqual({ assertion: ASSERTION });
        expect(JSON.stringify(init.body)).not.toContain("release");
        expect(JSON.stringify(init.body)).not.toContain("decision");
        expect(JSON.stringify(init.headers)).not.toContain("Authorization");
        return jsonResponse(released);
      }
      throw new Error(`unexpected ${init?.method} ${url}`);
    });
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    const webauthn = fakeWebAuthn();
    expect(await loadReleaseRequest(request.release_request_id, { client })).toEqual(request);
    const updated = await approveReleaseRequestFlow(
      request,
      { client, webauthn, storage },
      "gate.example.com",
    );
    expect(updated).toEqual(released);
    expect(webauthn.freshAssertion).toHaveBeenCalledWith({
      digest: request.digest,
      rpId: "gate.example.com",
      credentialId: CREDENTIAL_ID,
    });

    // Without a remembered session credential the wrapper falls back to discoverable.
    const discoverableWebAuthn = fakeWebAuthn();
    const noHintClient = new ApiClient({
      fetch: (async () => jsonResponse(released)) as unknown as typeof fetch,
    });
    await approveReleaseRequestFlow(
      request,
      { client: noHintClient, webauthn: discoverableWebAuthn, storage: new MemoryStorage() },
      "gate.example.com",
    );
    expect(discoverableWebAuthn.freshAssertion).toHaveBeenCalledWith({
      digest: request.digest,
      rpId: "gate.example.com",
      credentialId: undefined,
    });

    // Failures map to FlowError with status/code and never log assertions.
    for (const [status, code] of [
      [409, "invalid_state"],
      [403, "forbidden"],
      [401, "unauthenticated"],
    ] as const) {
      const failing = new ApiClient({
        fetch: (async () => problemResponse(status, code, "refused")) as unknown as typeof fetch,
      });
      const err = await approveReleaseRequestFlow(
        request,
        { client: failing, webauthn: fakeWebAuthn(), storage: new MemoryStorage() },
        "gate.example.com",
      ).catch((error: unknown) => error);
      expect(err).toBeInstanceOf(FlowError);
      expect((err as FlowError).status).toBe(status);
      expect((err as FlowError).code).toBe(code);
    }

    const cancelled = fakeWebAuthn({
      freshAssertion: vi.fn(async () => {
        throw new WebAuthnError("cancelled", "The passkey request was cancelled or refused.");
      }),
    });
    const neverFetch = vi.fn(async () => {
      throw new Error("should not fetch");
    });
    await expect(
      approveReleaseRequestFlow(
        request,
        {
          client: new ApiClient({ fetch: neverFetch as unknown as typeof fetch }),
          webauthn: cancelled,
          storage: new MemoryStorage(),
        },
        "gate.example.com",
      ),
    ).rejects.toMatchObject({ name: "FlowError", message: expect.stringContaining("cancelled") });
    expect(neverFetch).not.toHaveBeenCalled();
  });

  describe("S-364-N3 ending a release attempt", () => {
    const setup = (freshAssertion: () => Promise<WebAuthnAssertion>) => {
      const steps: string[] = [];
      const controller = new AbortController();
      const post = vi.fn(async (_url: string, _init?: RequestInit) => {
        steps.push("post");
        return jsonResponse(releaseRequestFixture({ status: "released" }));
      });
      const webauthn = fakeWebAuthn({ freshAssertion: vi.fn(freshAssertion) });
      const approve = () =>
        approveReleaseRequestFlow(
          releaseRequestFixture(),
          {
            client: new ApiClient({ fetch: post as unknown as typeof fetch }),
            webauthn,
            storage: new MemoryStorage(),
            signal: controller.signal,
            onSending: () => steps.push("sending"),
          },
          "gate.example.com",
        );
      return { steps, controller, post, webauthn, approve };
    };

    it("sends nothing when the key was touched just as the attempt was aborted", async () => {
      const attempt = setup(async () => {
        attempt.controller.abort();
        return ASSERTION;
      });
      await expect(attempt.approve()).rejects.toMatchObject({
        name: "FlowError",
        code: "webauthn_cancelled",
      });
      expect(attempt.steps).toEqual([]);
    });

    it("says it is sending right before the POST, which the signal can't stop", async () => {
      const attempt = setup(async () => ASSERTION);
      await attempt.approve();
      expect(attempt.webauthn.freshAssertion).toHaveBeenCalledWith(
        expect.objectContaining({ signal: attempt.controller.signal }),
      );
      expect(attempt.steps).toEqual(["sending", "post"]);
      expect(attempt.post.mock.calls[0]?.[1]?.signal).toBeUndefined();
    });
  });
});

function proposalFixture(overrides: Partial<Proposal> = {}): Proposal {
  const id = "prp_" + "a".repeat(32);
  return {
    proposal_id: id,
    action: {
      action: "key.enroll",
      org: "acme",
      base_policy_hash: "b".repeat(64),
      applies_at: 1800000000,
      nonce: "n".repeat(43),
      expires: 1800086400,
      person_id: PERSON_ID,
    },
    digest: "A".repeat(43),
    display: "Settings or key change proposal.",
    base_policy_hash: "b".repeat(64),
    applies_at: "2027-01-15T08:00:00Z",
    expires_at: "2027-01-16T08:00:00Z",
    created_at: "2026-12-21T12:00:00Z",
    status: "pending",
    approvals: [],
    quorum: { required_people: 1, approved_people: 0, satisfied: false },
    approve_url: `/proposals/${id}`,
    effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
    ...overrides,
  };
}

describe("S-59-1 proposal screens data flows", () => {
  it("loads a proposal and approves it with a fresh digest assertion", async () => {
    const proposal = proposalFixture();
    const approved = proposalFixture({
      status: "approved",
      approvals: [
        {
          person_id: PERSON_ID,
          credential_id: CREDENTIAL_ID,
          signed_at: "2026-12-21T12:05:00Z",
          seq: 99,
        },
      ],
      quorum: { required_people: 2, approved_people: 1, satisfied: false },
    });
    const applied = proposalFixture({
      status: "applied",
      quorum: { required_people: 1, approved_people: 1, satisfied: true },
    });
    const storage = new MemoryStorage();
    rememberCredentialId(CREDENTIAL_ID, storage);
    let approveResponse = approved;
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === `/v1/proposals/${proposal.proposal_id}` && (!init?.method || init.method === "GET")) {
        return jsonResponse(proposal);
      }
      if (url === `/v1/proposals/${proposal.proposal_id}/approve` && init?.method === "POST") {
        expect(init.credentials).toBe("same-origin");
        expect(JSON.parse(String(init.body))).toEqual({ assertion: ASSERTION });
        expect(JSON.stringify(init.body)).not.toContain("digest");
        expect(JSON.stringify(init.body)).not.toContain("action");
        expect(JSON.stringify(init.body)).not.toContain("proposal");
        expect(JSON.stringify(init.headers)).not.toContain("Authorization");
        return jsonResponse(approveResponse);
      }
      throw new Error(`unexpected ${init?.method} ${url}`);
    });
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    const webauthn = fakeWebAuthn();
    expect(await loadProposal(proposal.proposal_id, { client })).toEqual(proposal);
    const updated = await approveProposalFlow(
      proposal,
      { client, webauthn, storage },
      "gate.example.com",
    );
    expect(updated).toEqual(approved);
    expect(updated.status).toBe("approved");
    expect(webauthn.freshAssertion).toHaveBeenCalledWith({
      digest: proposal.digest,
      rpId: "gate.example.com",
      credentialId: CREDENTIAL_ID,
    });

    // A zero-delay approval applies in the same response.
    approveResponse = applied;
    const appliedResult = await approveProposalFlow(
      proposal,
      { client, webauthn, storage },
      "gate.example.com",
    );
    expect(appliedResult.status).toBe("applied");
    expect(appliedResult.quorum.satisfied).toBe(true);

    // Without a remembered session credential the wrapper falls back to discoverable.
    const discoverableWebAuthn = fakeWebAuthn();
    const noHintClient = new ApiClient({
      fetch: (async () => jsonResponse(applied)) as unknown as typeof fetch,
    });
    await approveProposalFlow(
      proposal,
      { client: noHintClient, webauthn: discoverableWebAuthn, storage: new MemoryStorage() },
      "gate.example.com",
    );
    expect(discoverableWebAuthn.freshAssertion).toHaveBeenCalledWith({
      digest: proposal.digest,
      rpId: "gate.example.com",
      credentialId: undefined,
    });

    // The assertion challenge is the exact digest bytes and UV is required.
    const browserOptions = buildFreshAssertionOptions({
      digest: proposal.digest,
      rpId: "gate.example.com",
      credentialId: CREDENTIAL_ID,
    });
    expect(browserOptions.userVerification).toBe("required");
    expect(new Uint8Array(browserOptions.challenge as ArrayBuffer)).toEqual(
      decodeBase64Url(proposal.digest),
    );
    expect(browserOptions.allowCredentials).toHaveLength(1);
    expect(new Uint8Array(browserOptions.allowCredentials![0]!.id as ArrayBuffer)).toEqual(
      decodeBase64Url(CREDENTIAL_ID),
    );

    // Failures map to FlowError with status/code and never log assertions.
    for (const [status, code] of [
      [409, "invalid_state"],
      [409, "conflict"],
      [403, "forbidden"],
      [401, "unauthenticated"],
    ] as const) {
      const failing = new ApiClient({
        fetch: (async () => problemResponse(status, code, "refused")) as unknown as typeof fetch,
      });
      const err = await approveProposalFlow(
        proposal,
        { client: failing, webauthn: fakeWebAuthn(), storage: new MemoryStorage() },
        "gate.example.com",
      ).catch((error: unknown) => error);
      expect(err).toBeInstanceOf(FlowError);
      expect((err as FlowError).status).toBe(status);
      expect((err as FlowError).code).toBe(code);
      expect((err as Error).message).not.toContain(ASSERTION.signature);
    }

    const cancelled = fakeWebAuthn({
      freshAssertion: vi.fn(async () => {
        throw new WebAuthnError("cancelled", "The passkey request was cancelled or refused.");
      }),
    });
    const neverFetch = vi.fn(async () => {
      throw new Error("should not fetch");
    });
    await expect(
      approveProposalFlow(
        proposal,
        {
          client: new ApiClient({ fetch: neverFetch as unknown as typeof fetch }),
          webauthn: cancelled,
          storage: new MemoryStorage(),
        },
        "gate.example.com",
      ),
    ).rejects.toMatchObject({ name: "FlowError", message: expect.stringContaining("cancelled") });
    expect(neverFetch).not.toHaveBeenCalled();
  });

  it("maps proposal load and approval problems to FlowError with status and code", async () => {
    for (const [status, code] of [
      [401, "unauthenticated"],
      [404, "not_found"],
    ] as const) {
      const failing = new ApiClient({
        fetch: (async () => problemResponse(status, code, "nope")) as unknown as typeof fetch,
      });
      await expect(
        loadProposal("prp_" + "a".repeat(32), { client: failing }),
      ).rejects.toMatchObject({ name: "FlowError", status, code });
    }
  });
});

describe("S-124-1 PRs list data flow", () => {
  it("loads PRs with a decision newest first and cursor pagination without a status filter", async () => {
    const calls: string[] = [];
    const fetchMock = vi.fn(async (url: string) => {
      calls.push(url);
      if (url === "/v1/prs") {
        return jsonResponse({
          items: [
            {
              owner: "acme",
              repo: "app",
              number: 7,
              title: "Edit CI",
              passes: true,
              decision: {
                decision_id: "d".repeat(64),
                head_sha: "1".repeat(40),
                base_sha: "2".repeat(40),
            base_ref: "main",
                policy_hash: "p".repeat(64),
                class: "ordinary",
                status: "approved",
                complete: true,
                valid: true,
                opened_seq: 12,
                recorded_seq: 15,
                verdicts: [{ check: "ci-workflow-edits", kind: "pass" }],
              },
            },
          ],
          next_cursor: "cur1",
        });
      }
      if (url === "/v1/prs?cursor=cur1") {
        return jsonResponse({ items: [], next_cursor: null });
      }
      throw new Error(`unexpected ${url}`);
    });
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    const first = await loadPRsPage(client);
    expect(first.items).toHaveLength(1);
    expect(first.items[0]!.number).toBe(7);
    expect(first.nextCursor).toBe("cur1");
    const second = await loadPRsPage(client, "cur1");
    expect(second.items).toEqual([]);
    expect(second.nextCursor).toBeNull();
    expect(calls).toEqual(["/v1/prs", "/v1/prs?cursor=cur1"]);

    for (const [status, code] of [
      [401, "unauthenticated"],
      [500, "internal"],
    ] as const) {
      const failing = new ApiClient({
        fetch: (async () => problemResponse(status, code, "nope")) as unknown as typeof fetch,
      });
      await expect(loadPRsPage(failing)).rejects.toMatchObject({ name: "FlowError", status, code });
    }
  });
});

describe("S-124-3 Audit event log data flow", () => {
  const event = {
    v: 1,
    org: "acme",
    seq: 1,
    at: "2026-12-23T00:00:00Z",
    type: "decision.recorded",
    actor: "person:alice",
    subject: "pr:acme/app#7",
    writer: "mc_app",
    payload: { status: "held" },
    prev_hash: "0".repeat(64),
    hash: "1".repeat(64),
  };

  it("loads the JSON page form with after/limit and Accept: application/json", async () => {
    const calls: Array<[string, RequestInit]> = [];
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      calls.push([url, init ?? {}]);
      if (url === "/v1/events?after=0&limit=1") {
        return jsonResponse({ events: [event], next_after: 1, head: 150, more: true });
      }
      if (url === "/v1/events?after=50&limit=100") {
        return jsonResponse({
          events: [{ ...event, seq: 51, hash: "2".repeat(64) }],
          next_after: 51,
          head: 150,
          more: false,
        });
      }
      throw new Error(`unexpected ${url}`);
    });
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    const probe = await loadEventsPage(client, 0, 1);
    expect(probe.events).toHaveLength(1);
    expect(probe.nextAfter).toBe(1);
    expect(probe.head).toBe(150);
    expect(probe.more).toBe(true);
    const page = await loadEventsPage(client, 50, 100);
    expect(page.events).toHaveLength(1);
    expect(page.events[0]!.seq).toBe(51);
    expect(page.head).toBe(150);
    expect(page.more).toBe(false);
    expect(calls.map(([url]) => url)).toEqual([
      "/v1/events?after=0&limit=1",
      "/v1/events?after=50&limit=100",
    ]);
    for (const [, init] of calls) {
      expect(init.method).toBe("GET");
      expect((init.headers as Record<string, string>).Accept).toBe("application/json");
      expect(JSON.stringify(init.headers)).not.toContain("Authorization");
      expect(init.credentials).toBe("same-origin");
      expect(init.body).toBeUndefined();
    }
  });

  it("propagates 401, chain_invalid and invalid_parameter problems as FlowError", async () => {
    for (const [status, code] of [
      [401, "unauthenticated"],
      [400, "invalid_parameter"],
      [500, "chain_invalid"],
      [500, "internal"],
    ] as const) {
      const failing = new ApiClient({
        fetch: (async () => problemResponse(status, code, "nope")) as unknown as typeof fetch,
      });
      await expect(loadEventsPage(failing, 0, 1)).rejects.toMatchObject({
        name: "FlowError",
        status,
        code,
      });
    }
  });
});

describe("S-126-3 key invite and revoke UI flows", () => {
  const PROPOSAL_ID = "prp_" + "c".repeat(32);
  const INVITE_ID = "inv_" + "d".repeat(32);
  const INVITE_URL = `https://gate.example.com/enroll#token=${TOKEN}`;

  function proposalFixture(overrides: Partial<Proposal> = {}): Proposal {
    return {
      proposal_id: PROPOSAL_ID,
      action: {
        action: "key.revoke",
        org: "acme",
        base_policy_hash: "b".repeat(64),
        applies_at: 1800000000,
        nonce: "n".repeat(43),
        expires: 1800086400,
        credential_id: CREDENTIAL_ID,
      },
      digest: "A".repeat(43),
      display: "key revoke proposal",
      base_policy_hash: "b".repeat(64),
      applies_at: "2027-01-15T08:00:00Z",
      expires_at: "2027-01-16T08:00:00Z",
      created_at: "2026-12-23T12:00:00Z",
      status: "pending",
      approvals: [],
      quorum: { required_people: 1, approved_people: 0, satisfied: false },
      approve_url: `/proposals/${PROPOSAL_ID}`,
      effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
      ...overrides,
    };
  }

  function inviteResponse(): Response {
    return jsonResponse(
      {
        invite_id: INVITE_ID,
        url: INVITE_URL,
        expires_at: "2026-12-23T12:15:00Z",
        person: { person_id: PERSON_ID, github_login: "alice" },
      },
      201,
    );
  }

  it("creates the one-time invite with only proposal_id, same-origin credentials and no token in the request", async () => {
    let captured: [string, RequestInit] | null = null;
    const client = new ApiClient({
      fetch: (async (url: string, init?: RequestInit) => {
        captured = [url, init ?? {}];
        return inviteResponse();
      }) as unknown as typeof fetch,
    });
    const invite = await createEnrollInviteFlow(PROPOSAL_ID, { client });
    expect(invite.invite_id).toBe(INVITE_ID);
    expect(invite.url).toBe(INVITE_URL);
    expect(invite.person.github_login).toBe("alice");
    expect(captured).not.toBeNull();
    const [url, init] = captured!;
    expect(url).toBe("/v1/enroll/invites");
    expect(url).not.toContain(TOKEN);
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("same-origin");
    const headers = init.headers as Record<string, string>;
    expect(headers["Content-Type"]).toBe("application/json");
    expect(headers.Authorization).toBeUndefined();
    expect(JSON.stringify(headers)).not.toContain("Authorization");
    expect(init.body).toBe(JSON.stringify({ proposal_id: PROPOSAL_ID }));
    expect(String(init.body)).not.toContain(TOKEN);
  });

  it("handles 401/403/404/409/500 and network invite errors and never echoes invite material", async () => {
    for (const [status, code, failure] of [
      [401, "unauthenticated", "unauthorized"],
      [403, "forbidden", "refused"],
      [404, "not_found", "not-found"],
      [409, "invalid_state", "invalid-state"],
      [500, "chain_invalid", "error"],
    ] as const) {
      const client = new ApiClient({
        fetch: (async () =>
          problemResponse(
            status,
            code,
            `refused ${INVITE_URL} token ${TOKEN}`,
          )) as unknown as typeof fetch,
      });
      const err = await createEnrollInviteFlow(PROPOSAL_ID, { client }).catch(
        (error: unknown) => error,
      );
      expect(err).toBeInstanceOf(FlowError);
      expect((err as FlowError).status).toBe(status);
      expect((err as FlowError).code).toBe(code);
      expect((err as Error).message).not.toContain(TOKEN);
      expect((err as Error).message).not.toContain(INVITE_URL);
      expect((err as Error).message).toContain("#token=[redacted]");
      expect(failure).toBeTruthy();
    }

    const network = new ApiClient({
      fetch: (async () => {
        throw new Error(`network down ${INVITE_URL}`);
      }) as unknown as typeof fetch,
    });
    const netErr = await createEnrollInviteFlow(PROPOSAL_ID, { client: network }).catch(
      (error: unknown) => error,
    );
    expect(netErr).toBeInstanceOf(FlowError);
    expect((netErr as Error).message).not.toContain(TOKEN);
    expect(redactInviteMaterial(`x#token=${TOKEN}y`)).toBe("x#token=[redacted]");
    expect(redactInviteMaterial("link #code=ABCD-EFGH-JKMN-PQRS-TVWX end")).toBe(
      "link #code=[redacted] end",
    );
    expect(redactInviteMaterial("bare ABCD-EFGH-JKMN-PQRS-TVWX code")).toBe(
      "bare [redacted] code",
    );
  });

  it("starts key revocation with an encoded credential id and no request body", async () => {
    for (const status of [200, 201] as const) {
      let captured: [string, RequestInit] | null = null;
      const client = new ApiClient({
        fetch: (async (url: string, init?: RequestInit) => {
          captured = [url, init ?? {}];
          return jsonResponse(proposalFixture(), status);
        }) as unknown as typeof fetch,
      });
      const result = await requestKeyRevokeFlow("cred/with space", { client });
      expect(result.proposal_id).toBe(PROPOSAL_ID);
      expect(result.action.action).toBe("key.revoke");
      expect(captured).not.toBeNull();
      const [url, init] = captured!;
      expect(url).toBe("/v1/keys/cred%2Fwith%20space/revoke");
      expect(init.method).toBe("POST");
      expect(init.credentials).toBe("same-origin");
      const headers = init.headers as Record<string, string>;
      expect(JSON.stringify(headers)).not.toContain("Authorization");
      expect(init.body).toBeUndefined();
    }
  });

  it("propagates revoke 401/403/404/409/500 problems as FlowError", async () => {
    for (const [status, code] of [
      [401, "unauthenticated"],
      [403, "forbidden"],
      [404, "not_found"],
      [409, "invalid_state"],
      [500, "internal"],
    ] as const) {
      const client = new ApiClient({
        fetch: (async () => problemResponse(status, code, "nope")) as unknown as typeof fetch,
      });
      await expect(requestKeyRevokeFlow(CREDENTIAL_ID, { client })).rejects.toMatchObject({
        name: "FlowError",
        status,
        code,
      });
    }
  });

  it("resolves only same-origin proposal approve paths for key revocation", () => {
    expect(keyRevokeStartPath(proposalFixture())).toBe(`/proposals/${PROPOSAL_ID}`);
    expect(
      keyRevokeStartPath(
        proposalFixture({
          approve_url: `https://gate.example.com/proposals/${PROPOSAL_ID}`,
        }),
      ),
    ).toBe(`/proposals/${PROPOSAL_ID}`);
    expect(
      keyRevokeStartPath(
        proposalFixture({ approve_url: "https://evil.example/proposals/other" }),
      ),
    ).toBe(`/proposals/${PROPOSAL_ID}`);
    expect(
      keyRevokeStartPath(
        proposalFixture({ approve_url: `/proposals/${PROPOSAL_ID}?x=1` }),
      ),
    ).toBe(`/proposals/${PROPOSAL_ID}`);
    expect(
      keyRevokeStartPath(proposalFixture({ approve_url: "javascript:alert(1)" })),
    ).toBe(`/proposals/${PROPOSAL_ID}`);
  });
});

describe("S-125-3 policy change proposal flow", () => {
  const POLICY: PolicyDocument = {
    checks: [{ id: "ci-workflow-edits", mode: "required", weight: 1, class_weights: null }],
    thresholds: {
      ordinary: { hold: 1, pass: 1 },
      sensitive: { hold: 1, pass: 1 },
      privileged: { hold: 1, pass: 1 },
    },
    release: {
      required: 1,
      approvers: [PERSON_ID],
      allow_initiators: false,
      allow_synced_passkeys: false,
      aaguids: null,
    },
    repos: ["acme/app"],
  };

  function policyProposal(overrides: Partial<Proposal> = {}): Proposal {
    return {
      proposal_id: "prp_" + "c".repeat(32),
      action: {
        action: "policy.change",
        org: "acme",
        base_policy_hash: "b".repeat(64),
        applies_at: 1800000000,
        nonce: "n".repeat(43),
        expires: 1800086400,
        policy_hash: "d".repeat(64),
      },
      digest: "A".repeat(43),
      display: "policy change proposal",
      base_policy_hash: "b".repeat(64),
      applies_at: "2027-01-15T08:00:00Z",
      expires_at: "2027-01-16T08:00:00Z",
      created_at: "2026-12-21T12:00:00Z",
      status: "pending",
      approvals: [],
      quorum: { required_people: 1, approved_people: 0, satisfied: false },
      approve_url: `/proposals/${"prp_" + "c".repeat(32)}`,
      effect: { kind: "loosening", egress: false, waits: false, delay_seconds: 0 },
      ...overrides,
    };
  }

  it("posts exactly {action:{type:policy.change,policy}} with same-origin session credentials", async () => {
    for (const status of [200, 201] as const) {
      let captured: [string, RequestInit] | null = null;
      const client = new ApiClient({
        fetch: (async (url: string, init?: RequestInit) => {
          captured = [url, init ?? {}];
          return jsonResponse(policyProposal(), status);
        }) as unknown as typeof fetch,
      });
      const result = await submitPolicyChangeFlow(POLICY, { client });
      expect(result.action.action).toBe("policy.change");
      expect(captured).not.toBeNull();
      const [url, init] = captured!;
      expect(url).toBe("/v1/proposals");
      expect(init.method).toBe("POST");
      expect(init.credentials).toBe("same-origin");
      const headers = init.headers as Record<string, string>;
      expect(headers["Content-Type"]).toBe("application/json");
      expect(headers["Accept"]).toBe("application/json");
      expect(headers.Authorization).toBeUndefined();
      expect(headers["Idempotency-Key"]).toBeUndefined();
      expect(JSON.parse(String(init.body))).toEqual({
        action: { type: "policy.change", policy: POLICY },
      });
      expect(Object.keys(JSON.parse(String(init.body)) as object)).toEqual(["action"]);
    }
  });

  it("propagates 401/403/404/409/422/500 and network problems as FlowError", async () => {
    for (const [status, code] of [
      [401, "unauthenticated"],
      [403, "forbidden"],
      [404, "not_found"],
      [409, "invalid_state"],
      [409, "conflict"],
      [422, "invalid_parameter"],
      [500, "internal"],
    ] as const) {
      const client = new ApiClient({
        fetch: (async () =>
          problemResponse(status, code, "server rejected the policy")) as unknown as typeof fetch,
      });
      await expect(submitPolicyChangeFlow(POLICY, { client })).rejects.toMatchObject({
        name: "FlowError",
        status,
        code,
      });
    }
    const network = new ApiClient({
      fetch: (async () => {
        throw new Error("network down");
      }) as unknown as typeof fetch,
    });
    await expect(submitPolicyChangeFlow(POLICY, { client: network })).rejects.toMatchObject({
      name: "FlowError",
      status: 0,
    });
  });

  it("resolves only same-origin proposal approve paths", () => {
    const id = "prp_" + "c".repeat(32);
    expect(policyChangeStartPath(policyProposal())).toBe(`/proposals/${id}`);
    expect(
      policyChangeStartPath(
        policyProposal({ approve_url: `https://gate.example.com/proposals/${id}` }),
      ),
    ).toBe("/proposals/" + id);
    expect(
      policyChangeStartPath(
        policyProposal({ approve_url: "https://evil.example/proposals/other" }),
      ),
    ).toBe(`/proposals/${id}`);
    expect(
      policyChangeStartPath(
        policyProposal({ approve_url: `/proposals/${id}?next=https://evil.example` }),
      ),
    ).toBe(`/proposals/${id}`);
    expect(policyChangeStartPath(policyProposal({ approve_url: "javascript:alert(1)" }))).toBe(
      `/proposals/${id}`,
    );
  });
});

describe("S-258-5 signing failure copy and signing page loads", () => {
  it("carries WebAuthnError codes through FlowError", () => {
    expect(toFlowError(new WebAuthnError("cancelled", "x"), "fallback").code).toBe("webauthn_cancelled");
    expect(toFlowError(new WebAuthnError("unavailable", "x"), "fallback").code).toBe("webauthn_unavailable");
    expect(toFlowError(new WebAuthnError("failed", "x"), "fallback").code).toBe("webauthn_failed");
  });

  it("words every signing failure, never claiming nothing was signed after a 5xx", () => {
    const cancelled = signingFailure(new WebAuthnError("cancelled", "cancelled"));
    expect(cancelled.kind).toBe("cancelled");
    expect(cancelled.message).toBe(
      "Nothing was signed. The key prompt was cancelled or timed out. Try again when you're ready.",
    );

    const keyError = signingFailure(new WebAuthnError("failed", "The passkey request failed. Try again."));
    expect(keyError.kind).toBe("key_error");
    expect(keyError.message).toBe("Nothing was signed. The passkey request failed. Try again.");

    const refused = signingFailure(new FlowError("Forbidden", 403, "forbidden"));
    expect(refused.kind).toBe("refused");
    expect(refused.message).toBe("Forbidden");

    const conflict = signingFailure(new FlowError("replay", 409, "conflict"));
    expect(conflict.kind).toBe("conflict");
    const invalid = signingFailure(new FlowError("changed", 409, "invalid_state"));
    expect(invalid.kind).toBe("invalid_state");

    for (const err of [
      new FlowError("boom", 500, "internal"),
      new FlowError("gateway", 503, "internal"),
      new FlowError("network request failed: failed to fetch", 0, undefined),
      new Error("network down"),
      // The gate said yes, but the answer was cut off: the signature counted.
      new ApiError(200, "invalid JSON response"),
      new ApiError(200, "unexpected content type (none)"),
    ]) {
      const failure = signingFailure(err);
      expect(failure.kind).toBe("unconfirmed");
      expect(failure.message).toBe(
        "We couldn't confirm that your signature arrived.",
      );
      expect(failure.message.toLowerCase()).not.toContain("nothing was signed");
    }

    expect(signingFailure(new FlowError("no session", 401, "unauthenticated")).kind).toBe(
      "unauthorized",
    );
  });

  it("loads explainHold and people names without failing on bad rows", async () => {
    const calls: string[] = [];
    const client = new ApiClient({
      fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        calls.push(`${init?.method ?? "GET"} ${url}`);
        if (url === "/v1/prs/acme/app/7/explain") {
          return new Response(
            JSON.stringify({
              repo: "app",
              number: 7,
              decision_id: "d".repeat(64),
              outcome: "held",
              held: true,
              passes: false,
              reasons: [],
              pending_checks: [],
              requires_person: true,
              release: { allowed: true, required_approvals: 1, initiator_rule: "initiators_allowed" },
              summary: "Held.",
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        if (url === "/v1/people") {
          return new Response(
            JSON.stringify({
              items: [
                { person_id: "per_" + "a".repeat(32), github_login: "alice" },
                { person_id: "per_" + "b".repeat(32), github_login: "" },
                { bad: true },
              ],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        throw new Error(`unexpected ${url}`);
      }) as unknown as typeof fetch,
    });
    const explain = await loadExplain(client, { owner: "acme", repo: "app", number: 7 });
    expect(explain.release.required_approvals).toBe(1);
    const names = await loadPeopleNames(client);
    expect(names).toEqual({ ["per_" + "a".repeat(32)]: "alice" });
    expect(calls).toEqual(["GET /v1/prs/acme/app/7/explain", "GET /v1/people"]);
  });
});

describe("S-258-4 gate error copy and event head", () => {
  it("maps chain_invalid, 5xx and no-answer errors to plain words", () => {
    expect(gateErrorMessage(new FlowError("bad", 500, "chain_invalid"))).toBe(
      "The gate's event log failed its check. Don't release anything until an admin has looked at it.",
    );
    expect(gateErrorMessage(new FlowError("boom", 500, "internal"))).toBe(
      "The gate had an error.",
    );
    expect(gateErrorMessage(new FlowError("network request failed", 0))).toBe(
      "Can't reach the gate.",
    );
    expect(gateErrorMessage(new Error("offline"))).toBe("Can't reach the gate.");
    expect(gateErrorMessage(new FlowError("nope", 404, "not_found"))).toBe("nope");
  });

  it("reads the event head with after=0&limit=1 and exposes a same-origin eventsUrl", async () => {
    const calls: string[] = [];
    const client = new ApiClient({
      fetch: (async (input: RequestInfo | URL) => {
        calls.push(String(input));
        return new Response(
          JSON.stringify({ events: [], next_after: 0, head: 42, more: false }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }) as unknown as typeof fetch,
    });
    expect(await loadEventHead(client)).toBe(42);
    expect(calls).toEqual(["/v1/events?after=0&limit=1"]);
    expect(client.eventsUrl(42)).toBe("/v1/events?after=42");
    expect(client.eventsUrl(0)).toBe("/v1/events?after=0");
    expect(client.eventsUrl(-5)).toBe("/v1/events?after=0");
  });
});
