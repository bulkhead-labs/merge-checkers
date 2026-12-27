import { describe, expect, it, vi } from "vitest";
import { ApiClient, ApiError, ProblemError } from "./client";

function jsonResponse(body: unknown, init: ResponseInit = {}): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    ...init,
    headers: { "Content-Type": "application/json", ...(init.headers ?? {}) },
  });
}

describe("S-51-1 typed fetch client", () => {
  it("encodes typed path parameters and query strings and sends the bearer token", async () => {
    const fetchMock = vi.fn(async (url: string) =>
      jsonResponse(
        url.includes("/prs?")
          ? { items: [], next_cursor: null }
          : {
              repo: "app/ui",
              pr: 7,
              owner: "acme corp",
            },
      ),
    );
    const client = new ApiClient({
      baseUrl: "/v1/",
      token: "mct_test_token",
      fetch: fetchMock as unknown as typeof fetch,
    });

    const detail = await client.get("/prs/{owner}/{repo}/{number}", {
      params: { owner: "acme corp", repo: "app/ui", number: 7 },
    });
    expect(detail).toEqual({ repo: "app/ui", pr: 7, owner: "acme corp" });

    const list = await client.get("/prs", {
      query: { limit: 10, status: "held", repo: "app" },
    });
    expect(list).toEqual({ items: [], next_cursor: null });

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const [detailUrl, detailInit] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(detailUrl).toBe("/v1/prs/acme%20corp/app%2Fui/7");
    expect(detailInit.method).toBe("GET");
    expect(detailInit.headers).toEqual({
      Accept: "application/json",
      Authorization: "Bearer mct_test_token",
    });

    const [listUrl, listInit] = fetchMock.mock.calls[1] as unknown as [string, RequestInit];
    expect(listUrl).toBe("/v1/prs?limit=10&status=held&repo=app");
    expect(listInit.headers).toEqual({
      Accept: "application/json",
      Authorization: "Bearer mct_test_token",
    });
  });

  it("omits the Authorization header without a token and skips undefined query values", async () => {
    const fetchMock = vi.fn(async () => jsonResponse({ items: [], next_cursor: null }));
    const client = new ApiClient({
      baseUrl: "https://gate.example/v1",
      fetch: fetchMock as unknown as typeof fetch,
    });

    await client.get("/prs", { query: { repo: undefined } });

    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("https://gate.example/v1/prs");
    expect(init.headers).toEqual({ Accept: "application/json" });
  });

  it("turns a problem+json response into ProblemError with status and code", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          type: "about:blank",
          title: "Not Found",
          status: 404,
          code: "not_found",
          detail: "no such PR",
        }),
        {
          status: 404,
          headers: { "Content-Type": "application/problem+json; charset=utf-8" },
        },
      ),
    );
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });

    const err = await client.get("/prs", {}).catch((error: unknown) => error);
    expect(err).toBeInstanceOf(ProblemError);
    const problem = err as ProblemError;
    expect(problem.status).toBe(404);
    expect(problem.code).toBe("not_found");
    expect(problem.message).toBe("no such PR");
    expect(problem.problem.title).toBe("Not Found");
  });

  it("rejects non-problem HTTP errors, malformed bodies and network failures", async () => {
    const httpError = new ApiClient({
      fetch: (async () =>
        new Response("bad gateway", {
          status: 502,
          headers: { "Content-Type": "text/plain" },
        })) as unknown as typeof fetch,
    });
    await expect(httpError.get("/prs", {})).rejects.toMatchObject({
      name: "ApiError",
      status: 502,
    });

    const badJSON = new ApiClient({
      fetch: (async () =>
        new Response("{not json", {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })) as unknown as typeof fetch,
    });
    const parseErr = await badJSON.get("/prs", {}).catch((error: unknown) => error);
    expect(parseErr).toBeInstanceOf(ApiError);
    expect((parseErr as ApiError).status).toBe(200);
    expect((parseErr as ApiError).message).toContain("invalid JSON");

    const badProblem = new ApiClient({
      fetch: (async () =>
        new Response('{"unexpected":true}', {
          status: 500,
          headers: { "Content-Type": "application/problem+json" },
        })) as unknown as typeof fetch,
    });
    await expect(badProblem.get("/prs", {})).rejects.toMatchObject({
      name: "ApiError",
      status: 500,
    });

    const offline = new ApiClient({
      fetch: (async () => {
        throw new TypeError("connection refused");
      }) as unknown as typeof fetch,
    });
    const netErr = await offline.get("/prs", {}).catch((error: unknown) => error);
    expect(netErr).toBeInstanceOf(ApiError);
    expect((netErr as ApiError).status).toBe(0);
    expect((netErr as ApiError).message).toContain("connection refused");
  });

  it("fails before fetch when a required path parameter is missing", async () => {
    const fetchMock = vi.fn();
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    await expect(
      client.get("/prs/{owner}/{repo}/{number}", {
        params: { owner: "acme", repo: "", number: 1 },
      }),
    ).rejects.toThrow("missing path parameter: repo");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("S-59-1 typed mutation client", () => {
  it("sends typed JSON POST and DELETE requests with credentials and Idempotency-Key", async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/v1/session" && init?.method === "DELETE") {
        return new Response(null, { status: 204 });
      }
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
      if (url === "/v1/enroll/register") {
        return jsonResponse(
          {
            person: {
              person_id: "per_" + "b".repeat(32),
              github_login: "alice",
              github_id: 42,
              roles: ["admin"],
            },
            credential: {
              credential_id: "AQID",
              person: { person_id: "per_" + "b".repeat(32), github_login: "alice" },
              algorithm: "ES256",
              aaguid: "0".repeat(32),
              backup_eligible: false,
              sign_count: 0,
              enrolled_at: "2026-12-20T12:00:00Z",
              usable_after: "2026-12-20T12:00:00Z",
              status: "active",
              revoked_at: null,
            },
          },
          { status: 201 },
        );
      }
      return jsonResponse({
        org: "acme",
        person: {
          person_id: "per_" + "b".repeat(32),
          github_login: "alice",
          github_id: 42,
          roles: ["admin"],
        },
        expires_at: "2026-12-21T00:00:00Z",
      });
    });
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });

    const begin = await client.post("/auth/sign-in/begin");
    expect(begin.options.rp_id).toBe("gate.example.com");

    const session = await client.post("/auth/sign-in/finish", {
      body: {
        assertion: {
          credential_id: "AQID",
          authenticator_data: "AQID",
          client_data_json: "AQID",
          signature: "AQID",
        },
      },
      idempotencyKey: "sign-in-1",
    });
    expect(session.person.github_login).toBe("alice");

    const created = await client.post("/enroll/register", {
      body: {
        invite_token: "A".repeat(43),
        challenge_id: "chl_" + "a".repeat(32),
        attestation: {
          credential_id: "AQID",
          client_data_json: "AQID",
          attestation_object: "AQID",
        },
      },
    });
    expect(created.credential.algorithm).toBe("ES256");

    const ended = await client.delete("/session", { idempotencyKey: "sign-out-1" });
    expect(ended).toBeUndefined();

    expect(fetchMock).toHaveBeenCalledTimes(4);
    const calls = fetchMock.mock.calls as unknown as [string, RequestInit][];
    const [beginUrl, beginInit] = calls[0]!;
    expect(beginUrl).toBe("/v1/auth/sign-in/begin");
    expect(beginInit.method).toBe("POST");
    expect(beginInit.credentials).toBe("same-origin");
    expect(beginInit.body).toBeUndefined();
    expect(beginInit.headers).toEqual({ Accept: "application/json" });

    const [, finishInit] = calls[1]!;
    expect(finishInit.credentials).toBe("same-origin");
    expect(finishInit.headers).toEqual({
      Accept: "application/json",
      "Content-Type": "application/json",
      "Idempotency-Key": "sign-in-1",
    });
    expect(JSON.parse(String(finishInit.body))).toMatchObject({
      assertion: { credential_id: "AQID" },
    });

    const [registerUrl, registerInit] = calls[2]!;
    expect(registerUrl).toBe("/v1/enroll/register");
    expect(registerInit.headers).toEqual({
      Accept: "application/json",
      "Content-Type": "application/json",
    });

    const [deleteUrl, deleteInit] = calls[3]!;
    expect(deleteUrl).toBe("/v1/session");
    expect(deleteInit.method).toBe("DELETE");
    expect(deleteInit.credentials).toBe("same-origin");
    expect(deleteInit.headers).toEqual({
      Accept: "application/json",
      "Idempotency-Key": "sign-out-1",
    });
  });

  it("maps a problem+json mutation error and never sends a token by default", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          type: "about:blank",
          title: "Conflict",
          status: 409,
          code: "invalid_state",
          detail: "invite expired",
        }),
        {
          status: 409,
          headers: { "Content-Type": "application/problem+json" },
        },
      ),
    );
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    const err = await client
      .post("/enroll/redeem", { body: { invite_token: "A".repeat(43) } })
      .catch((error: unknown) => error);
    expect(err).toBeInstanceOf(ProblemError);
    expect((err as ProblemError).status).toBe(409);
    expect((err as ProblemError).code).toBe("invalid_state");
    const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(JSON.stringify(init.headers)).not.toContain("Authorization");
    expect(init.credentials).toBe("same-origin");
  });
});
