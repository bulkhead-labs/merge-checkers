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
