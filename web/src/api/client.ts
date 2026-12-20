import type { components, paths } from "./schema";

export type Problem = components["schemas"]["Problem"];

export class ProblemError extends Error {
  readonly status: number;
  readonly code: Problem["code"];
  readonly problem: Problem;

  constructor(status: number, problem: Problem) {
    super(problem.detail ?? problem.title);
    this.name = "ProblemError";
    this.status = status;
    this.code = problem.code;
    this.problem = problem;
  }
}

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export interface ClientOptions {
  /** API base, defaulting to `/v1` on the same origin. */
  baseUrl?: string;
  /** Optional bearer token; browser sessions use cookies later. */
  token?: string;
  /** Test seam; defaults to the global fetch. */
  fetch?: typeof fetch;
}

type GetPath = {
  [P in keyof paths]: paths[P] extends { get: unknown } ? P : never;
}[keyof paths];

type OperationOf<P extends GetPath> = paths[P] extends { get: infer Op } ? Op : never;

type ParametersOf<P extends GetPath> = OperationOf<P> extends { parameters: infer Params } ? Params : never;

type PathParams<P extends GetPath> = ParametersOf<P> extends { path: infer Params } ? Params : never;

type QueryParams<P extends GetPath> = ParametersOf<P> extends { query?: infer Params } ? NonNullable<Params> : never;

export type JsonResponse<P extends GetPath> = OperationOf<P> extends {
  responses: { 200: { content: { "application/json": infer Body } } };
}
  ? Body
  : unknown;

export interface GetOptions<P extends GetPath> {
  params?: PathParams<P>;
  query?: { [K in keyof QueryParams<P>]?: QueryParams<P>[K] };
  signal?: AbortSignal;
}

function isProblem(value: unknown): value is Problem {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.type === "string" &&
    typeof candidate.title === "string" &&
    typeof candidate.status === "number" &&
    typeof candidate.code === "string"
  );
}

function fillPath(path: string, params: unknown): string {
  const values =
    typeof params === "object" && params !== null ? (params as Record<string, unknown>) : undefined;
  return path.replace(/\{([A-Za-z0-9_]+)\}/g, (_match, key: string) => {
    const value = values?.[key];
    if (value === undefined || value === null || value === "") {
      throw new Error(`missing path parameter: ${key}`);
    }
    return encodeURIComponent(String(value));
  });
}

function encodeQuery(query: unknown): string {
  if (typeof query !== "object" || query === null) {
    return "";
  }
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(query as Record<string, unknown>)) {
    if (value === undefined || value === null) {
      continue;
    }
    search.set(key, String(value));
  }
  const encoded = search.toString();
  return encoded === "" ? "" : `?${encoded}`;
}

/** A tiny typed fetch client over the generated OpenAPI paths. */
export class ApiClient {
  private readonly baseUrl: string;
  private readonly token?: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? "/v1").replace(/\/+$/, "");
    this.token = options.token;
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
  }

  async get<P extends GetPath>(path: P, options: GetOptions<P> = {}): Promise<JsonResponse<P>> {
    const url = `${this.baseUrl}${fillPath(path, options.params)}${encodeQuery(options.query)}`;
    const headers: Record<string, string> = { Accept: "application/json" };
    if (this.token) {
      headers.Authorization = `Bearer ${this.token}`;
    }

    let response: Response;
    try {
      response = await this.fetchImpl(url, {
        method: "GET",
        headers,
        signal: options.signal,
      });
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") {
        throw error;
      }
      const detail = error instanceof Error ? error.message : String(error);
      throw new ApiError(0, `network request failed: ${detail}`);
    }

    const contentType = (response.headers.get("content-type") ?? "")
      .split(";")[0]!
      .trim()
      .toLowerCase();

    if (contentType === "application/problem+json") {
      let problem: unknown;
      try {
        problem = await response.json();
      } catch {
        throw new ApiError(response.status, "invalid problem+json response");
      }
      if (!isProblem(problem)) {
        throw new ApiError(response.status, "invalid problem+json response");
      }
      throw new ProblemError(response.status, problem);
    }

    if (!response.ok) {
      throw new ApiError(response.status, `unexpected HTTP status ${response.status}`);
    }
    if (contentType !== "application/json") {
      throw new ApiError(response.status, `unexpected content type ${contentType || "(none)"}`);
    }

    try {
      return (await response.json()) as JsonResponse<P>;
    } catch {
      throw new ApiError(response.status, "invalid JSON response");
    }
  }
}
