import type { components, paths } from "./schema";

export type Problem = components["schemas"]["Problem"];
export type Session = components["schemas"]["Session"];
export type Person = components["schemas"]["Person"];
export type PersonSummary = components["schemas"]["PersonSummary"];
export type CredentialSummary = components["schemas"]["CredentialSummary"];
export type KeyList = components["schemas"]["KeyList"];
export type WebAuthnAssertion = components["schemas"]["WebAuthnAssertion"];
export type WebAuthnAttestation = components["schemas"]["WebAuthnAttestation"];
export type WebAuthnRequestOptions = components["schemas"]["WebAuthnRequestOptions"];
export type WebAuthnCreationOptions = components["schemas"]["WebAuthnCreationOptions"];
export type SignInBeginResponse = components["schemas"]["SignInBeginResponse"];
export type EnrollGitHubStartResponse = components["schemas"]["EnrollGitHubStartResponse"];
export type EnrollGitHubFinishResponse = components["schemas"]["EnrollGitHubFinishResponse"];
export type EnrollRedeemResponse = components["schemas"]["EnrollRedeemResponse"];
export type EnrollRegisterResponse = components["schemas"]["EnrollRegisterResponse"];
export type AddKeyBeginResponse = components["schemas"]["AddKeyBeginResponse"];
export type AddKeyConfirmation = components["schemas"]["AddKeyConfirmation"];
export type AddKeyConfirmResponse = components["schemas"]["AddKeyConfirmResponse"];
export type EnrollmentInvite = components["schemas"]["EnrollmentInvite"];
export type SetupStatus = components["schemas"]["SetupStatus"];
export type EnrollInviteInspection = components["schemas"]["EnrollInviteInspection"];
export type DoctorReport = components["schemas"]["DoctorReport"];
export type DoctorFinding = components["schemas"]["DoctorFinding"];
export type PRList = components["schemas"]["PRList"];
export type PRSummary = components["schemas"]["PRSummary"];
export type VerdictSummary = components["schemas"]["VerdictSummary"];
export type PRDetail = components["schemas"]["PRDetail"];
export type PRContent = components["schemas"]["PRContent"];
export type PRContentDiff = components["schemas"]["PRContentDiff"];
export type PRContentRun = components["schemas"]["PRContentRun"];
export type PRContentFinding = components["schemas"]["PRContentFinding"];
export type Decision = components["schemas"]["Decision"];
export type DecisionSummary = components["schemas"]["DecisionSummary"];
export type DecisionVerdict = components["schemas"]["DecisionVerdict"];
export type DecisionRun = components["schemas"]["DecisionRun"];
export type Reason = components["schemas"]["Reason"];
export type ReleaseRequest = components["schemas"]["ReleaseRequest"];
export type DenyAction = components["schemas"]["DenyAction"];
export type DenyBeginResponse = components["schemas"]["DenyBeginResponse"];
export type RejectBeginResponse = components["schemas"]["RejectBeginResponse"];
export type DenyFinishResponse = components["schemas"]["DenyFinishResponse"];
export type DenyView = components["schemas"]["DenyView"];
export type OverruledDeny = components["schemas"]["OverruledDeny"];
export type ReleaseAction = components["schemas"]["ReleaseAction"];
export type Proposal = components["schemas"]["Proposal"];
export type ProposalSummary = components["schemas"]["ProposalSummary"];
export type ProposalAction = components["schemas"]["ProposalAction"];
export type ProposalEffect = components["schemas"]["ProposalEffect"];
export type PolicyEffect = components["schemas"]["PolicyEffect"];
export type PolicyDiffChange = components["schemas"]["PolicyDiffChange"];
export type PolicyDiffOmitted = components["schemas"]["PolicyDiffOmitted"];
export type ProposalPolicyDiff = components["schemas"]["ProposalPolicyDiff"];
export type ProposalPolicy = components["schemas"]["ProposalPolicy"];
export type Approval = components["schemas"]["Approval"];
export type QuorumState = components["schemas"]["QuorumState"];
export type PolicyView = components["schemas"]["PolicyView"];
export type PolicyDocument = components["schemas"]["PolicyDocument"];
export type PolicyCheck = components["schemas"]["PolicyCheck"];
export type PolicyRuleCheck = components["schemas"]["PolicyRuleCheck"];
export type PolicyLLMCheck = components["schemas"]["PolicyLLMCheck"];
export type PolicyModelEndpoint = components["schemas"]["PolicyModelEndpoint"];
export type PolicyThresholds = components["schemas"]["PolicyThresholds"];
export type PolicyReleaseRule = components["schemas"]["PolicyReleaseRule"];
export type PolicyGovernance = components["schemas"]["PolicyGovernance"];
export type EventRecord = components["schemas"]["EventRecord"];
export type EventsPage = components["schemas"]["EventsPage"];
export type ExplainHold = components["schemas"]["ExplainHold"];
export type ExplainHoldViewer = components["schemas"]["ExplainHoldViewer"];
export type PersonList = components["schemas"]["PersonList"];
export type PersonEntry = components["schemas"]["PersonEntry"];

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
  /** Optional bearer token; browser sessions use the HttpOnly cookie. */
  token?: string;
  /** Test seam; defaults to the global fetch. */
  fetch?: typeof fetch;
  /** Gives up on a request without a full answer after this long; default never. */
  timeoutMs?: number;
}

type Methods = "get" | "post" | "delete";

type PathsWith<M extends Methods> = {
  [P in keyof paths]: paths[P] extends { [K in M]: unknown } ? P : never;
}[keyof paths];

type OperationOf<M extends Methods, P extends PathsWith<M>> =
  M extends "get"
    ? paths[P] extends { get: infer Op }
      ? Op
      : never
    : M extends "post"
      ? paths[P] extends { post: infer Op }
        ? Op
        : never
      : M extends "delete"
        ? paths[P] extends { delete: infer Op }
          ? Op
          : never
        : never;

type ParametersOf<M extends Methods, P extends PathsWith<M>> =
  OperationOf<M, P> extends { parameters: infer Params } ? Params : never;

type PathParams<M extends Methods, P extends PathsWith<M>> =
  ParametersOf<M, P> extends { path: infer Params } ? Params : never;

type QueryParams<M extends Methods, P extends PathsWith<M>> =
  ParametersOf<M, P> extends { query?: infer Params } ? NonNullable<Params> : never;

type HasRequestBody<M extends Methods, P extends PathsWith<M>> =
  OperationOf<M, P> extends { requestBody: { content: { "application/json": unknown } } }
    ? true
    : false;

type RequestBodyOf<M extends Methods, P extends PathsWith<M>> =
  OperationOf<M, P> extends { requestBody: { content: { "application/json": infer Body } } }
    ? Body
    : never;

type HasIdempotencyKey<M extends Methods, P extends PathsWith<M>> =
  ParametersOf<M, P> extends { header?: { "Idempotency-Key"?: string } } ? true : false;

/** The JSON body of an operation's 200/201 response, or void for 204. */
export type JsonResponse<M extends Methods, P extends PathsWith<M>> = OperationOf<M, P> extends {
  responses: { 200: { content: { "application/json": infer Body } } };
}
  ? Body
  : OperationOf<M, P> extends {
        responses: { 201: { content: { "application/json": infer Body } } };
      }
    ? Body
    : OperationOf<M, P> extends { responses: { 204: unknown } }
      ? void
      : unknown;

type PathOption<M extends Methods, P extends PathsWith<M>> =
  [NonNullable<PathParams<M, P>>] extends [never]
    ? {}
    : { params: NonNullable<PathParams<M, P>> };

type QueryOption<M extends Methods, P extends PathsWith<M>> =
  [NonNullable<QueryParams<M, P>>] extends [never]
    ? {}
    : { query?: { [K in keyof QueryParams<M, P>]?: QueryParams<M, P>[K] } };

type BodyOption<M extends Methods, P extends PathsWith<M>> =
  HasRequestBody<M, P> extends true
    ? { body: RequestBodyOf<M, P> }
    : { body?: undefined };

type IdempotencyOption<M extends Methods, P extends PathsWith<M>> =
  HasIdempotencyKey<M, P> extends true ? { idempotencyKey?: string } : {};

export type RequestOptions<M extends Methods, P extends PathsWith<M>> = PathOption<M, P> &
  QueryOption<M, P> &
  BodyOption<M, P> &
  IdempotencyOption<M, P> & { signal?: AbortSignal };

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

interface InternalRequestOptions {
  params?: unknown;
  query?: unknown;
  body?: unknown;
  idempotencyKey?: string;
  signal?: AbortSignal;
}

/** A tiny typed fetch client over the generated OpenAPI paths. */
export class ApiClient {
  private readonly baseUrl: string;
  private readonly token?: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs?: number;

  constructor(options: ClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? "/v1").replace(/\/+$/, "");
    this.token = options.token;
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.timeoutMs = options.timeoutMs;
  }

  /** The same client, giving up on any request that takes longer. */
  withTimeout(timeoutMs: number): ApiClient {
    return new ApiClient({
      baseUrl: this.baseUrl,
      token: this.token,
      fetch: this.fetchImpl,
      timeoutMs,
    });
  }

  get<P extends PathsWith<"get">>(
    path: P,
    options?: RequestOptions<"get", P>,
  ): Promise<JsonResponse<"get", P>> {
    return this.request("get", path, options);
  }

  post<P extends PathsWith<"post">>(
    path: P,
    ...args: HasRequestBody<"post", P> extends true
      ? [options: RequestOptions<"post", P>]
      : [options?: RequestOptions<"post", P>]
  ): Promise<JsonResponse<"post", P>> {
    return this.request("post", path, args[0]);
  }

  delete<P extends PathsWith<"delete">>(
    path: P,
    options?: RequestOptions<"delete", P>,
  ): Promise<JsonResponse<"delete", P>> {
    return this.request("delete", path, options);
  }

  /** Same-origin SSE URL that resumes after the given event seq. */
  eventsUrl(after: number): string {
    const cursor = Number.isFinite(after) && after > 0 ? Math.floor(after) : 0;
    return `${this.baseUrl}/events?after=${cursor}`;
  }

  private async request<M extends Methods, P extends PathsWith<M>>(
    method: M,
    path: P,
    options?: RequestOptions<M, P>,
  ): Promise<JsonResponse<M, P>> {
    if (this.timeoutMs === undefined || options?.signal) {
      return this.send(method, path, options);
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      return await this.send(method, path, { ...options, signal: controller.signal } as RequestOptions<M, P>);
    } finally {
      clearTimeout(timer);
    }
  }

  private async send<M extends Methods, P extends PathsWith<M>>(
    method: M,
    path: P,
    options?: RequestOptions<M, P>,
  ): Promise<JsonResponse<M, P>> {
    const opts = (options ?? {}) as InternalRequestOptions;
    const url = `${this.baseUrl}${fillPath(path, opts.params)}${encodeQuery(opts.query)}`;
    const headers: Record<string, string> = { Accept: "application/json" };
    if (this.token) {
      headers.Authorization = `Bearer ${this.token}`;
    }
    const init: RequestInit = {
      method: method.toUpperCase(),
      headers,
      credentials: "same-origin",
      signal: opts.signal,
    };
    if (opts.idempotencyKey !== undefined) {
      headers["Idempotency-Key"] = opts.idempotencyKey;
    }
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }

    let response: Response;
    try {
      response = await this.fetchImpl(url, init);
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError") {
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
    if (response.status === 204) {
      return undefined as JsonResponse<M, P>;
    }
    if (contentType !== "application/json") {
      throw new ApiError(response.status, `unexpected content type ${contentType || "(none)"}`);
    }

    try {
      return (await response.json()) as JsonResponse<M, P>;
    } catch {
      throw new ApiError(response.status, "invalid JSON response");
    }
  }
}
