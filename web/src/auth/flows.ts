import {
  ApiClient,
  ApiError,
  ProblemError,
  type AddKeyBeginResponse,
  type AddKeyConfirmation,
  type AddKeyConfirmResponse,
  type CredentialSummary,
  type DenyBeginResponse,
  type DenyFinishResponse,
  type DoctorReport,
  type EnrollGitHubFinishResponse,
  type EnrollInviteInspection,
  type EnrollRedeemResponse,
  type EnrollRegisterResponse,
  type EnrollmentInvite,
  type EventRecord,
  type ExplainHold,
  type PersonEntry,
  type PolicyDocument,
  type PolicyView,
  type PRContent,
  type PRDetail,
  type PRSummary,
  type Proposal,
  type ProposalPolicy,
  type ProposalSummary,
  type RejectBeginResponse,
  type ReleaseRequest,
  type Session,
  type WebAuthnAssertion,
} from "../api/client";
import { decodeBase64Url, isValidInviteToken, normalizeSetupCode } from "../lib/base64url";
import { proposalPath, releaseRequestPath, resolveApproveUrl } from "../routes";
import type { Attempt } from "./attempt";
import { WebAuthnError, type WebAuthnClient } from "./webauthn";

export const SESSION_CREDENTIAL_KEY = "mc.sessionCredentialId";
export const ENROLL_TOKEN_KEY = "mc.enrollInviteToken";
export const ENROLL_GITHUB_DONE_KEY = "mc.enrollGitHubDone";

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export function defaultStorage(): StorageLike | null {
  try {
    if (typeof sessionStorage !== "undefined") {
      return sessionStorage;
    }
  } catch {
    // Storage can be unavailable in private/embedded contexts.
  }
  return null;
}

function readStorage(storage: StorageLike | null): string | null {
  try {
    return storage?.getItem(ENROLL_TOKEN_KEY) ?? null;
  } catch {
    return null;
  }
}

export function storeInviteToken(token: string, storage: StorageLike | null = defaultStorage()): void {
  try {
    storage?.setItem(ENROLL_TOKEN_KEY, token);
  } catch {
    // Keeping the token in memory is still enough for the current tab.
  }
}

export function loadStoredInviteToken(storage: StorageLike | null = defaultStorage()): string | null {
  const value = readStorage(storage);
  if (!value) {
    return null;
  }
  if (isValidInviteToken(value)) {
    return value;
  }
  return normalizeSetupCode(value);
}

/** Reads only the first-admin setup code from a `#code=` fragment. */
export function parseSetupCodeFromHash(hash: string): string | null {
  const prefix = "#code=";
  if (!hash.startsWith(prefix)) {
    return null;
  }
  return normalizeSetupCode(hash.slice(prefix.length));
}

export type EnrollmentFragment =
  | { kind: "none" }
  | { kind: "setup-code"; code: string }
  | { kind: "invite-token"; token: string }
  | { kind: "invalid" };

/**
 * Classifies an enrollment fragment for N5: any `#code=` or `#token=` value,
 * valid or not, must be stripped from the address bar.
 */
export function classifyEnrollmentFragment(hash: string): EnrollmentFragment {
  if (!hash.startsWith("#code=") && !hash.startsWith("#token=")) {
    return { kind: "none" };
  }
  if (hash.startsWith("#code=")) {
    const code = parseSetupCodeFromHash(hash);
    if (code) {
      return { kind: "setup-code", code };
    }
  } else {
    const token = parseInviteTokenFromHash(hash);
    if (token) {
      return { kind: "invite-token", token };
    }
  }
  return { kind: "invalid" };
}

export function clearInviteToken(storage: StorageLike | null = defaultStorage()): void {
  try {
    storage?.removeItem(ENROLL_TOKEN_KEY);
  } catch {
    // Ignore storage failures.
  }
}

/**
 * Drops one invite the server refused or that has been used, with its
 * GitHub-done marker. Another invite in the same slot may still be valid, so it
 * is left alone.
 */
export function forgetInviteToken(
  token: string | null,
  storage: StorageLike | null = defaultStorage(),
): void {
  if (token !== null && loadStoredInviteToken(storage) === token) {
    clearEnrollmentState(storage);
  }
}

/** Non-secret marker: GitHub linking finished for the stored setup code. */
export function storeGitHubDone(storage: StorageLike | null = defaultStorage()): void {
  try {
    storage?.setItem(ENROLL_GITHUB_DONE_KEY, "1");
  } catch {
    // Keeping the marker in memory is not required for the current tab.
  }
}

export function loadGitHubDone(storage: StorageLike | null = defaultStorage()): boolean {
  try {
    return storage?.getItem(ENROLL_GITHUB_DONE_KEY) === "1";
  } catch {
    return false;
  }
}

export function clearGitHubDone(storage: StorageLike | null = defaultStorage()): void {
  try {
    storage?.removeItem(ENROLL_GITHUB_DONE_KEY);
  } catch {
    // Ignore storage failures.
  }
}

export function clearEnrollmentState(storage: StorageLike | null = defaultStorage()): void {
  clearInviteToken(storage);
  clearGitHubDone(storage);
}

/** True when the stored token is a 20-character first-admin setup code. */
export function isSetupCodeInvite(token: string): boolean {
  return normalizeSetupCode(token) !== null;
}

/** Current URL fragment, read through one helper for tests and the N5 strip. */
export function currentEnrollmentHash(): string {
  return typeof window !== "undefined" ? window.location.hash : "";
}

/** Subscribes to fragment changes so a late `#code=` is stripped too. */
export function watchEnrollmentHash(onChange: (hash: string) => void): () => void {
  if (typeof window === "undefined") {
    return () => undefined;
  }
  const handler = () => onChange(currentEnrollmentHash());
  window.addEventListener("hashchange", handler);
  return () => window.removeEventListener("hashchange", handler);
}

/**
 * Reads only public setup status. A failed call or an answer without a real
 * boolean is null, meaning unknown: never treat it as false (gate claimed).
 */
export async function loadSetupStatus(client: ApiClient): Promise<boolean | null> {
  try {
    const status = await client.get("/setup");
    return typeof status?.setup_required === "boolean" ? status.setup_required : null;
  } catch {
    return null;
  }
}

/** Inspects an invite or setup code without consuming it or leaking its material. */
export async function inspectEnrollInviteFlow(
  inviteToken: string,
  deps: { client: ApiClient },
): Promise<EnrollInviteInspection> {
  try {
    return await deps.client.post("/enroll/inspect", {
      body: { invite_token: inviteToken },
    });
  } catch (error) {
    const flowErr = toFlowError(error, "Could not check this code.", inviteToken);
    throw new FlowError(redactInviteMaterial(flowErr.message), flowErr.status, flowErr.code);
  }
}

/** Runs the org/repo doctor report for a repository (or the org only). */
export async function runDoctorFlow(client: ApiClient, repo?: string): Promise<DoctorReport> {
  try {
    return await client.get("/doctor", repo ? { query: { repo } } : undefined);
  } catch (error) {
    throw toFlowError(error, "Could not check the repository.");
  }
}

export function rememberCredentialId(
  credentialId: string,
  storage: StorageLike | null = defaultStorage(),
): void {
  try {
    storage?.setItem(SESSION_CREDENTIAL_KEY, credentialId);
  } catch {
    // Ignore storage failures.
  }
}

export function rememberedCredentialId(
  storage: StorageLike | null = defaultStorage(),
): string | undefined {
  try {
    const value = storage?.getItem(SESSION_CREDENTIAL_KEY);
    if (!value || !/^[A-Za-z0-9_-]{1,1365}$/.test(value)) {
      return undefined;
    }
    return value;
  } catch {
    return undefined;
  }
}

export function forgetCredentialId(storage: StorageLike | null = defaultStorage()): void {
  try {
    storage?.removeItem(SESSION_CREDENTIAL_KEY);
  } catch {
    // Ignore storage failures.
  }
}

export class FlowError extends Error {
  readonly status?: number;
  readonly code?: string;

  constructor(message: string, status?: number, code?: string) {
    super(message);
    this.name = "FlowError";
    this.status = status;
    this.code = code;
  }
}

export function redact(text: string, secret?: string | null): string {
  if (!secret) {
    return text;
  }
  return text.split(secret).join("[redacted]");
}

function baseMessage(error: unknown): { message: string; status?: number; code?: string } {
  if (error instanceof ProblemError) {
    return {
      message: error.problem.detail ?? error.problem.title,
      status: error.status,
      code: error.code,
    };
  }
  if (error instanceof WebAuthnError) {
    return { message: error.message, code: `webauthn_${error.code}` };
  }
  if (error instanceof ApiError || error instanceof FlowError) {
    return { message: error.message, status: "status" in error ? error.status : undefined };
  }
  if (error instanceof Error) {
    return { message: error.message };
  }
  return { message: String(error) };
}

export function toFlowError(
  error: unknown,
  fallback: string,
  secret?: string | null,
): FlowError {
  if (error instanceof FlowError) {
    return new FlowError(redact(error.message, secret), error.status, error.code);
  }
  const { message, status, code } = baseMessage(error);
  return new FlowError(redact(message || fallback, secret), status, code);
}

export function errorMessage(error: unknown, secret?: string | null): string {
  return redact(baseMessage(error).message, secret);
}

export type SigningFailureKind =
  | "unauthorized"
  | "cancelled"
  | "key_error"
  | "refused"
  | "conflict"
  | "invalid_state"
  | "unconfirmed"
  | "error";

export interface SigningFailure {
  kind: SigningFailureKind;
  message: string;
  status?: number;
}

/** Said when the result isn't known. It holds until a read of the record succeeds. */
export const SIGNATURE_UNCONFIRMED = "We couldn't confirm that your signature arrived.";

/** Added to a failure message once the reload that follows it has settled. */
export const LATEST_STATE_SHOWN = "The latest state is shown.";
export const LATEST_STATE_NOT_LOADED =
  "We couldn't load the latest state. Use Refresh before you try again.";

/** "changed": the reload worked but signs something else, which the page says itself. */
export type ReloadResult = "shown" | "changed" | "failed";

/** No result means the failure needed no reload. */
export function withReloadResult(message: string, reloaded?: ReloadResult): string {
  if (!reloaded || reloaded === "changed") {
    return message;
  }
  return `${message} ${reloaded === "shown" ? LATEST_STATE_SHOWN : LATEST_STATE_NOT_LOADED}`;
}

/**
 * Shared failure copy for a signing attempt. Cancelled/timed-out key prompts
 * say nothing was signed; a network failure, a 5xx or an unreadable answer
 * after the prompt says the signature could not be confirmed and never claims
 * nothing was signed. It
 * says nothing about the state on screen: callers add withReloadResult.
 */
export function signingFailure(error: unknown): SigningFailure {
  const flow = toFlowError(error, "Signing failed. Try again.");
  const status = flow.status;
  const code = flow.code;
  if (status === 401) {
    return { kind: "unauthorized", message: flow.message, status };
  }
  if (code === "webauthn_cancelled") {
    return {
      kind: "cancelled",
      message:
        "Nothing was signed. The key prompt was cancelled or timed out. Try again when you're ready.",
      status,
    };
  }
  if (code?.startsWith("webauthn_")) {
    return { kind: "key_error", message: `Nothing was signed. ${flow.message}`, status };
  }
  if (status === 403) {
    return { kind: "refused", message: flow.message, status };
  }
  if (status === 409) {
    return {
      kind: code === "conflict" ? "conflict" : "invalid_state",
      message: flow.message,
      status,
    };
  }
  // Below 400 the gate said yes, but its answer was cut off or unreadable.
  if (status === undefined || status < 400 || status >= 500) {
    return {
      kind: "unconfirmed",
      message: SIGNATURE_UNCONFIRMED,
      status,
    };
  }
  return { kind: "error", message: flow.message, status };
}

export interface FlowDeps {
  client: ApiClient;
  webauthn: WebAuthnClient;
  storage?: StorageLike | null;
}

export async function loadSession(client: ApiClient): Promise<Session | null> {
  try {
    return await client.get("/session");
  } catch (error) {
    if (error instanceof ProblemError && error.status === 401) {
      return null;
    }
    throw error;
  }
}

export async function signInWithPasskey(deps: FlowDeps): Promise<Session> {
  try {
    const begin = await deps.client.post("/auth/sign-in/begin");
    const assertion = await deps.webauthn.signIn(begin.options);
    const session = await deps.client.post("/auth/sign-in/finish", { body: { assertion } });
    rememberCredentialId(assertion.credential_id, deps.storage ?? defaultStorage());
    return session;
  } catch (error) {
    throw toFlowError(error, "Sign-in failed. Try again.");
  }
}

export async function signOut(deps: FlowDeps): Promise<void> {
  const storage = deps.storage ?? defaultStorage();
  try {
    await deps.client.delete("/session");
  } catch (error) {
    if (error instanceof ProblemError && error.status === 401) {
      // The server already has no session; clear the local hint too.
      forgetCredentialId(storage);
      return;
    }
    // Keep the remembered credential hint so the user can retry sign-out.
    throw toFlowError(error, "Sign-out failed. Try again.");
  }
  forgetCredentialId(storage);
}

export async function freshAssertionForDigest(
  digest: string,
  deps: FlowDeps & { signal?: AbortSignal },
  rpId?: string,
): Promise<WebAuthnAssertion> {
  const resolvedRpId =
    rpId ?? (typeof window !== "undefined" ? window.location.hostname : "");
  if (!resolvedRpId) {
    throw new FlowError("Passkeys need a gate hostname.");
  }
  try {
    return await deps.webauthn.freshAssertion({
      digest,
      rpId: resolvedRpId,
      credentialId: rememberedCredentialId(deps.storage ?? defaultStorage()),
      ...(deps.signal ? { signal: deps.signal } : {}),
    });
  } catch (error) {
    throw toFlowError(error, "Passkey approval was cancelled or refused.");
  }
}

/** Reads only `#token=<43 base64url chars>` from an enrollment URL fragment. */
export function parseInviteTokenFromHash(hash: string): string | null {
  const prefix = "#token=";
  if (!hash.startsWith(prefix)) {
    return null;
  }
  const token = hash.slice(prefix.length);
  return isValidInviteToken(token) ? token : null;
}

export function parseGitHubCallback(search: string): { code: string; state: string } | null {
  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const code = params.get("code");
  const state = params.get("state");
  if (!code || !state) {
    return null;
  }
  return { code, state };
}

export function httpAuthorizeUrl(raw: string): string | null {
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return null;
    }
    return url.toString();
  } catch {
    return null;
  }
}

/** GitHub came back, but this tab no longer holds the setup code or invite. */
export const ENROLL_LOST_MESSAGE =
  "GitHub sign-in came back, but this browser no longer has your setup code or invite. That doesn't mean it has expired. Open the same link again to continue. If this keeps happening, let this site keep cookies and site data, or try another browser.";
export const ENROLL_STORAGE_BLOCKED_MESSAGE =
  "This browser isn't letting this site save data, so GitHub sign-in can't finish. Allow cookies and site data for this site, then open your link again.";

export function wrongOriginMessage(pageOrigin: string, gateOrigin: string): string {
  return `This page is open at ${pageOrigin}, but this gate signs in at ${gateOrigin}. Open your link again with ${gateOrigin} at the start.`;
}

/** FlowError codes for a browser that could not finish the GitHub redirect. */
export const ENROLL_WRONG_ORIGIN_CODE = "enroll_wrong_origin";
export const ENROLL_STORAGE_BLOCKED_CODE = "enroll_storage_blocked";

/** True when leaving for GitHub was stopped here, before any answer from GitHub. */
export function isGitHubStartBlocked(error: FlowError): boolean {
  return error.code === ENROLL_WRONG_ORIGIN_CODE || error.code === ENROLL_STORAGE_BLOCKED_CODE;
}

/** Origin GitHub will return to, or null when the authorize URL names none. */
function callbackOrigin(authorizeUrl: string): string | null {
  const redirect = new URL(authorizeUrl).searchParams.get("redirect_uri");
  const url = redirect ? httpAuthorizeUrl(redirect) : null;
  return url ? new URL(url).origin : null;
}

function currentOrigin(): string | null {
  return typeof window !== "undefined" ? (window.location?.origin ?? null) : null;
}

/**
 * Leaves for GitHub only when this tab can finish on return: GitHub comes back
 * to this same origin, and the invite really is in storage. Both checks only
 * guide the person; the server still decides everything. If another link was
 * opened meanwhile, it neither stores this invite over that one nor leaves.
 */
export async function startGitHubLink(
  inviteToken: string,
  deps: FlowDeps & {
    navigate: (url: string) => void;
    pageOrigin?: string | null;
    attempt?: Attempt;
  },
): Promise<void> {
  try {
    const resp = await deps.client.post("/enroll/github/start", {
      body: { invite_token: inviteToken },
      signal: deps.attempt?.signal,
    });
    if (deps.attempt && !deps.attempt.isCurrent()) {
      return;
    }
    const url = httpAuthorizeUrl(resp.authorize_url);
    if (!url) {
      throw new FlowError("The GitHub authorization URL was not valid.");
    }
    const pageOrigin = deps.pageOrigin === undefined ? currentOrigin() : deps.pageOrigin;
    const gateOrigin = callbackOrigin(url);
    if (pageOrigin && gateOrigin && pageOrigin !== gateOrigin) {
      throw new FlowError(
        wrongOriginMessage(pageOrigin, gateOrigin),
        undefined,
        ENROLL_WRONG_ORIGIN_CODE,
      );
    }
    const storage = deps.storage ?? defaultStorage();
    storeInviteToken(inviteToken, storage);
    if (readStorage(storage) !== inviteToken) {
      throw new FlowError(
        ENROLL_STORAGE_BLOCKED_MESSAGE,
        undefined,
        ENROLL_STORAGE_BLOCKED_CODE,
      );
    }
    deps.navigate(url);
  } catch (error) {
    throw toFlowError(error, "Could not start GitHub linking.", inviteToken);
  }
}

export async function finishGitHubLink(
  inviteToken: string,
  code: string,
  state: string,
  deps: FlowDeps & { attempt?: Attempt },
): Promise<EnrollGitHubFinishResponse> {
  try {
    return await deps.client.post("/enroll/github/finish", {
      body: { invite_token: inviteToken, code, state },
      signal: deps.attempt?.signal,
    });
  } catch (error) {
    throw toFlowError(error, "GitHub linking did not complete.", inviteToken);
  }
}

export async function redeemEnrollInvite(
  inviteToken: string,
  deps: FlowDeps,
): Promise<EnrollRedeemResponse> {
  try {
    return await deps.client.post("/enroll/redeem", {
      body: { invite_token: inviteToken },
    });
  } catch (error) {
    throw toFlowError(error, "Could not open the enrollment invite.", inviteToken);
  }
}

export async function registerWithPasskey(
  inviteToken: string,
  redeem: EnrollRedeemResponse,
  deps: FlowDeps,
): Promise<EnrollRegisterResponse> {
  try {
    // Called directly from the click handler so user activation is preserved
    // for navigator.credentials.create.
    const attestation = await deps.webauthn.createEnrollment(redeem.options);
    return await deps.client.post("/enroll/register", {
      body: {
        invite_token: inviteToken,
        challenge_id: redeem.challenge_id,
        attestation,
      },
    });
  } catch (error) {
    throw toFlowError(error, "Could not create the key.", inviteToken);
  }
}

export interface PRsPageResult {
  items: PRSummary[];
  nextCursor: string | null;
}

/** Loads one page of PRs with a decision, newest first, without status filters. */
export async function loadPRsPage(client: ApiClient, cursor?: string): Promise<PRsPageResult> {
  try {
    const page = await client.get("/prs", cursor ? { query: { cursor } } : undefined);
    return { items: page.items, nextCursor: page.next_cursor ?? null };
  } catch (error) {
    throw toFlowError(error, "Could not load pull requests.");
  }
}

/** Reads the current event log head seq with after=0&limit=1. */
export async function loadEventHead(client: ApiClient): Promise<number> {
  try {
    const page = await client.get("/events", { query: { after: 0, limit: 1 } });
    return typeof page.head === "number" && Number.isFinite(page.head) && page.head >= 0
      ? page.head
      : 0;
  } catch (error) {
    throw toFlowError(error, "Could not read the event log.");
  }
}

/** Plain error copy for a failed gate load, with the unhealthy/offline states. */
export function gateErrorMessage(error: unknown): string {
  const flow = toFlowError(error, "The gate had an error.");
  if (flow.code === "chain_invalid") {
    return "The gate's event log failed its check. Don't release anything until an admin has looked at it.";
  }
  if (flow.status === undefined || flow.status === 0) {
    return "Can't reach the gate.";
  }
  if (flow.status >= 500) {
    return "The gate had an error.";
  }
  return errorMessage(error);
}

export interface EventsPageResult {
  events: EventRecord[];
  nextAfter: number;
  head: number;
  more: boolean;
}

/** Loads one verified JSON page of the event log after the given cursor. */
export async function loadEventsPage(
  client: ApiClient,
  after: number,
  limit: number,
): Promise<EventsPageResult> {
  try {
    const page = await client.get("/events", { query: { after, limit } });
    return {
      events: Array.isArray(page.events) ? page.events : [],
      nextAfter: page.next_after,
      head: page.head,
      more: page.more,
    };
  } catch (error) {
    throw toFlowError(error, "Could not load the event log.");
  }
}

export interface HoldsPageResult {
  items: PRSummary[];
  nextCursor: string | null;
}

/** Loads one page of pull requests that need a decision, newest first. */
export async function loadHoldsPage(
  client: ApiClient,
  cursor?: string,
  limit?: number,
): Promise<HoldsPageResult> {
  try {
    const query: { status: "needs_release"; cursor?: string; limit?: number } = {
      status: "needs_release",
    };
    if (cursor) {
      query.cursor = cursor;
    }
    if (limit !== undefined) {
      query.limit = limit;
    }
    const page = await client.get("/prs", { query });
    return { items: page.items, nextCursor: page.next_cursor ?? null };
  } catch (error) {
    throw toFlowError(error, "Could not load pull requests that need a decision.");
  }
}

/** Reloads the pages a list already showed (up to 4) for a quiet live refresh. */
export async function loadHoldsPages(
  client: ApiClient,
  pages: number,
): Promise<HoldsPageResult> {
  let items: PRSummary[] = [];
  let cursor: string | undefined;
  let nextCursor: string | null = null;
  const count = Math.max(1, Math.min(pages, 4));
  for (let i = 0; i < count; i++) {
    const page = await loadHoldsPage(client, cursor);
    items = items.concat(page.items);
    nextCursor = page.nextCursor;
    if (!nextCursor) {
      break;
    }
    cursor = nextCursor;
  }
  return { items, nextCursor };
}

/** Same as loadHoldsPages for the full /prs list. */
export async function loadPRsPages(client: ApiClient, pages: number): Promise<PRsPageResult> {
  let items: PRSummary[] = [];
  let cursor: string | undefined;
  let nextCursor: string | null = null;
  const count = Math.max(1, Math.min(pages, 4));
  for (let i = 0; i < count; i++) {
    const page = await loadPRsPage(client, cursor);
    items = items.concat(page.items);
    nextCursor = page.nextCursor;
    if (!nextCursor) {
      break;
    }
    cursor = nextCursor;
  }
  return { items, nextCursor };
}

/** Loads the current verified policy; a 404 means the org has no policy yet. */
export async function loadPolicy(client: ApiClient): Promise<PolicyView | null> {
  try {
    return await client.get("/policy");
  } catch (error) {
    if (error instanceof ProblemError && error.status === 404) {
      return null;
    }
    throw toFlowError(error, "Could not load the current policy.");
  }
}

/**
 * Creates a policy.change proposal carrying exactly the new policy document.
 * Nothing is applied here: the proposal still needs admin-quorum approval with
 * fresh assertions and its delay. The session cookie and same-origin
 * credentials are used by the typed client; no idempotency key is sent (the
 * existing flows do not use one and an open duplicate is returned as 200).
 */
export async function submitPolicyChangeFlow(
  policy: PolicyDocument,
  deps: { client: ApiClient },
): Promise<Proposal> {
  try {
    return await deps.client.post("/proposals", {
      body: { action: { type: "policy.change", policy } },
    });
  } catch (error) {
    throw toFlowError(error, "Could not submit the policy change proposal.");
  }
}

/** Resolves a proposal's approve_url to a same-origin known path (/proposals/{id} fallback). */
export function policyChangeStartPath(proposal: Proposal): string {
  return proposalStartPath(proposal);
}

export interface PolicyProposalsPageResult {
  items: ProposalSummary[];
  nextCursor: string | null;
}

export type ProposalStatusFilter =
  | "pending"
  | "approved"
  | "applied"
  | "expired"
  | "superseded"
  | "rejected";

/** Loads one page of proposals, newest first, optionally filtered by status. */
export async function loadPolicyProposals(
  client: ApiClient,
  cursor?: string,
  options: { status?: ProposalStatusFilter; limit?: number } = {},
): Promise<PolicyProposalsPageResult> {
  try {
    const query: { cursor?: string; status?: ProposalStatusFilter; limit?: number } = {};
    if (cursor) {
      query.cursor = cursor;
    }
    if (options.status) {
      query.status = options.status;
    }
    if (options.limit !== undefined) {
      query.limit = options.limit;
    }
    const page = await client.get("/proposals", Object.keys(query).length > 0 ? { query } : undefined);
    return { items: page.items, nextCursor: page.next_cursor ?? null };
  } catch (error) {
    throw toFlowError(error, "Could not load policy proposals.");
  }
}

/** Loads the derived hold explanation and viewer hint for a pull request. */
export async function loadExplain(
  client: ApiClient,
  params: { owner: string; repo: string; number: number },
): Promise<ExplainHold> {
  try {
    return await client.get("/prs/{owner}/{repo}/{number}/explain", {
      params: { owner: params.owner, repo: params.repo, number: params.number },
    });
  } catch (error) {
    throw toFlowError(error, "Could not explain this pull request.");
  }
}

/** Loads everyone on this gate with their link and invite state. */
export async function loadPeople(client: ApiClient): Promise<PersonEntry[]> {
  try {
    return (await client.get("/people")).items;
  } catch (error) {
    throw toFlowError(error, "Could not load people.");
  }
}

/** Loads every enrolled key of the org, revoked ones included. */
export async function loadKeys(client: ApiClient): Promise<CredentialSummary[]> {
  try {
    return (await client.get("/keys")).items;
  } catch (error) {
    throw toFlowError(error, "Could not load keys.");
  }
}

/** Starts a person.add change; nobody is added until admins sign it. */
export async function createPersonAddProposalFlow(
  person: { githubLogin: string; role: "member" | "admin" },
  deps: { client: ApiClient },
): Promise<Proposal> {
  try {
    return await deps.client.post("/proposals", {
      body: {
        action: { type: "person.add", github_login: person.githubLogin, roles: [person.role] },
      },
    });
  } catch (error) {
    throw toFlowError(error, "Could not start adding this person.");
  }
}

/** Starts a key.enroll change, which admins sign before a new invite link exists. */
export async function createKeyEnrollProposalFlow(
  personId: string,
  deps: { client: ApiClient },
): Promise<Proposal> {
  try {
    return await deps.client.post("/proposals", {
      body: { action: { type: "key.enroll", person_id: personId } },
    });
  } catch (error) {
    throw toFlowError(error, "Could not start a new invite link.");
  }
}

/**
 * Starts adding a key to the signed-in person's own account. It is no read: it
 * can open a request, and it replaces the step open in this session.
 */
export async function beginAddKeyFlow(client: ApiClient): Promise<AddKeyBeginResponse> {
  try {
    return await client.post("/keys/add/begin");
  } catch (error) {
    throw toFlowError(error, "Could not start adding a key.");
  }
}

/**
 * Signs exactly the challenge on screen with the key the gate named, and sends
 * it. Call it from the click handler: the browser wants a click for the prompt.
 */
export async function confirmAddKeyFlow(
  { options }: AddKeyConfirmation,
  deps: Omit<ReleaseApprovalDeps, "storage">,
): Promise<AddKeyConfirmResponse> {
  try {
    const assertion = await deps.webauthn.freshAssertion({
      digest: options.challenge,
      rpId: options.rp_id,
      credentialId: options.allow_credential_ids?.[0],
      timeoutMs: options.timeout_ms,
      signal: deps.signal,
    });
    stopIfAborted(deps.signal);
    deps.onSending?.();
    return await deps.client.post("/keys/add/confirm", { body: { assertion } });
  } catch (error) {
    throw toFlowError(error, "Could not confirm with your key.");
  }
}

/** Creates the new key and sends it once. Call it from a click of its own. */
export async function finishAddKeyFlow(
  { options }: AddKeyConfirmResponse,
  deps: Omit<ReleaseApprovalDeps, "storage" | "onSending"> & {
    onSending: (credentialId: string) => void;
    personId: string;
  },
): Promise<CredentialSummary> {
  try {
    const attestation = await deps.webauthn.createEnrollment(options, deps.signal);
    stopIfAborted(deps.signal);
    deps.onSending(attestation.credential_id);
    const { credential } = await deps.client.post("/keys/add/finish", { body: { attestation } });
    if (
      credential.credential_id !== attestation.credential_id ||
      credential.person.person_id !== deps.personId
    ) {
      throw new FlowError("The gate answered for another key.");
    }
    return credential;
  } catch (error) {
    throw toFlowError(error, "Could not add the key.");
  }
}

/** Resolves a change's approve_url to a same-origin known UI path. */
export function proposalStartPath(
  proposal: Pick<Proposal, "approve_url" | "proposal_id">,
): string {
  return resolveApproveUrl(proposal.approve_url, proposalPath(proposal.proposal_id));
}

/** Loads person id -> GitHub login for the org; failures yield an empty map. */
export async function loadPeopleNames(client: ApiClient): Promise<Record<string, string>> {
  try {
    const list = await client.get("/people");
    const items = Array.isArray(list.items) ? list.items : [];
    const names: Record<string, string> = {};
    for (const person of items) {
      if (person && typeof person.person_id === "string" && typeof person.github_login === "string" && person.github_login !== "") {
        names[person.person_id] = person.github_login;
      }
    }
    return names;
  } catch (error) {
    throw toFlowError(error, "Could not load people.");
  }
}

export interface PRDetailContentResult {
  detail: PRDetail;
  content: PRContent | null;
}

/** Loads only getPR for a pull request (quiet live refresh). */
export async function loadPRDetail(
  client: ApiClient,
  params: { owner: string; repo: string; number: number },
): Promise<PRDetail> {
  try {
    return await client.get("/prs/{owner}/{repo}/{number}", {
      params: { owner: params.owner, repo: params.repo, number: params.number },
    });
  } catch (error) {
    throw toFlowError(error, "Could not load this pull request.");
  }
}

/** Loads only getPRContent; a 404 content is "no recorded input". */
export async function loadPRContent(
  client: ApiClient,
  params: { owner: string; repo: string; number: number },
): Promise<PRContent | null> {
  try {
    return await client.get("/prs/{owner}/{repo}/{number}/content", {
      params: { owner: params.owner, repo: params.repo, number: params.number },
    });
  } catch (error) {
    if (error instanceof ProblemError && error.status === 404) {
      return null;
    }
    throw toFlowError(error, "Could not load this pull request.");
  }
}

/** Loads getPR and getPRContent in parallel; a 404 content is "no recorded input". */
export async function loadPRDetailContent(
  client: ApiClient,
  params: { owner: string; repo: string; number: number },
): Promise<PRDetailContentResult> {
  const pathParams = { owner: params.owner, repo: params.repo, number: params.number };
  try {
    const [detail, content] = await Promise.all([
      client.get("/prs/{owner}/{repo}/{number}", { params: pathParams }),
      client.get("/prs/{owner}/{repo}/{number}/content", { params: pathParams }).catch((error: unknown) => {
        if (error instanceof ProblemError && error.status === 404) {
          return null;
        }
        throw error;
      }),
    ]);
    return { detail, content };
  } catch (error) {
    throw toFlowError(error, "Could not load this pull request.");
  }
}

/** Starts a release request for a held decision. */
export async function startReleaseRequest(
  decisionId: string,
  deps: { client: ApiClient },
): Promise<ReleaseRequest> {
  try {
    return await deps.client.post("/release-requests", { body: { decision_id: decisionId } });
  } catch (error) {
    throw toFlowError(error, "Could not start the release request.");
  }
}

export interface PullRef {
  owner: string;
  repo: string;
  number: number;
}

/** A FlowError code: the answer to a started deny isn't for what was asked. */
export const DENY_WRONG_ANSWER_CODE = "deny_wrong_answer";

/**
 * True when an answer denies this pull request with exactly this reason, and the key would
 * sign the deny that it names. The digest isn't worked out again here, as with a release.
 */
export function answersDeny(answer: DenyBeginResponse, pull: PullRef, reason: string): boolean {
  try {
    const { action, options, deny_id, needed } = answer;
    const digest = Array.from(decodeBase64Url(options.challenge), (byte) => byte.toString(16).padStart(2, "0"));
    return (
      action.action === "deny" &&
      action.org.toLowerCase() === pull.owner.toLowerCase() &&
      action.repo.toLowerCase() === pull.repo.toLowerCase() &&
      action.pr === pull.number &&
      action.reason === reason &&
      digest.length === 32 &&
      digest.join("") === deny_id &&
      (options.allow_credential_ids?.length ?? 0) > 0 &&
      needed >= 1
    );
  } catch {
    return false;
  }
}

/** Starts a deny. It writes nothing, and no key prompt may open unless this returns. */
export async function beginDenyFlow(
  client: ApiClient,
  pull: PullRef,
  reason: string,
): Promise<DenyBeginResponse> {
  let answer: DenyBeginResponse;
  try {
    answer = await client.post("/prs/{owner}/{repo}/{number}/deny/begin", {
      params: { owner: pull.owner, repo: pull.repo, number: pull.number },
      body: { reason },
    });
  } catch (error) {
    throw toFlowError(error, "Could not start the deny.");
  }
  if (!answersDeny(answer, pull, reason)) {
    throw new FlowError("The gate answered for something else.", undefined, DENY_WRONG_ANSWER_CODE);
  }
  return answer;
}

/**
 * Signs the deny on screen with one of the keys that the gate named, and sends it. Call it
 * from the click handler: the browser wants a click for the prompt.
 */
export async function finishDenyFlow(
  { options, deny_id: id }: DenyBeginResponse,
  pull: PullRef,
  deps: Omit<ReleaseApprovalDeps, "storage">,
): Promise<DenyFinishResponse> {
  try {
    const assertion = await deps.webauthn.freshAssertion({
      digest: options.challenge,
      rpId: options.rp_id,
      credentialIds: options.allow_credential_ids,
      timeoutMs: options.timeout_ms,
      signal: deps.signal,
    });
    stopIfAborted(deps.signal);
    deps.onSending?.();
    const answer = await deps.client.post("/prs/{owner}/{repo}/{number}/deny/finish", {
      params: { owner: pull.owner, repo: pull.repo, number: pull.number },
      body: { assertion },
    });
    if (answer.deny_id !== id) {
      // Without a status it counts as a lost answer.
      throw new FlowError("The gate answered for another deny.");
    }
    return answer;
  } catch (error) {
    throw toFlowError(error, "Could not sign the deny.");
  }
}

/** Resolves a release request's approve_url to a same-origin known path. */
export function releaseStartPath(request: ReleaseRequest): string {
  return resolveApproveUrl(
    request.approve_url,
    releaseRequestPath(request.release_request_id),
  );
}

/** Loads one release request. */
export async function loadReleaseRequest(
  requestId: string,
  deps: { client: ApiClient },
): Promise<ReleaseRequest> {
  try {
    return await deps.client.get("/release-requests/{request_id}", {
      params: { request_id: requestId },
    });
  } catch (error) {
    throw toFlowError(error, "Could not load this release request.");
  }
}

export interface ReleaseApprovalDeps extends FlowDeps {
  /** Ends the attempt while nothing was sent; it can't take back a sent signature. */
  signal?: AbortSignal;
  /** Runs right before the signature is sent. After it, aborting does nothing. */
  onSending?: () => void;
}

/** A key can be touched just as its prompt is closed. Await nothing between this and the POST. */
function stopIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) {
    throw new WebAuthnError("cancelled", "The passkey request was aborted.");
  }
}

/**
 * Requests a fresh WebAuthn assertion over the request digest (UV required,
 * session credential hint when remembered, otherwise discoverable) and posts
 * only {assertion} to approve it.
 */
export async function approveReleaseRequestFlow(
  request: ReleaseRequest,
  deps: ReleaseApprovalDeps,
  rpId?: string,
): Promise<ReleaseRequest> {
  try {
    const assertion = await freshAssertionForDigest(request.digest, deps, rpId);
    stopIfAborted(deps.signal);
    deps.onSending?.();
    return await deps.client.post("/release-requests/{request_id}/approve", {
      params: { request_id: request.release_request_id },
      body: { assertion },
    });
  } catch (error) {
    throw toFlowError(error, "Release approval failed. Try again.");
  }
}

const SETUP_CODE_CHAR = "[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]";
const SETUP_CODE_DASHED = new RegExp(
  `(^|[^A-Za-z0-9-])(?:${SETUP_CODE_CHAR}{4}-){4}${SETUP_CODE_CHAR}{4}(?=$|[^A-Za-z0-9-])`,
  "g",
);
const SETUP_CODE_PLAIN = new RegExp(
  `(^|[^A-Za-z0-9-])${SETUP_CODE_CHAR}{20}(?=$|[^A-Za-z0-9-])`,
  "g",
);

/** Redacts invite fragments and bare tokens or setup codes in any case/form. */
export function redactInviteMaterial(text: string): string {
  return text
    .replace(/#token=[^\s#]*/g, "#token=[redacted]")
    .replace(/#code=[^\s#]*/g, "#code=[redacted]")
    .replace(/(^|[^A-Za-z0-9_-])[A-Za-z0-9_-]{43,}(?=$|[^A-Za-z0-9_-])/g, "$1[redacted]")
    .replace(SETUP_CODE_DASHED, "$1[redacted]")
    .replace(SETUP_CODE_PLAIN, "$1[redacted]");
}

/**
 * Creates the one-time enrollment invite for a verified applied key.enroll
 * proposal. The returned URL is shown once and is never stored here.
 */
export async function createEnrollInviteFlow(
  proposalId: string,
  deps: { client: ApiClient },
): Promise<EnrollmentInvite> {
  try {
    return await deps.client.post("/enroll/invites", {
      body: { proposal_id: proposalId },
    });
  } catch (error) {
    const flowErr = toFlowError(error, "Could not create the enrollment invite.");
    throw new FlowError(redactInviteMaterial(flowErr.message), flowErr.status, flowErr.code);
  }
}

/**
 * Starts a key.revoke proposal for the credential. The key is revoked only
 * after admin-quorum approval with fresh assertions; nothing is revoked here.
 */
export async function requestKeyRevokeFlow(
  credentialId: string,
  deps: { client: ApiClient },
): Promise<Proposal> {
  try {
    return await deps.client.post("/keys/{credential_id}/revoke", {
      params: { credential_id: credentialId },
    });
  } catch (error) {
    throw toFlowError(error, "Could not start key revocation.");
  }
}

/** Resolves a key.revoke proposal's approve_url to a same-origin known path. */
export function keyRevokeStartPath(proposal: Proposal): string {
  return proposalStartPath(proposal);
}

/** Loads one proposal. */
export async function loadProposal(
  proposalId: string,
  deps: { client: ApiClient },
): Promise<Proposal> {
  try {
    return await deps.client.get("/proposals/{proposal_id}", {
      params: { proposal_id: proposalId },
    });
  } catch (error) {
    throw toFlowError(error, "Could not load this proposal.");
  }
}

/** Loads the verified full base and proposed policies for a policy.change proposal. */
export async function loadProposalPolicy(
  proposalId: string,
  deps: { client: ApiClient },
): Promise<ProposalPolicy> {
  try {
    return await deps.client.get("/proposals/{proposal_id}/policy", {
      params: { proposal_id: proposalId },
    });
  } catch (error) {
    throw toFlowError(error, "Could not load the full policy text for this proposal.");
  }
}

/**
 * Requests a fresh WebAuthn assertion over the proposal digest (UV required,
 * session credential hint when remembered, otherwise discoverable) and posts
 * only {assertion} to approve it.
 */
export async function approveProposalFlow(
  proposal: Proposal,
  deps: ReleaseApprovalDeps,
  rpId?: string,
): Promise<Proposal> {
  try {
    const assertion = await freshAssertionForDigest(proposal.digest, deps, rpId);
    stopIfAborted(deps.signal);
    deps.onSending?.();
    return await deps.client.post("/proposals/{proposal_id}/approve", {
      params: { proposal_id: proposal.proposal_id },
      body: { assertion },
    });
  } catch (error) {
    throw toFlowError(error, "Proposal approval failed. Try again.");
  }
}

/** A FlowError code: the answer to a started reject isn't for what was asked. */
export const REJECT_WRONG_ANSWER_CODE = "reject_wrong_answer";

/**
 * True when an answer rejects this change, and the key would not sign the change itself:
 * that signature approves it. The challenge isn't worked out again here, as with a deny.
 */
export function answersReject(answer: RejectBeginResponse, proposal: Proposal): boolean {
  try {
    const { action, options } = answer;
    return (
      action.action === "proposal.reject" &&
      action.org === proposal.action.org &&
      action.proposal_id === proposal.proposal_id &&
      action.proposal_digest === proposal.digest &&
      typeof answer.display === "string" &&
      decodeBase64Url(options.challenge).length === 32 &&
      // Each digest has one spelling only: any other one doesn't decode.
      options.challenge !== proposal.digest &&
      (options.allow_credential_ids?.length ?? 0) > 0
    );
  } catch {
    return false;
  }
}

/** Starts a reject. It writes nothing, and no key prompt may open unless this returns. */
export async function beginRejectFlow(client: ApiClient, proposal: Proposal): Promise<RejectBeginResponse> {
  let answer: RejectBeginResponse;
  try {
    answer = await client.post("/proposals/{proposal_id}/reject/begin", {
      params: { proposal_id: proposal.proposal_id },
    });
  } catch (error) {
    throw toFlowError(error, "Could not start the reject.");
  }
  if (!answersReject(answer, proposal)) {
    throw new FlowError("The gate answered for something else.", undefined, REJECT_WRONG_ANSWER_CODE);
  }
  return answer;
}

/**
 * Signs the reject on screen with one of the keys that the gate named, and sends it. Call it
 * from the click handler: the browser wants a click for the prompt.
 */
export async function finishRejectFlow(
  { action, options }: RejectBeginResponse,
  deps: Omit<ReleaseApprovalDeps, "storage">,
): Promise<Proposal> {
  try {
    const assertion = await deps.webauthn.freshAssertion({
      digest: options.challenge,
      rpId: options.rp_id,
      credentialIds: options.allow_credential_ids,
      timeoutMs: options.timeout_ms,
      signal: deps.signal,
    });
    stopIfAborted(deps.signal);
    deps.onSending?.();
    const answer = await deps.client.post("/proposals/{proposal_id}/reject/finish", {
      params: { proposal_id: action.proposal_id },
      body: { assertion },
    });
    if (answer.proposal_id !== action.proposal_id || answer.status !== "rejected") {
      // Without a status it counts as a lost answer.
      throw new FlowError("The gate answered for something else.");
    }
    return answer;
  } catch (error) {
    throw toFlowError(error, "Could not sign the reject.");
  }
}
