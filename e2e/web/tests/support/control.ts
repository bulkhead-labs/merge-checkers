// Typed loopback client for the M2 scenario controller started by the Go e2e
// test. Only the non-secret loopback URL and the per-run controller bearer
// token enter the browser process via allowlisted env; other tokens, API
// tokens and invite URLs never do. The token is sent only in Authorization
// headers on these loopback requests; errors never echo headers, the token or
// raw response bodies.

export interface PrepareInviteBody {
  target_login?: string;
  target_person_id?: string;
  approved_login?: string;
}

export interface PrepareInviteResponse {
  challenge_id: string;
  challenge: string;
  rp_id: string;
}

export interface InviteAssertion {
  credential_id: string;
  authenticator_data: string;
  client_data_json: string;
  signature: string;
  user_handle?: string;
}

export interface FinishInviteResponse {
  invite_url: string;
  invite_id: string;
  expires_at: string;
}

export interface PolicyChangeProposalBody {
  type: "policy.change";
  repos?: string[];
  approvers_logins?: string[];
  approvers_person_ids?: string[];
  required?: number;
  allow_synced_passkeys?: boolean;
  allow_initiators?: boolean;
  aaguids?: string[];
  enrollment_delay_seconds?: number;
  change_delay_seconds?: number;
  governance_admins?: string[];
  governance_admin_quorum?: number;
  pad_advisory_checks?: number;
}

export interface PersonAddProposalBody {
  type: "person.add";
  github_login: string;
  roles: string[];
}

export type ProposalBody = PolicyChangeProposalBody | PersonAddProposalBody;

export interface ProposalAction {
  action: string;
  org: string;
  base_policy_hash: string;
  applies_at: number;
  nonce: string;
  expires: number;
  policy_hash?: string;
  github_login?: string;
  roles?: string[];
  person_id?: string;
  credential_id?: string;
  [key: string]: unknown;
}

export interface Approval {
  person_id: string;
  credential_id: string;
  signed_at: string;
  seq: number;
}

export interface QuorumState {
  required_people: number;
  approved_people: number;
  satisfied: boolean;
}

export interface ProposalEffect {
  kind: "loosening" | "tightening" | "neutral";
  egress: boolean;
  waits: boolean;
  delay_seconds: number;
}

export interface PolicyDiffChange {
  path: string;
  area: string;
  effect: "loosening" | "tightening" | "neutral";
  egress: boolean;
  summary: string;
  before: string;
  after: string;
  before_bytes: number;
  after_bytes: number;
  truncated: boolean;
}

export interface ProposalPolicyDiff {
  base_policy_hash: string;
  policy_hash: string;
  changes: PolicyDiffChange[];
  total_changes: number;
  omitted: { loosening: number; tightening: number; neutral: number };
}

export interface ProposalResponse {
  proposal_id: string;
  action: ProposalAction;
  digest: string;
  display: string;
  base_policy_hash: string;
  applies_at: string;
  expires_at: string;
  created_at: string;
  status: string;
  approvals: Approval[];
  quorum: QuorumState;
  approve_url: string;
  effect: ProposalEffect;
  policy_diff?: ProposalPolicyDiff;
}

export interface PRInfo {
  pr: number;
  head: string;
  base: string;
  decision_id: string;
  policy_hash: string;
}

export interface PushPRBody {
  branch: string;
  files: Record<string, string>;
  title: string;
  author?: string;
  existing_pr?: number;
}

export interface MergeResult {
  pr: number;
  author: string;
  status: number;
  merged: boolean;
  sha: string;
  main_before: string;
  main_after: string;
}

export interface WaitCheckBody {
  head: string;
  decision_id: string;
  conclusion: "success" | "failure";
  timeout_ms?: number;
}

export interface WaitCheckResponse {
  ok: boolean;
  conclusion: string;
}

export interface StateResponse {
  org: string;
  repo: string;
  base_sha: string;
}

function controlBase(): string {
  const url = process.env.MC_E2E_CONTROL_URL;
  if (!url) {
    throw new Error("MC_E2E_CONTROL_URL is not set");
  }
  return url;
}

function controlToken(): string {
  const token = process.env.MC_E2E_CONTROL_TOKEN;
  if (!token) {
    throw new Error("MC_E2E_CONTROL_TOKEN is not set");
  }
  return token;
}

export async function control<T>(
  path: string,
  body?: unknown,
): Promise<T> {
  const method = body === undefined ? "GET" : "POST";
  const url = controlBase();
  const headers: Record<string, string> = {
    Authorization: `Bearer ${controlToken()}`,
  };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  let resp: Response;
  try {
    resp = await fetch(url + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Error(`control ${path} request failed`);
  }
  let data: unknown = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }
  if (!resp.ok) {
    let reason = "error";
    if (data && typeof data === "object" && "error" in data) {
      const raw = (data as { error?: unknown }).error;
      if (typeof raw === "string" && raw.length <= 300) {
        reason = raw;
      }
    }
    throw new Error(`control ${path} failed (${resp.status}): ${reason}`);
  }
  return data as T;
}

export function getBootstrapInvite(): Promise<{ invite_url: string }> {
  return control<{ invite_url: string }>("/bootstrap-invite");
}

export function prepareInvite(body: PrepareInviteBody): Promise<PrepareInviteResponse> {
  return control<PrepareInviteResponse>("/invite/prepare", body);
}

export function finishInvite(body: {
  challenge_id: string;
  assertion: InviteAssertion;
}): Promise<FinishInviteResponse> {
  return control<FinishInviteResponse>("/invite/finish", body);
}

export function createProposal(body: ProposalBody): Promise<ProposalResponse> {
  return control<ProposalResponse>("/proposals", body);
}

export function pushPR(body: PushPRBody): Promise<PRInfo> {
  return control<PRInfo>("/prs", body);
}

export function mergePR(body: { pr: number; author?: string }): Promise<MergeResult> {
  return control<MergeResult>("/merge", body);
}

export function waitCheck(body: WaitCheckBody): Promise<WaitCheckResponse> {
  return control<WaitCheckResponse>("/wait-check", body);
}

export function getState(): Promise<StateResponse> {
  return control<StateResponse>("/state");
}

// waitPlayField long-polls the mc play scenario controller for a URL or ready
// marker. The controller requires the same per-run bearer token as the M2
// routes and returns the value once mc play has printed it.
export async function waitPlayField(
  field: "invite_url" | "proposal_url" | "release_url" | "done",
  timeoutMs = 120_000,
): Promise<string> {
  const url = `${controlBase()}/wait?field=${encodeURIComponent(field)}&timeout_ms=${timeoutMs}`;
  let resp: Response;
  try {
    resp = await fetch(url, {
      headers: { Authorization: `Bearer ${controlToken()}` },
      signal: AbortSignal.timeout(timeoutMs + 10_000),
    });
  } catch {
    throw new Error(`control wait ${field} request failed`);
  }
  if (!resp.ok) {
    throw new Error(`control wait ${field} failed (${resp.status})`);
  }
  const body = (await resp.json()) as { value?: string };
  if (!body.value) {
    throw new Error(`control wait ${field} returned no value`);
  }
  return body.value;
}

// restartPlay asks the Go e2e harness to stop and resume mc play on the same
// stack at the current intermediate stage. The controller keeps the play
// output and URL fields current across the restart.
export async function restartPlay(): Promise<void> {
  await control<{ ok?: boolean }>("/play/restart", {});
}
