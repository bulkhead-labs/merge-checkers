import type {
  Approval,
  CredentialSummary,
  DoctorReport,
  EventRecord,
  ExplainHold,
  PersonEntry,
  PolicyView,
  PRSummary,
  ProposalEffect,
  ProposalSummary,
  Session,
} from "../api/client";
import { gateErrorMessage } from "../auth/flows";
import { peopleSentence } from "../components/ChangePeople";
import { LIVE_UNHEALTHY_MESSAGE } from "../components/LiveStatus";
import type { StepState } from "../components/Stepper";
import { isEffectiveAdmin } from "../policy/people";
import { proposalPath, resolveApproveUrl } from "../routes";
import {
  evaluateEnforceDoctor,
  evaluateRepoDoctor,
  type EnforceDoctorState,
} from "../setup/doctor";
import { SETUP_COPY, enforceHeadline } from "../setup/enforce";
import {
  firstGatedRepo,
  gatedRepoList,
  isAdminSession,
  setupSteps,
} from "../setup/steps";
import { formatWhen } from "./keystate";
import { viewerReasonText } from "./prwords";

/** One read the Overview page knows the state of. */
export interface Read<T> {
  /** Undefined until a request succeeds; null is a valid loaded value (for example no policy). */
  data: T | undefined;
  /** The last failed request's message; cleared by a success. */
  error: string | null;
  /** True once a request finished, whether it answered or failed. */
  settled: boolean;
}

export interface PRPage {
  items: PRSummary[];
  nextCursor: string | null;
}

export interface ProposalPage {
  items: ProposalSummary[];
  nextCursor: string | null;
}

export interface EventLogPage {
  events: EventRecord[];
  head: number;
}

/** The six sources the Overview screen waits for. */
export interface OverviewSourceBundle {
  held: Read<PRPage>;
  changes: Read<ProposalPage>;
  policy: Read<PolicyView | null>;
  people: Read<PersonEntry[]>;
  keys: Read<CredentialSummary[]>;
  events: Read<EventLogPage>;
}

const SOURCE_KEYS = ["held", "changes", "policy", "people", "keys", "events"] as const;

/** All six reads settled and at least one succeeded. */
export function overviewLoaded(sources: OverviewSourceBundle): boolean {
  return (
    SOURCE_KEYS.every((key) => sources[key].settled) &&
    SOURCE_KEYS.some((key) => sources[key].data !== undefined)
  );
}

/** Every one of the six reads failed, so the page shows one error banner only. */
export function overviewAllFailed(sources: OverviewSourceBundle): boolean {
  return SOURCE_KEYS.every(
    (key) => sources[key].settled && sources[key].data === undefined && sources[key].error !== null,
  );
}

export const ROLE_CANNOT_SEE = "Your role can't see this.";

/** A 403 is "Your role can't see this."; everything else uses the gate's wording. */
export function overviewErrorMessage(error: unknown): string {
  let status: unknown;
  let code: unknown;
  if (typeof error === "object" && error !== null) {
    if ("status" in error) {
      status = (error as { status?: unknown }).status;
    }
    if ("code" in error) {
      code = (error as { code?: unknown }).code;
    }
    if (typeof error === "object" && "problem" in error) {
      const problem = (error as { problem?: { status?: unknown; code?: unknown } }).problem;
      status = status ?? problem?.status;
      code = code ?? problem?.code;
    }
  }
  if (status === 403 || code === "insufficient_scope" || code === "forbidden") {
    return ROLE_CANNOT_SEE;
  }
  return gateErrorMessage(error);
}

/* ---------------------------------------------------------------- Setup -- */

export type PolicyRead =
  | { kind: "loading" }
  | { kind: "ok"; view: PolicyView | null }
  | { kind: "error"; message: string };

export type ListRead<T> =
  | { kind: "loading" }
  | { kind: "ok"; value: T }
  | { kind: "error"; message: string };

export type DoctorRead =
  | { kind: "idle" }
  | { kind: "checking" }
  | { kind: "error"; message: string; forbidden?: boolean }
  | { kind: "done"; report: DoctorReport; checkedAt: number };

export interface SetupStepView {
  label: string;
  state: StepState;
  text?: string;
  tone?: "good" | "warning" | "bad" | "muted";
  link?: { to: string; label: string };
  checkAgain?: boolean;
  detail?: string;
  fix?: string;
}

export interface SetupOptionalView {
  key: "person" | "key";
  label: string;
  done: boolean;
  text: string;
}

export interface SetupView {
  /** True while the policy read is still in flight. */
  pending: boolean;
  doneCount: number;
  steps: SetupStepView[];
  optional: SetupOptionalView[];
  /** One closed line at 5 of 5. */
  collapsed: boolean;
  summary: string;
  enforce: EnforceDoctorState | null;
}

export interface SetupInput {
  session: Session;
  policy: PolicyRead;
  doctor: DoctorRead;
  people: ListRead<PersonEntry[]>;
  keys: ListRead<CredentialSummary[]>;
}

function secondPersonItem(session: Session, people: ListRead<PersonEntry[]>): SetupOptionalView {
  const label = "Second person";
  if (people.kind === "loading") {
    return { key: "person", label, done: false, text: "Checking…" };
  }
  if (people.kind === "error") {
    return {
      key: "person",
      label,
      done: false,
      text: people.message === ROLE_CANNOT_SEE ? ROLE_CANNOT_SEE : SETUP_COPY.couldntCheck,
    };
  }
  const others = people.value.filter(
    (person) => person && person.person_id !== session.person.person_id,
  );
  const linked = others.filter((person) => person.link_status === "linked");
  if (linked.length > 0) {
    const logins = linked.map((person) => person.github_login || "Someone").join(", ");
    return {
      key: "person",
      label,
      done: true,
      text: `${logins} ${linked.length === 1 ? "is" : "are"} on the gate`,
    };
  }
  const invited = others.filter(
    (person) => person.link_status !== "linked" && person.github_login !== "",
  );
  if (invited.length > 0) {
    const logins = invited.map((person) => person.github_login).join(", ");
    return {
      key: "person",
      label,
      done: false,
      text: `${logins} ${invited.length === 1 ? "is" : "are"} invited`,
    };
  }
  return { key: "person", label, done: false, text: "No one else yet" };
}

function secondKeyItem(
  session: Session,
  keys: ListRead<CredentialSummary[]>,
): SetupOptionalView {
  const label = "Second key";
  if (keys.kind === "loading") {
    return { key: "key", label, done: false, text: "Checking…" };
  }
  if (keys.kind === "error") {
    return {
      key: "key",
      label,
      done: false,
      text: keys.message === ROLE_CANNOT_SEE ? ROLE_CANNOT_SEE : SETUP_COPY.couldntCheck,
    };
  }
  const active = keys.value.filter(
    (key) =>
      key &&
      key.person &&
      key.person.person_id === session.person.person_id &&
      key.status === "active",
  ).length;
  const done = active >= 2;
  const text = active === 0 ? "No active keys" : active === 1 ? "1 active key" : `${active} active keys`;
  return { key: "key", label, done, text };
}

/** The Overview setup checklist: five counted steps and two optional items. */
export function setupView(input: SetupInput): SetupView {
  const { session, policy, doctor, people, keys } = input;
  const optional: SetupOptionalView[] = [
    secondPersonItem(session, people),
    secondKeyItem(session, keys),
  ];

  if (policy.kind === "loading") {
    const steps = setupSteps({ signedIn: true, hasRepo: false, checkDone: false }).map((step) => ({
      label: step.label,
      state: step.state,
    }));
    return {
      pending: true,
      doneCount: 0,
      steps,
      optional,
      collapsed: false,
      summary: "",
      enforce: null,
    };
  }

  const view = policy.kind === "ok" ? policy.view : null;
  const policyFailed = policy.kind === "error";
  const repos = gatedRepoList(view?.policy);
  const repo = repos[0] ?? null;
  const others = repos.slice(1);
  const admin = isAdminSession(session);
  let checkDone = false;
  let enforce: EnforceDoctorState | null = null;
  let step5: Partial<SetupStepView> = {};

  if (repo !== null) {
    if (doctor.kind === "idle" || doctor.kind === "checking") {
      step5 = { text: "Checking GitHub…", tone: "muted" };
    } else if (doctor.kind === "error") {
      const forbidden = doctor.forbidden === true || doctor.message === ROLE_CANNOT_SEE;
      step5 = forbidden
        ? { text: ROLE_CANNOT_SEE, tone: "warning" }
        : {
            text: SETUP_COPY.couldntCheck,
            tone: "warning",
            detail: doctor.message,
            checkAgain: true,
          };
    } else {
      enforce = evaluateEnforceDoctor(doctor.report, repo);
      const headline = enforceHeadline(enforce);
      if (enforce.kind === "done") {
        if (others.length === 0) {
          checkDone = true;
          step5 = { text: headline, tone: "good" };
        } else {
          step5 = {
            text: `Only ${repo} was checked; the policy also gates ${others.join(", ")}.`,
            tone: "warning",
            checkAgain: true,
          };
        }
      } else if (enforce.kind === "cannot-enforce") {
        step5 = {
          text: headline,
          tone: "bad",
          detail: enforce.finding.evidence || undefined,
          fix: enforce.finding.fix || undefined,
          checkAgain: true,
        };
      } else if (enforce.kind === "couldnt-check") {
        step5 = { text: headline, tone: "warning", checkAgain: true };
      } else {
        step5 = { text: headline, tone: "warning", checkAgain: true };
      }
    }
  }

  const rawSteps = setupSteps({
    signedIn: true,
    hasRepo: repo !== null,
    checkDone,
  });
  const steps: SetupStepView[] = rawSteps.map((step, index) => {
    const out: SetupStepView = { label: step.label, state: step.state };
    if (index === 3 && repo === null) {
      if (policyFailed) {
        out.text =
          policy.kind === "error" && policy.message === ROLE_CANNOT_SEE
            ? ROLE_CANNOT_SEE
            : SETUP_COPY.couldntCheck;
        out.tone = "warning";
      } else if (admin) {
        out.link = { to: "/setup", label: "Finish setup" };
      } else {
        out.text = "Ask an admin";
      }
    }
    if (index === 4 && repo !== null) {
      return { ...out, ...step5 };
    }
    return out;
  });

  const doneCount = steps.filter((step) => step.state === "done").length;
  const collapsed = doneCount === 5 && !policyFailed;
  const optionalLeft = optional.filter((item) => !item.done).map((item) => item.label);
  const summary =
    collapsed && optionalLeft.length > 0
      ? `${doneCount} of 5 done. Optional left: ${optionalLeft.join(", ")}.`
      : `${doneCount} of 5 done.`;

  return { pending: false, doneCount, steps, optional, collapsed, summary, enforce };
}

/* --------------------------------------------------------------- Health -- */

export type HealthTone = "good" | "warning" | "bad" | "grey";

export interface HealthRowView {
  key: "app" | "ai" | "event";
  label: string;
  tone: HealthTone;
  text: string;
  detail?: string;
  fix?: string;
  checkedAt?: string;
}

export interface GateHealthView {
  collapsed: boolean;
  summary: string;
  /** The AI line shown beside "Healthy" when it is green or grey, never amber or red. */
  aiNote: string | null;
  rows: HealthRowView[];
}

export interface HealthInput {
  policy: PolicyRead;
  doctor: DoctorRead;
  events: { kind: "loading" } | { kind: "ok"; events: EventRecord[] } | { kind: "error" };
  chainInvalid: boolean;
  feedUnhealthy: boolean;
  now: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringField(obj: Record<string, unknown> | null, key: string): string | null {
  if (!obj) {
    return null;
  }
  const value = obj[key];
  return typeof value === "string" && value !== "" ? value : null;
}

/** Relative time for the last AI run, from a server timestamp and the page clock. */
export function formatAgo(at: string, now: number): string {
  const time = Date.parse(at);
  if (!Number.isFinite(time)) {
    return "at an unknown time";
  }
  const seconds = Math.max(0, Math.floor((now - time) / 1000));
  if (seconds < 60) {
    return "just now";
  }
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) {
    return `${minutes} min ago`;
  }
  const hours = Math.floor(minutes / 60);
  if (hours < 48) {
    return `${hours} h ago`;
  }
  const days = Math.floor(hours / 24);
  return `${days} d ago`;
}

function appHealthRow(policy: PolicyRead, doctor: DoctorRead): HealthRowView {
  const label = "GitHub App and signer";
  if (policy.kind === "loading") {
    return { key: "app", label, tone: "warning", text: "Checking…" };
  }
  if (policy.kind === "error") {
    return {
      key: "app",
      label,
      tone: "warning",
      text: policy.message === ROLE_CANNOT_SEE ? ROLE_CANNOT_SEE : SETUP_COPY.couldntCheck,
    };
  }
  const repo = firstGatedRepo(policy.view?.policy);
  if (repo === null) {
    return { key: "app", label, tone: "grey", text: "Connect a repo to check this" };
  }
  if (doctor.kind === "idle" || doctor.kind === "checking") {
    return { key: "app", label, tone: "warning", text: "Checking GitHub…" };
  }
  if (doctor.kind === "error") {
    if (doctor.forbidden === true || doctor.message === ROLE_CANNOT_SEE) {
      return { key: "app", label, tone: "warning", text: ROLE_CANNOT_SEE };
    }
    return {
      key: "app",
      label,
      tone: "warning",
      text: SETUP_COPY.couldntCheck,
      detail: doctor.message,
    };
  }
  const result = evaluateRepoDoctor(doctor.report, repo);
  if (result.status === "ok") {
    return {
      key: "app",
      label,
      tone: "good",
      text: `The signer answered and the App can read ${repo}`,
      checkedAt: formatWhen(new Date(doctor.checkedAt).toISOString()),
    };
  }
  if (result.status === "not-readable") {
    return {
      key: "app",
      label,
      tone: "bad",
      text: SETUP_COPY.repoNotReadable,
      detail: result.appFinding?.evidence || undefined,
      fix: result.appFinding?.fix || undefined,
    };
  }
  return { key: "app", label, tone: "warning", text: SETUP_COPY.couldntCheck };
}

function aiHealthRow(input: HealthInput): HealthRowView {
  const label = "AI model";
  let llmChecks: Set<string> | null = null;
  if (input.policy.kind === "ok") {
    const checks = Array.isArray(input.policy.view?.policy.checks)
      ? input.policy.view!.policy.checks
      : [];
    llmChecks = new Set(
      checks
        .filter((check) => check && check.kind === "llm" && typeof check.id === "string")
        .map((check) => check.id),
    );
    if (llmChecks.size === 0) {
      return { key: "ai", label, tone: "grey", text: "No AI checks in the rules" };
    }
  }
  if (input.events.kind === "loading") {
    return { key: "ai", label, tone: "warning", text: "Checking…" };
  }
  if (input.events.kind === "error") {
    return { key: "ai", label, tone: "warning", text: SETUP_COPY.couldntCheck };
  }
  const events = input.events.events
    .filter((event) => event && typeof event.seq === "number" && Number.isFinite(event.seq))
    .slice()
    .sort((a, b) => b.seq - a.seq);
  let newest: EventRecord | null = null;
  for (const event of events) {
    if (event.type !== "run.recorded") {
      continue;
    }
    const payload = isRecord(event.payload) ? event.payload : null;
    if (!payload) {
      continue;
    }
    const check = stringField(payload, "check");
    const provider = stringField(payload, "provider");
    const isAi =
      (llmChecks !== null && check !== null && llmChecks.has(check)) || provider !== null;
    if (isAi) {
      newest = event;
      break;
    }
  }
  if (!newest) {
    if (input.policy.kind === "error") {
      return {
        key: "ai",
        label,
        tone: "warning",
        text: input.policy.message === ROLE_CANNOT_SEE ? ROLE_CANNOT_SEE : SETUP_COPY.couldntCheck,
      };
    }
    return { key: "ai", label, tone: "grey", text: "No AI check ran in the last 100 events" };
  }
  const payload = isRecord(newest.payload) ? newest.payload : null;
  const outcome = stringField(payload, "outcome");
  if (outcome === "error") {
    const code = stringField(payload, "error");
    return {
      key: "ai",
      label,
      tone: "warning",
      text: code
        ? `The last AI check couldn't finish (${code})`
        : "The last AI check couldn't finish",
    };
  }
  if (outcome === "pass" || outcome === "deny" || outcome === "grey") {
    return {
      key: "ai",
      label,
      tone: "good",
      text: `Last AI check finished ${formatAgo(newest.at, input.now)}`,
    };
  }
  return { key: "ai", label, tone: "warning", text: SETUP_COPY.couldntCheck };
}

function eventHealthRow(input: HealthInput): HealthRowView | null {
  if (!input.chainInvalid && !input.feedUnhealthy) {
    return null;
  }
  return { key: "event", label: "Event log", tone: "bad", text: LIVE_UNHEALTHY_MESSAGE };
}

/** Gate health: App and signer, AI model, and event log only when unhealthy. */
export function gateHealth(input: HealthInput): GateHealthView {
  const app = appHealthRow(input.policy, input.doctor);
  const ai = aiHealthRow(input);
  const event = eventHealthRow(input);
  const rows: HealthRowView[] = event ? [app, ai, event] : [app, ai];
  const amberOrRed = rows.some((row) => row.tone === "warning" || row.tone === "bad");
  const collapsed = app.tone === "good" && !amberOrRed;
  return {
    collapsed,
    summary: collapsed ? "Healthy" : "Gate health",
    aiNote: collapsed && (ai.tone === "grey" || ai.tone === "good") ? ai.text : null,
    rows,
  };
}

/* ------------------------------------------------------------- Needs you -- */

export interface HeldHint {
  text: string;
  canSign: boolean;
}

/** A held row's hint from explainHold, only when it describes this decision. */
export function heldHint(
  explain: ExplainHold | null | undefined,
  decisionId: string | null | undefined,
): HeldHint | null {
  if (!explain || !decisionId || explain.decision_id !== decisionId) {
    return null;
  }
  const viewer = explain.viewer;
  if (!viewer) {
    return null;
  }
  const parts: string[] = [];
  const required = explain.release?.required_approvals;
  if (typeof required === "number" && Number.isFinite(required) && required > 0) {
    parts.push(`Needs ${required} ${required === 1 ? "person" : "people"} to release it.`);
  }
  const viewerText = viewer === "can_sign" ? "You can release it." : viewerReasonText(viewer);
  if (!viewerText) {
    return null;
  }
  parts.push(viewerText);
  return { text: parts.join(" "), canSign: viewer === "can_sign" };
}

export interface CountPart {
  count: number;
  more: boolean;
}

/** "2 pull requests need a release, 1 change needs approval", with "+" past a page. */
export function needsYouCountLine(parts: {
  held: CountPart | null;
  changes: CountPart | null;
}): string | null {
  const out: string[] = [];
  if (parts.held && parts.held.count > 0) {
    const one = !parts.held.more && parts.held.count === 1;
    const label = parts.held.more ? `${parts.held.count}+` : String(parts.held.count);
    out.push(`${label} pull request${one ? "" : "s"} ${one ? "needs" : "need"} a release`);
  }
  if (parts.changes && parts.changes.count > 0) {
    const one = !parts.changes.more && parts.changes.count === 1;
    const label = parts.changes.more ? `${parts.changes.count}+` : String(parts.changes.count);
    out.push(`${label} change${one ? "" : "s"} ${one ? "needs" : "need"} approval`);
  }
  return out.length > 0 ? out.join(", ") : null;
}

/** "Nothing needs you" only when both lists answered, are not failed, and are empty. */
export function needsYouNothing(input: {
  held: CountPart | null;
  changes: CountPart | null;
  heldFailed: boolean;
  changesFailed: boolean;
}): boolean {
  return (
    input.held !== null &&
    input.changes !== null &&
    !input.heldFailed &&
    !input.changesFailed &&
    input.held.count === 0 &&
    input.changes.count === 0 &&
    !input.held.more &&
    !input.changes.more
  );
}

/** Pending proposals only; approved ones already have enough signatures. */
export function pendingChanges(items: readonly ProposalSummary[]): ProposalSummary[] {
  return items.filter((item) => item && item.status === "pending");
}

/** The effect sentence for a change row. */
export function changeEffectText(effect: ProposalEffect | null | undefined): string {
  if (!effect || typeof effect !== "object") {
    return "A change is waiting for approval.";
  }
  if (effect.egress === true) {
    return "Sends code or keys somewhere new.";
  }
  switch (effect.kind) {
    case "loosening":
      return "May loosen the gate.";
    case "tightening":
      return "Tightens the gate.";
    default:
      return "No proven gate effect.";
  }
}

export interface ChangeRowView {
  id: string;
  to: string;
  sentence: string;
  quorumText: string | null;
  approvedNote: string | null;
  blockerText: string | null;
  buttonLabel: string;
  buttonVariant: "primary" | "secondary";
}

export function viewerIsAdmin(
  policy: PolicyView | null | undefined,
  session: Session,
): boolean {
  if (policy) {
    return isEffectiveAdmin(policy.policy, session.person);
  }
  return isAdminSession(session);
}

export function changeRow(input: {
  summary: ProposalSummary;
  session: Session;
  names: Readonly<Record<string, string>> | null;
  keys: readonly CredentialSummary[] | null;
  admin: boolean;
  approvals?: readonly Approval[] | null;
}): ChangeRowView {
  const { summary, session, names, keys, admin } = input;
  const action = summary.action;
  const key =
    action.action === "key.revoke"
      ? (keys ?? []).find((item) => item.credential_id === action.credential_id) ?? null
      : null;
  const actionText = peopleSentence(summary, names, session, key);
  const effectText = changeEffectText(summary.effect);
  const sentence = actionText ? `${actionText} ${effectText}` : effectText;
  const quorum = summary.quorum;
  const quorumText =
    quorum &&
    typeof quorum.approved_people === "number" &&
    typeof quorum.required_people === "number" &&
    Number.isFinite(quorum.approved_people) &&
    Number.isFinite(quorum.required_people)
      ? `${quorum.approved_people} of ${quorum.required_people} people approved`
      : null;
  const approvedNote = (input.approvals ?? []).some(
    (approval) => approval && approval.person_id === session.person.person_id,
  )
    ? "You've approved it. Waiting for someone else."
    : null;
  const to = resolveApproveUrl(summary.approve_url, proposalPath(summary.proposal_id));
  if (!admin) {
    return {
      id: summary.proposal_id,
      to,
      sentence,
      quorumText,
      approvedNote,
      blockerText: "An admin has to approve this.",
      buttonLabel: "View change",
      buttonVariant: "secondary",
    };
  }
  return {
    id: summary.proposal_id,
    to,
    sentence,
    quorumText,
    approvedNote,
    blockerText: null,
    buttonLabel: "Review change",
    buttonVariant: "primary",
  };
}

/** True when a list has more than the five rows the Overview shows. */
export function hasSeeAll(count: number, more: boolean): boolean {
  return count > 5 || more;
}
