import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type {
  ApiClient,
  EnrollmentInvite,
  PolicyDiffChange,
  PolicyDocument,
  Proposal,
  ProposalEffect,
  ProposalPolicy,
  ProposalPolicyDiff,
  Session,
} from "../api/client";
import {
  approveProposalFlow,
  createEnrollInviteFlow,
  errorMessage,
  FlowError,
  gateErrorMessage,
  loadProposal,
  loadProposalPolicy,
  signingFailure,
  withReloadResult,
  type ReloadResult,
  type StorageLike,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { ChangePeople } from "../components/ChangePeople";
import { CopyField } from "../components/CopyField";
import { FieldList } from "../components/FieldList";
import { Link } from "../components/Link";
import { LiveStatus } from "../components/LiveStatus";
import { ProblemBanner } from "../components/ProblemBanner";
import { SignPanel } from "../components/SignPanel";
import { StaleNote } from "../components/StaleNote";
import { StarterSummary } from "../components/StarterSummary";
import { StatusBadge } from "../components/StatusBadge";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { TextBlock } from "../components/TextBlock";
import { matchStarterChange } from "../policy/setup";
import { lookup } from "../lib/activity";
import { personName } from "../lib/prwords";
import { failureAfterRead, sameSigning, type SigningFailureLine } from "../lib/signing";
import { textHasHiddenCharacters } from "../lib/text";
import { createRefreshGate, LIVE_REQUEST_TIMEOUT_MS, useEvents } from "../lib/useEvents";
import { usePeopleNames } from "../lib/usePeopleNames";
import { useRevokeFacts, type KeyContext } from "../lib/useRevokeFacts";
import { screenTestId, TEST_IDS } from "../testids";
import { formatTimestamp } from "./Keys";
import { formatExpiresUnix } from "./ReleaseRequest";

/** The signed proposal action type discriminator. */
export function proposalActionType(action: Proposal["action"]): Proposal["action"]["action"] {
  return action.action;
}

export interface ProposalActionRow {
  label: string;
  value: string;
  mono?: boolean;
}

/**
 * Exact signed action fields for a proposal: the common fields plus the type
 * fields for policy.change, person.add, key.enroll and key.revoke.
 */
export function proposalActionRows(action: Proposal["action"]): ProposalActionRow[] {
  const rows: ProposalActionRow[] = [
    { label: "action", value: action.action },
    { label: "org", value: action.org },
    { label: "base_policy_hash", value: action.base_policy_hash, mono: true },
    { label: "applies_at", value: formatExpiresUnix(action.applies_at), mono: true },
    { label: "nonce", value: action.nonce, mono: true },
    { label: "expires", value: formatExpiresUnix(action.expires), mono: true },
  ];
  switch (action.action) {
    case "policy.change":
      rows.push({ label: "policy_hash", value: action.policy_hash, mono: true });
      break;
    case "person.add":
      rows.push({ label: "github_login", value: action.github_login });
      rows.push({ label: "roles", value: JSON.stringify(action.roles), mono: true });
      if (action.first_key === true) {
        rows.push({ label: "first_key", value: "true", mono: true });
      }
      break;
    case "key.enroll":
      rows.push({ label: "person_id", value: action.person_id, mono: true });
      break;
    case "key.revoke":
      rows.push({ label: "credential_id", value: action.credential_id, mono: true });
      break;
  }
  return rows;
}

export function proposalActionJson(action: Proposal["action"]): string {
  try {
    return JSON.stringify(action, null, 2) ?? "";
  } catch {
    return "";
  }
}

export function proposalDelayNote(proposal: Proposal): string | null {
  if (proposal.status !== "approved") {
    return null;
  }
  return `Quorum met — applies at ${formatTimestamp(proposal.applies_at)} after quorum; awaiting delay.`;
}

/** Who rejected the change and when, or "An admin" while no login is known. */
export function proposalRejectedSentence(
  proposal: Pick<Proposal, "rejection">,
  names: Record<string, string> | null,
): string {
  const rejection = proposal.rejection;
  const who = (rejection && lookup(names, rejection.person_id)) ?? "An admin";
  const when = rejection ? ` on ${formatTimestamp(rejection.signed_at)}` : "";
  return `${who} rejected this change${when}. It was not applied and the rules stay the same.`;
}

export function proposalApprovalNotice(updated: Proposal): string {
  if (updated.status === "applied") {
    return "Approval recorded — proposal applied.";
  }
  if (updated.status === "approved") {
    return `Approval recorded — quorum met; applies at ${formatTimestamp(updated.applies_at)} after quorum; awaiting delay.`;
  }
  if (
    updated.status === "superseded" ||
    updated.status === "expired" ||
    updated.status === "rejected"
  ) {
    return "Approval recorded — the proposal is no longer open.";
  }
  const remaining = Math.max(
    0,
    updated.quorum.required_people - updated.quorum.approved_people,
  );
  if (remaining === 0) {
    return "Approval recorded — quorum met.";
  }
  return `Approval recorded — waiting for ${remaining} more ${remaining === 1 ? "person" : "people"}.`;
}

export type ProposalApprovalFailure =
  | "unauthorized"
  | "invalid-state"
  | "conflict"
  | "refused"
  | "error";

export function classifyProposalApprovalFailure(error: unknown): ProposalApprovalFailure {
  if (error instanceof FlowError) {
    if (error.status === 401) {
      return "unauthorized";
    }
    if (error.status === 403) {
      return "refused";
    }
    if (error.status === 409) {
      return error.code === "conflict" ? "conflict" : "invalid-state";
    }
  }
  return "error";
}

export type ProposalPolicyState =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "loaded"; policy: ProposalPolicy };

function utf8ByteLength(value: string): number {
  return new TextEncoder().encode(value).length;
}

export function policyDiffChangeIsShortened(change: PolicyDiffChange): boolean {
  return (
    change.truncated ||
    change.before_bytes > utf8ByteLength(change.before) ||
    change.after_bytes > utf8ByteLength(change.after)
  );
}

export function proposalPolicyDiffLoaded(proposal: Proposal): ProposalPolicyDiff | null {
  if (proposal.action.action !== "policy.change") {
    return null;
  }
  const diff = proposal.policy_diff;
  if (
    !diff ||
    !Array.isArray(diff.changes) ||
    diff.base_policy_hash !== proposal.base_policy_hash ||
    diff.policy_hash !== proposal.action.policy_hash
  ) {
    return null;
  }
  return diff;
}

export function proposalPolicyMatches(proposal: Proposal, policy: ProposalPolicy): boolean {
  if (proposal.action.action !== "policy.change") {
    return false;
  }
  return (
    policy.base_policy_hash === proposal.base_policy_hash &&
    policy.policy_hash === proposal.action.policy_hash
  );
}

export function proposalDiffOmittedTotal(diff: ProposalPolicyDiff): number {
  return diff.omitted.loosening + diff.omitted.tightening + diff.omitted.neutral;
}

function policyChangePathIsRule(path: string): boolean {
  return /^checks\.[^.]+\.rule(?:\.|$)/.test(path);
}

/** A changed prompt, rule config, or shortened value needs its full text shown. */
export function policyDiffChangeNeedsFullText(change: PolicyDiffChange): boolean {
  return (
    change.path.endsWith(".llm.prompt") ||
    policyChangePathIsRule(change.path) ||
    policyDiffChangeIsShortened(change)
  );
}

/**
 * Full policy text is needed for changed prompts, rule checks (whose effective
 * protected paths depend on class_paths), shortened values, or ANY change
 * dropped by the diff cap (loosening, tightening or neutral).
 */
export function proposalDiffNeedsFullText(diff: ProposalPolicyDiff): boolean {
  return (
    proposalDiffOmittedTotal(diff) > 0 ||
    diff.changes.some((change) => policyDiffChangeNeedsFullText(change))
  );
}

function proposalTimingSentence(
  effect: ProposalEffect,
  appliesAt: string,
  status: Proposal["status"],
): string {
  switch (status) {
    case "applied":
      return " This proposal was applied.";
    case "expired":
      return " This proposal expired and did not apply.";
    case "superseded":
      return " This proposal was superseded and did not apply.";
    case "rejected":
      return " This change was rejected and will not apply.";
    case "approved":
      return ` Applies at ${formatTimestamp(appliesAt)}.`;
    default:
      return effect.waits && effect.delay_seconds > 0
        ? ` Applies at ${formatTimestamp(appliesAt)} after enough admins approve.`
        : " Applies as soon as enough admins approve.";
  }
}

export function formatProposalEffectSentence(
  effect: ProposalEffect,
  totalChanges: number,
  appliesAt: string,
  status: Proposal["status"] = "pending",
): string {
  const count = `${totalChanges} ${totalChanges === 1 ? "change" : "changes"} in all`;
  let lead: string;
  if (effect.kind === "loosening") {
    lead = `May loosen the gate: ${count}.`;
  } else if (effect.kind === "tightening") {
    lead = `Tightens the gate: ${count}.`;
  } else {
    lead = `No proven gate effect: ${count}.`;
  }
  return lead + proposalTimingSentence(effect, appliesAt, status);
}

export function formatActionEffectSentence(
  effect: ProposalEffect,
  appliesAt: string,
  status: Proposal["status"] = "pending",
): string {
  const lead =
    effect.kind === "loosening"
      ? "May loosen the gate."
      : effect.kind === "tightening"
        ? "Tightens the gate."
        : "No proven gate effect.";
  return lead + proposalTimingSentence(effect, appliesAt, status);
}

export interface ProposalChangeGroup {
  key: "loosens" | "egress" | "tightens" | "other";
  label: string;
  changes: PolicyDiffChange[];
}

export function groupProposalChanges(diff: ProposalPolicyDiff): ProposalChangeGroup[] {
  const groups: ProposalChangeGroup[] = [
    { key: "loosens", label: "May loosen the gate", changes: [] },
    { key: "egress", label: "Sends code or keys somewhere new", changes: [] },
    { key: "tightens", label: "Tightens the gate", changes: [] },
    { key: "other", label: "Other changes", changes: [] },
  ];
  for (const change of diff.changes) {
    if (change.egress) {
      groups[1]!.changes.push(change);
    } else if (change.effect === "loosening") {
      groups[0]!.changes.push(change);
    } else if (change.effect === "tightening") {
      groups[2]!.changes.push(change);
    } else {
      groups[3]!.changes.push(change);
    }
  }
  return groups.filter((group) => group.changes.length > 0);
}

export function proposalFullTextChanges(diff: ProposalPolicyDiff): PolicyDiffChange[] {
  return diff.changes.filter((change) => policyDiffChangeNeedsFullText(change));
}

function policyRuleProtectedPaths(policy: PolicyDocument, path: string): string[] | undefined {
  const match = /^checks\.([^.]+)\.rule\.protected_paths$/.exec(path);
  if (!match) {
    return undefined;
  }
  const check = policy.checks.find((item) => item.id === match[1]);
  if (!check?.rule || check.rule.type !== "protected_paths") {
    return undefined;
  }
  const classPaths = policy.class_paths ?? {};
  const seen = new Set<string>();
  for (const cls of check.rule.classes) {
    for (const prefix of classPaths[cls] ?? []) {
      seen.add(prefix);
    }
  }
  return [...seen].sort();
}

/** Resolve a policydiff setting path (e.g. checks.review.llm.prompt) in a PolicyDocument. */
export function policyValueAtPath(policy: PolicyDocument, path: string): unknown {
  const protectedPaths = policyRuleProtectedPaths(policy, path);
  if (protectedPaths !== undefined) {
    return protectedPaths;
  }
  let current: unknown = policy;
  for (const part of path.split(".")) {
    if (current === null || typeof current !== "object") {
      return undefined;
    }
    if (Array.isArray(current)) {
      const found = current.find(
        (item) =>
          typeof item === "object" &&
          item !== null &&
          (item as { id?: unknown }).id === part,
      );
      if (found === undefined) {
        return undefined;
      }
      current = found;
    } else {
      const record = current as Record<string, unknown>;
      if (!(part in record)) {
        return undefined;
      }
      current = record[part];
    }
  }
  return current;
}

export { textHasHiddenCharacters } from "../lib/text";

export function formatPolicyFullValue(value: unknown): string | null {
  if (value === undefined) {
    return null;
  }
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean" || value === null) {
    return String(value);
  }
  try {
    return JSON.stringify(value, null, 2) ?? String(value);
  } catch {
    return String(value);
  }
}

/**
 * Why Approve is disabled, or null when the text to approve is present.
 * Riskiness never disables Approve; only a missing diff or missing full policy
 * text needed for a changed prompt or rule check, a shortened value, or any
 * change omitted by the diff cap does.
 */
export function proposalApproveBlock(
  proposal: Proposal,
  policyState: ProposalPolicyState,
): string | null {
  if (proposal.action.action !== "policy.change") {
    return null;
  }
  const diff = proposalPolicyDiffLoaded(proposal);
  if (!diff) {
    return "The policy change summary did not load, so the text to approve is incomplete.";
  }
  if (!proposalDiffNeedsFullText(diff)) {
    return null;
  }
  if (
    policyState.kind !== "loaded" ||
    !proposalPolicyMatches(proposal, policyState.policy)
  ) {
    if (policyState.kind === "error") {
      return "The full policy text needed to review this change did not load.";
    }
    if (policyState.kind === "loading") {
      return "Loading the full policy text needed to review this change…";
    }
    return "The full policy text needed to review this change is not loaded.";
  }
  return null;
}

export type ProposalView =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "loaded"; proposal: Proposal };

export type ProposalInviteState =
  | { kind: "idle" }
  | { kind: "busy" }
  | { kind: "created"; invite: EnrollmentInvite }
  | { kind: "error"; message: string };

export type ProposalInviteAction =
  | { type: "start" }
  | { type: "created"; invite: EnrollmentInvite }
  | { type: "failed"; message: string }
  | { type: "dismiss" }
  | { type: "reset" };

/**
 * True while an invite request is in flight; Refresh, sign-out, shell navigation
 * and shell sign-out stay disabled until it settles so the one-time 201 URL is
 * never dropped by an unmount.
 */
export function proposalInviteBusy(state: ProposalInviteState): boolean {
  return state.kind === "busy";
}

/**
 * Component-only one-time invite state. Every transition away from "created"
 * drops the returned URL from state so it is never kept after dismissal,
 * refresh, proposal change, a new attempt or a failure.
 */
export function proposalInviteReducer(
  _state: ProposalInviteState,
  action: ProposalInviteAction,
): ProposalInviteState {
  switch (action.type) {
    case "start":
      return { kind: "busy" };
    case "created":
      return { kind: "created", invite: action.invite };
    case "failed":
      return { kind: "error", message: action.message };
    case "dismiss":
    case "reset":
      return { kind: "idle" };
  }
}

export type ProposalInviteFailure =
  | "unauthorized"
  | "refused"
  | "not-found"
  | "invalid-state"
  | "error";

export function classifyProposalInviteFailure(error: unknown): ProposalInviteFailure {
  if (error instanceof FlowError) {
    if (error.status === 401) {
      return "unauthorized";
    }
    if (error.status === 403) {
      return "refused";
    }
    if (error.status === 404) {
      return "not-found";
    }
    if (error.status === 409) {
      return "invalid-state";
    }
  }
  return "error";
}

function PolicyChangeDetails({
  proposal,
  policyState,
}: {
  proposal: Proposal;
  policyState: ProposalPolicyState;
}) {
  if (proposal.action.action !== "policy.change") {
    return null;
  }
  const diff = proposalPolicyDiffLoaded(proposal);
  if (!diff) {
    return (
      <section
        className="detail-section"
        data-testid={TEST_IDS.proposalDiff}
        aria-labelledby="proposal-diff-title"
      >
        <h3 id="proposal-diff-title">What changes</h3>
        <p className="warning-banner" role="status">
          Could not load the policy change summary. Approve stays disabled until it loads.
        </p>
      </section>
    );
  }
  const sentence = formatProposalEffectSentence(
    proposal.effect,
    diff.total_changes,
    proposal.applies_at,
    proposal.status,
  );
  const groups = groupProposalChanges(diff);
  const fullChanges = proposalFullTextChanges(diff);
  const needsFullText = proposalDiffNeedsFullText(diff);
  const loadedPolicy =
    policyState.kind === "loaded" && proposalPolicyMatches(proposal, policyState.policy)
      ? policyState.policy
      : null;
  const viewedFullChanges = fullChanges.map((change, index) => {
    if (!loadedPolicy) {
      return { change, index, before: null, after: null, unresolved: false };
    }
    const before = formatPolicyFullValue(policyValueAtPath(loadedPolicy.base, change.path));
    const after = formatPolicyFullValue(
      policyValueAtPath(loadedPolicy.proposed, change.path),
    );
    return {
      change,
      index,
      before,
      after,
      unresolved: before === null && after === null,
    };
  });
  const hasUnresolvedFullChange = viewedFullChanges.some((view) => view.unresolved);
  const omittedTotal = proposalDiffOmittedTotal(diff);
  const hasRuleChange = diff.changes.some((change) => policyChangePathIsRule(change.path));
  const showFullPolicies =
    loadedPolicy !== null && (omittedTotal > 0 || hasUnresolvedFullChange || hasRuleChange);
  const basePolicyText = loadedPolicy ? JSON.stringify(loadedPolicy.base, null, 2) : "";
  const proposedPolicyText = loadedPolicy ? JSON.stringify(loadedPolicy.proposed, null, 2) : "";
  const hasEgress = proposal.effect.egress || diff.changes.some((change) => change.egress);
  return (
    <>
      <section
        className="detail-section"
        data-testid={TEST_IDS.proposalDiff}
        aria-labelledby="proposal-diff-title"
      >
        <h3 id="proposal-diff-title">What changes</h3>
        <p data-testid={TEST_IDS.proposalEffect}>{sentence}</p>
        {hasEgress ? (
          <p
            className="warning-banner"
            role="status"
            data-testid={TEST_IDS.proposalEgressCallout}
          >
            Sends code or keys to a new destination.
          </p>
        ) : null}
        {omittedTotal > 0 ? (
          <p className="hint">
            Showing {diff.changes.length} of {diff.total_changes} changes (omitted:{" "}
            {diff.omitted.loosening} loosening, {diff.omitted.tightening} tightening,{" "}
            {diff.omitted.neutral} neutral).
          </p>
        ) : null}
        <div data-testid={TEST_IDS.proposalChanges}>
          {groups.length === 0 ? (
            <p className="status-text">No policy changes.</p>
          ) : (
            groups.map((group) => (
              <div key={group.key} className="proposal-change-group">
                <h4>{group.label}</h4>
                <ul className="plain-list">
                  {group.changes.map((change, index) => (
                    <li key={`${change.path}-${index}`} className="proposal-change">
                      <div>{change.summary}</div>
                      <div className="hint mono break-all">{change.path}</div>
                      <div className="proposal-change-values">
                        <div>
                          <span className="field-label">Before</span>{" "}
                          <code className="mono break-all">
                            {change.before === "" ? "(empty)" : change.before}
                          </code>
                        </div>
                        <div>
                          <span className="field-label">After</span>{" "}
                          <code className="mono break-all">
                            {change.after === "" ? "(empty)" : change.after}
                          </code>
                        </div>
                      </div>
                      {policyDiffChangeIsShortened(change) ? (
                        <p className="hint">Value shortened; see full text below.</p>
                      ) : null}
                    </li>
                  ))}
                </ul>
              </div>
            ))
          )}
        </div>
      </section>
      {needsFullText ? (
        <section
          className="detail-section"
          data-testid={TEST_IDS.proposalFullText}
          aria-labelledby="proposal-fulltext-title"
        >
          <h3 id="proposal-fulltext-title">Full text</h3>
          {policyState.kind === "loading" ? (
            <p className="status-text" role="status">
              Loading full policy text…
            </p>
          ) : null}
          {policyState.kind === "error" ? (
            <p className="warning-banner" role="status">
              {policyState.message}
            </p>
          ) : null}
          {policyState.kind === "loaded" && !loadedPolicy ? (
            <p className="warning-banner" role="status">
              The full policy text does not match this proposal.
            </p>
          ) : null}
          {loadedPolicy ? (
            <>
              {viewedFullChanges.map(({ change, index, before, after, unresolved }) => (
                <div key={`${change.path}-${index}`} className="proposal-full-change">
                  <h4>{change.summary}</h4>
                  <p className="hint mono break-all">{change.path}</p>
                  {unresolved ? (
                    <p className="hint">
                      This value is computed from other policy fields; the full old and new
                      policies are shown below.
                    </p>
                  ) : (
                    <>
                      <TextBlock text={before ?? "(not set)"} label="Old value (full)" />
                      {before !== null && textHasHiddenCharacters(before) ? (
                        <p className="warning-banner" role="status">
                          The old value contains hidden or direction-changing characters.
                        </p>
                      ) : null}
                      <TextBlock text={after ?? "(not set)"} label="New value (full)" />
                      {after !== null && textHasHiddenCharacters(after) ? (
                        <p className="warning-banner" role="status">
                          The new value contains hidden or direction-changing characters.
                        </p>
                      ) : null}
                    </>
                  )}
                </div>
              ))}
              {showFullPolicies ? (
                <>
                  {omittedTotal > 0 ? (
                    <p className="hint">
                      Some changes did not fit in the summary; the full old and new policies are
                      shown below.
                    </p>
                  ) : null}
                  {hasRuleChange ? (
                    <p className="hint">
                      Rule changes depend on class paths and other policy fields; the full old and
                      new policies are shown below.
                    </p>
                  ) : null}
                  {hasUnresolvedFullChange ? (
                    <p className="hint">
                      Some shortened values do not map to one policy field; the full old and new
                      policies are shown below.
                    </p>
                  ) : null}
                  <TextBlock text={basePolicyText} label="Full base policy (old)" />
                  {textHasHiddenCharacters(basePolicyText) ? (
                    <p className="warning-banner" role="status">
                      The full old policy contains hidden or direction-changing characters.
                    </p>
                  ) : null}
                  <TextBlock text={proposedPolicyText} label="Full proposed policy (new)" />
                  {textHasHiddenCharacters(proposedPolicyText) ? (
                    <p className="warning-banner" role="status">
                      The full new policy contains hidden or direction-changing characters.
                    </p>
                  ) : null}
                </>
              ) : null}
            </>
          ) : null}
        </section>
      ) : null}
    </>
  );
}

export interface ProposalScreenProps {
  view: ProposalView;
  session: Session;
  names?: Record<string, string> | null;
  busy?: boolean;
  error?: string | null;
  notice?: string | null;
  changed?: boolean;
  /** An answer was lost and the proposal hasn't been read since. */
  unconfirmed?: boolean;
  /** The last live read failed, so what is shown may be out of date. */
  stale?: boolean;
  inviteState?: ProposalInviteState;
  policyState?: ProposalPolicyState;
  keyContext?: KeyContext;
  now?: number;
  onApprove?: () => void;
  onCreateInvite?: () => void;
  onDismissInvite?: () => void;
  onRetry?: () => void;
  onRefresh?: () => void;
  onSignOut?: () => void;
  liveSlot?: ReactNode;
}

export function ProposalScreen({
  view,
  session,
  names = null,
  busy = false,
  error = null,
  notice = null,
  changed = false,
  unconfirmed = false,
  stale = false,
  inviteState = { kind: "idle" },
  policyState = { kind: "idle" },
  keyContext = { kind: "idle" },
  now = Date.now(),
  onApprove,
  onCreateInvite,
  onDismissInvite,
  onRetry,
  onRefresh,
  onSignOut,
  liveSlot,
}: ProposalScreenProps) {
  const refreshLocked = busy || proposalInviteBusy(inviteState);
  return (
    <section
      className="screen proposal-screen"
      data-testid={screenTestId(TEST_IDS.proposal, view.kind === "loaded")}
      aria-labelledby="proposal-title"
    >
      <div className="screen-heading">
        <div>
          <h2 id="proposal-title">Approve a change</h2>
        </div>
        <div className="screen-actions">
          {liveSlot}
          {onRefresh ? (
            <button
              type="button"
              className="button button-secondary"
              onClick={onRefresh}
              disabled={refreshLocked}
            >
              Refresh
            </button>
          ) : null}
        </div>
      </div>

      <StaleNote stale={stale && view.kind === "loaded"} />
      {view.kind === "loading" ? (
        <p className="status-text" role="status" data-testid={TEST_IDS.proposalLoading}>
          Loading proposal…
        </p>
      ) : null}
      {view.kind === "error" ? <ProblemBanner message={view.message} /> : null}

      {view.kind === "loaded" ? (
        <LoadedProposal
          proposal={view.proposal}
          session={session}
          names={names}
          busy={busy}
          error={error}
          notice={notice}
          changed={changed}
          unconfirmed={unconfirmed}
          inviteState={inviteState}
          policyState={policyState}
          keyContext={keyContext}
          now={now}
          onApprove={onApprove}
          onCreateInvite={onCreateInvite}
          onDismissInvite={onDismissInvite}
          onRetry={onRetry}
          onSignOut={onSignOut}
        />
      ) : null}
    </section>
  );
}

function LoadedProposal({
  proposal,
  session,
  names,
  busy,
  error,
  notice,
  changed,
  unconfirmed,
  inviteState,
  policyState,
  keyContext,
  now,
  onApprove,
  onCreateInvite,
  onDismissInvite,
  onRetry,
  onSignOut,
}: {
  proposal: Proposal;
  session: Session;
  names: Record<string, string> | null;
  busy: boolean;
  error: string | null;
  notice: string | null;
  changed: boolean;
  unconfirmed: boolean;
  inviteState: ProposalInviteState;
  policyState: ProposalPolicyState;
  keyContext: KeyContext;
  now: number;
  onApprove?: () => void;
  onCreateInvite?: () => void;
  onDismissInvite?: () => void;
  onRetry?: () => void;
  onSignOut?: () => void;
}) {
  const actionType = proposalActionType(proposal.action);
  const rows = proposalActionRows(proposal.action);
  const actionJson = proposalActionJson(proposal.action);
  const delayNote = proposalDelayNote(proposal);
  const includesFirstKey =
    proposal.action.action === "person.add" && proposal.action.first_key === true;
  const canApprove = proposal.status === "pending" && Boolean(onApprove);
  const approveBlock = proposalApproveBlock(proposal, policyState);
  const fullPolicy =
    policyState.kind === "loaded" && proposalPolicyMatches(proposal, policyState.policy)
      ? policyState.policy
      : null;
  const starterChoices = fullPolicy
    ? matchStarterChange(fullPolicy.base, fullPolicy.proposed, session.person.person_id)
    : null;
  const loadedDiff = proposalPolicyDiffLoaded(proposal);
  const effectSentence = loadedDiff
    ? formatProposalEffectSentence(
        proposal.effect,
        loadedDiff.total_changes,
        proposal.applies_at,
        proposal.status,
      )
    : actionType === "policy.change"
      ? "May loosen the gate."
      : formatActionEffectSentence(proposal.effect, proposal.applies_at, proposal.status);
  const showLooseningCallout = proposal.effect.kind === "loosening";
  const canCreateInvite =
    (actionType === "key.enroll" || includesFirstKey) &&
    proposal.status === "applied" &&
    Boolean(onCreateInvite);
  const invite = inviteState.kind === "created" ? inviteState.invite : null;
  const inviteBusy = proposalInviteBusy(inviteState);
  const navigationLocked = busy || inviteBusy;
  const remaining = Math.max(
    0,
    proposal.quorum.required_people - proposal.quorum.approved_people,
  );
  const quorum = (
    <>
      <div className="quorum-panel" data-testid={TEST_IDS.proposalQuorum}>
        <strong>
          {proposal.quorum.approved_people} / {proposal.quorum.required_people}
        </strong>{" "}
        people approved · {proposal.quorum.satisfied ? "satisfied" : "not yet satisfied"}
      </div>
      <p className="hint">If you started this change, your approval counts.</p>
    </>
  );

  const signers =
    proposal.approvals.length === 0 ? (
      <p className="status-text">No approvals recorded yet.</p>
    ) : (
      <div className="table-wrap">
        <table className="data-table approvals-table">
          <thead>
            <tr>
              <th scope="col">Person</th>
              <th scope="col">Signed at</th>
            </tr>
          </thead>
          <tbody>
            {proposal.approvals.map((approval) => (
              <tr key={`${approval.person_id}-${approval.credential_id}-${approval.seq}`}>
                <td>{personName(approval.person_id, names, session.person.person_id)}</td>
                <td>{formatTimestamp(approval.signed_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );

  const callouts = (
    <>
      {changed ? (
        <div className="warning-banner" role="status" data-testid="proposal-changed">
          This request changed. Reload the page before signing.
        </div>
      ) : null}
      <ProblemBanner message={error} />
      {notice ? (
        <div className="success-panel" role="status" data-testid={TEST_IDS.statusBanner}>
          {notice}
        </div>
      ) : null}
      {delayNote ? (
        <p className="warning-banner" role="status">
          {delayNote}
        </p>
      ) : null}
      {proposal.status === "applied" ? (
        <div className="success-panel">Proposal applied.</div>
      ) : null}
      {proposal.status === "expired" ? (
        <p className="status-text">This proposal expired before quorum was reached.</p>
      ) : null}
      {proposal.status === "superseded" ? (
        <p className="status-text">This proposal was superseded by a newer policy or change.</p>
      ) : null}
      {proposal.status === "rejected" ? (
        <p className="status-text">{proposalRejectedSentence(proposal, names)}</p>
      ) : null}
      {proposal.status === "approved" ? (
        <p className="status-text">
          Quorum is met; this proposal will apply automatically at the delay time above.
        </p>
      ) : null}
      {proposal.status === "pending" ? (
        <p className="hint">
          {remaining === 0
            ? "Waiting for admin approvals."
            : `Waiting for ${remaining} more admin approval${remaining === 1 ? "" : "s"}.`}
        </p>
      ) : null}
      {proposal.status === "pending" && approveBlock ? (
        <p
          className="warning-banner"
          role="status"
          data-testid={TEST_IDS.proposalApproveBlocked}
        >
          {approveBlock}
        </p>
      ) : null}
      {canApprove ? (
        <p>
          Approving uses a fresh WebAuthn assertion over the digest above with user verification
          required. The assertion must come from the key you signed in with.
        </p>
      ) : null}
    </>
  );

  const footer = (
    <>
      {showLooseningCallout ? (
        <div
          className="problem-banner danger-banner"
          role="status"
          data-testid={TEST_IDS.proposalLooseningCallout}
        >
          {effectSentence}
        </div>
      ) : null}
      {canApprove ? (
        <>
          <button
            type="button"
            className="button button-primary"
            data-testid={TEST_IDS.proposalApproveButton}
            onClick={onApprove}
            disabled={busy || Boolean(approveBlock) || changed || unconfirmed}
          >
            {busy ? "Waiting for your key…" : "Approve with your key"}
          </button>
          {approveBlock ? (
            <button
              type="button"
              className="button button-secondary"
              data-testid={TEST_IDS.proposalRetryButton}
              onClick={onRetry}
              disabled={busy}
            >
              Retry
            </button>
          ) : null}
        </>
      ) : null}
      {proposal.status === "pending" && !onApprove ? (
        <p className="status-text">This proposal is pending and waiting for admin approvals.</p>
      ) : null}
      {onSignOut ? (
        <p className="hint">
          Not your key?{" "}
          <button
            type="button"
            className="link-button"
            onClick={onSignOut}
            disabled={navigationLocked}
          >
            Sign out and sign in with a different key
          </button>
        </p>
      ) : null}
    </>
  );

  return (
    <>
      <div className="signing-layout">
        <div className="signing-main">
          <section className="detail-section" aria-labelledby="proposal-approving-title">
            <h3 id="proposal-approving-title">What you&apos;re approving</h3>
            <div className="release-status-row">
              <StatusBadge status={proposal.status} />
              <span>
                Action type: <span className="mono">{actionType}</span>
              </span>
              {actionType === "policy.change" ? (
                <Link to="/policy">View rules</Link>
              ) : null}
            </div>
            <ChangePeople
              proposal={proposal}
              policy={fullPolicy}
              names={names}
              keyContext={keyContext}
              session={session}
              now={now}
            />
            {actionType === "person.add" && proposal.status === "applied" && !includesFirstKey ? (
              <p>
                There is no invite link yet. Use New invite link on{" "}
                <Link to="/people">People</Link> to start one.
              </p>
            ) : null}
          </section>

          {canCreateInvite ? (
            <section className="detail-section" aria-labelledby="proposal-invite-title">
              <h3 id="proposal-invite-title">Enrollment invite</h3>
              {invite ? (
                <div className="invite-panel" data-testid={TEST_IDS.proposalInvitePanel}>
                  <div className="warning-banner" role="status">
                    This invite URL is shown once and is not stored or logged. Select and copy it
                    now; it expires at {formatTimestamp(invite.expires_at)} (15 minutes after
                    creation) and cannot be shown again.
                  </div>
                  <CopyField
                    value={invite.url}
                    label="One-time enrollment invite URL"
                    inputTestId={TEST_IDS.proposalInviteUrl}
                  />
                  <FieldList
                    fields={[
                      { label: "Invite ID", value: invite.invite_id, mono: true },
                      {
                        label: "Person",
                        value: invite.person.github_login || invite.person.person_id,
                      },
                      { label: "Expires (UTC)", value: formatTimestamp(invite.expires_at) },
                    ]}
                  />
                  <button
                    type="button"
                    className="button button-secondary"
                    data-testid={TEST_IDS.proposalInviteDismissButton}
                    onClick={onDismissInvite}
                    disabled={busy}
                  >
                    Dismiss
                  </button>
                </div>
              ) : (
                <>
                  <ProblemBanner message={inviteState.kind === "error" ? inviteState.message : null} />
                  <p>
                    {includesFirstKey
                      ? "This applied person proposal includes one first-key enrollment invite. The link works once and expires in 15 minutes. Create it when they are ready."
                      : "If this approval hasn't been used yet, it gives one invite link. The link works once and expires in 15 minutes. Create it when they are ready."}
                  </p>
                  {proposal.action.action === "key.enroll" &&
                  proposal.action.person_id === session.person.person_id ? (
                    <p>
                      If it hasn&apos;t been used, you can add the key on{" "}
                      {inviteBusy ? "My keys" : <Link to="/keys">My keys</Link>} instead, without a link.
                    </p>
                  ) : null}
                  <p className="hint">
                    The invite is shown once and is never stored or logged. If the link was already
                    used or expired, a new key.enroll approval is needed. Start it with New invite link
                    on {inviteBusy ? "People" : <Link to="/people">People</Link>}.
                  </p>
                  {inviteBusy ? (
                    <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
                      Enrollment invite creation is in progress. Refresh, sign out and navigation
                      are locked until it finishes so the one-time invite URL is not lost.
                    </p>
                  ) : null}
                  <button
                    type="button"
                    className="button button-primary"
                    data-testid={TEST_IDS.proposalInviteCreateButton}
                    onClick={onCreateInvite}
                    disabled={busy || inviteBusy}
                  >
                    {inviteBusy ? "Creating invite…" : "Create enrollment invite"}
                  </button>
                </>
              )}
            </section>
          ) : null}

          <PolicyChangeDetails proposal={proposal} policyState={policyState} />

          {starterChoices ? (
            <div data-testid={TEST_IDS.proposalStarterSummary}>
              <StarterSummary choices={starterChoices} />
              {proposal.status === "applied" ? (
                <p>
                  <Link to="/setup">Next: require the check on GitHub</Link>
                </p>
              ) : null}
            </div>
          ) : null}

          <section className="detail-section" aria-labelledby="proposal-action-title">
            <h3 id="proposal-action-title">Exact signed action fields</h3>
            <div className="table-wrap">
              <table className="data-table action-fields">
                <thead>
                  <tr>
                    <th scope="col">Field</th>
                    <th scope="col">Value</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row) => (
                    <tr key={row.label}>
                      <th scope="row">{row.label}</th>
                      <td className={row.mono ? "mono break-all" : undefined}>{row.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {includesFirstKey ? (
              <p className="hint">Includes first key: yes, one invite link.</p>
            ) : null}
            <TextBlock text={actionJson} label="Exact signed action (JSON)" className="action-json" />
            <FieldList
              fields={[
                { label: "Created (UTC)", value: formatTimestamp(proposal.created_at) },
                { label: "Applies at (UTC)", value: formatTimestamp(proposal.applies_at) },
                { label: "Expires at (UTC)", value: formatTimestamp(proposal.expires_at) },
              ]}
            />
          </section>

          <TechnicalDetails>
            <FieldList
              fields={[
                { label: "Proposal", value: proposal.proposal_id, mono: true },
                { label: "Created (UTC)", value: formatTimestamp(proposal.created_at) },
                { label: "Expires at (UTC)", value: formatTimestamp(proposal.expires_at) },
              ]}
            />
            {proposal.approvals.length > 0 ? (
              <div className="table-wrap">
                <table className="data-table signer-credentials-table">
                  <thead>
                    <tr>
                      <th scope="col">Person</th>
                      <th scope="col">Credential ID</th>
                      <th scope="col">Signed at</th>
                      <th scope="col">Seq</th>
                    </tr>
                  </thead>
                  <tbody>
                    {proposal.approvals.map((approval) => (
                      <tr key={`${approval.person_id}-${approval.credential_id}-${approval.seq}`}>
                        <td className="mono break-all">{approval.person_id}</td>
                        <td className="mono break-all">{approval.credential_id}</td>
                        <td>{formatTimestamp(approval.signed_at)}</td>
                        <td>{approval.seq}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </TechnicalDetails>
        </div>

        <SignPanel
          quorum={quorum}
          signers={signers}
          signedText={proposal.display}
          signedTextTestId={TEST_IDS.proposalDisplay}
          digest={proposal.digest}
          digestTestId={TEST_IDS.proposalDigest}
          callouts={callouts}
          footer={footer}
        />
      </div>
    </>
  );
}

export interface ProposalPageProps {
  client: ApiClient;
  webauthn: WebAuthnClient;
  storage?: StorageLike | null;
  session: Session;
  proposalId: string;
  onUnauthorized: () => void;
  onSignOut?: () => void;
  /** Reports whether an invite request is in flight so the app shell can lock navigation/sign-out. */
  onInviteBusyChange?: (busy: boolean) => void;
}

export function ProposalPage({
  client,
  webauthn,
  storage,
  session,
  proposalId,
  onUnauthorized,
  onSignOut,
  onInviteBusyChange,
}: ProposalPageProps) {
  const [view, setView] = useState<ProposalView>({ kind: "loading" });
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<SigningFailureLine | null>(null);
  // An answer was lost and no read of the proposal has succeeded since: the
  // signature may have counted, so nobody signs again until one does.
  const [unconfirmed, setUnconfirmed] = useState(false);
  const [stale, setStale] = useState(false);
  const [signed, setSigned] = useState(false);
  const [invite, setInvite] = useState<ProposalInviteState>({ kind: "idle" });
  const [policyState, setPolicyState] = useState<ProposalPolicyState>({ kind: "idle" });
  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);
  const { names, refreshNames } = usePeopleNames(client);
  const [changed, setChanged] = useState(false);
  const inviteSeq = useRef(0);
  const inviteInFlight = useRef(false);
  const loadSeq = useRef(0);
  const proposalRef = useRef<Proposal | null>(null);
  const inviteRef = useRef<ProposalInviteState>(invite);
  const loadingRef = useRef(false);
  const missedRef = useRef(false);
  const quietRef = useRef<(token: number) => Promise<void>>(async () => undefined);

  const gate = useMemo(
    () =>
      createRefreshGate((token) => quietRef.current(token), {
        isInviteShowing: () => inviteRef.current.kind === "created",
      }),
    [],
  );

  // The ref moves with the state, so the gate sees an invite before it renders.
  const dispatchInvite = useCallback((action: ProposalInviteAction) => {
    inviteRef.current = proposalInviteReducer(inviteRef.current, action);
    setInvite(inviteRef.current);
  }, []);

  const inviteBusy = proposalInviteBusy(invite);

  useEffect(() => {
    onInviteBusyChange?.(inviteBusy);
  }, [inviteBusy, onInviteBusyChange]);

  useEffect(
    () => () => {
      onInviteBusyChange?.(false);
    },
    [onInviteBusyChange],
  );

  // Whose key goes and whether it is their last one. Hints beside the signed
  // ids, so nothing waits for them and a failure only says so.
  const revoking =
    view.kind === "loaded" &&
    view.proposal.action.action === "key.revoke" &&
    view.proposal.status === "pending";
  const { keyContext, refreshKeyContext } = useRevokeFacts(liveClient, revoking);

  const loadPolicy = useCallback(
    async (proposal: Proposal, seq: number) => {
      if (proposal.action.action !== "policy.change") {
        setPolicyState({ kind: "idle" });
        return;
      }
      setPolicyState({ kind: "loading" });
      try {
        const policy = await loadProposalPolicy(proposal.proposal_id, { client });
        if (seq !== loadSeq.current) {
          return;
        }
        setPolicyState({ kind: "loaded", policy });
      } catch (err) {
        if (seq !== loadSeq.current) {
          return;
        }
        if (err instanceof FlowError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setPolicyState({ kind: "error", message: errorMessage(err) });
      }
    },
    [client, onUnauthorized],
  );

  const applyProposal = useCallback((next: Proposal) => {
    proposalRef.current = next;
    setStale(false);
    setView({ kind: "loaded", proposal: next });
  }, []);

  const personId = session.person.person_id;
  /** Applies a read that signs the same thing, and drops what it makes untrue. */
  const applyRead = useCallback(
    (before: Proposal, next: Proposal) => {
      const signedBy = (proposal: Proposal) =>
        proposal.approvals.some((approval) => approval.person_id === personId);
      const settled = next.status !== "pending" || (signedBy(next) && !signedBy(before));
      applyProposal(next);
      setUnconfirmed(false);
      setFailure((line) => failureAfterRead(line, "shown", settled));
    },
    [applyProposal, personId],
  );

  const load = useCallback(async () => {
    if (gate.isLocked()) {
      return;
    }
    const seq = ++loadSeq.current;
    gate.invalidate();
    proposalRef.current = null;
    loadingRef.current = true;
    missedRef.current = false;
    inviteSeq.current += 1;
    dispatchInvite({ type: "reset" });
    refreshNames();
    setView({ kind: "loading" });
    setChanged(false);
    setFailure(null);
    setUnconfirmed(false);
    setSigned(false);
    setPolicyState({ kind: "idle" });
    try {
      const proposal = await loadProposal(proposalId, { client });
      if (seq !== loadSeq.current) {
        return;
      }
      loadingRef.current = false;
      applyProposal(proposal);
      if (missedRef.current) {
        void gate.refresh();
      }
      await loadPolicy(proposal, seq);
    } catch (err) {
      if (seq !== loadSeq.current) {
        return;
      }
      loadingRef.current = false;
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setView({ kind: "error", message: gateErrorMessage(err) });
    }
  }, [
    client,
    proposalId,
    onUnauthorized,
    loadPolicy,
    applyProposal,
    dispatchInvite,
    gate,
    refreshNames,
  ]);

  useEffect(() => {
    void load();
  }, [load]);

  quietRef.current = async (token: number) => {
    if (loadingRef.current) {
      // The load may already have read older state; refetch when it settles.
      missedRef.current = true;
      return;
    }
    const current = proposalRef.current;
    if (!current) {
      return;
    }
    refreshNames();
    refreshKeyContext();
    try {
      const next = await loadProposal(proposalId, { client: liveClient });
      if (!gate.isCurrent(token)) {
        return;
      }
      if (!sameSigning(current, next)) {
        // Never swap what is being signed; keep the old view and block Sign.
        setChanged(true);
        setFailure((line) => failureAfterRead(line, "changed", false));
        return;
      }
      applyRead(current, next);
    } catch (err) {
      if (!gate.isCurrent(token)) {
        return;
      }
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
      }
      setFailure((line) => failureAfterRead(line, "failed", false));
      // Keep the old data on a quiet refresh failure, and say so.
      setStale(true);
    }
  };

  const liveStatus = useEvents({
    client,
    // Keys and people decide what revoking a key means, so they count too.
    eventTypes: [
      "proposal.*",
      "policy.version",
      "credential.enrolled",
      "credential.revoked",
      "person.*",
    ],
    onRefresh: () => gate.refresh(),
  });

  /** Reloads after a refused action and says what is on screen now. */
  const reloadAfterFailure = useCallback(
    async (current: Proposal): Promise<ReloadResult> => {
      const seq = ++loadSeq.current;
      try {
        const fresh = await loadProposal(proposalId, { client });
        if (seq !== loadSeq.current) {
          return "failed";
        }
        if (!sameSigning(current, fresh)) {
          setChanged(true);
          return "changed";
        }
        applyRead(current, fresh);
        await loadPolicy(fresh, seq);
        return "shown";
      } catch (reloadErr) {
        if (classifyProposalApprovalFailure(reloadErr) === "unauthorized") {
          onUnauthorized();
        }
        return "failed";
      }
    },
    [client, proposalId, onUnauthorized, applyRead, loadPolicy],
  );

  const onApprove = useCallback(async () => {
    if (
      view.kind !== "loaded" ||
      busy ||
      changed ||
      unconfirmed ||
      gate.isLocked() ||
      view.proposal.status !== "pending"
    ) {
      return;
    }
    const current = view.proposal;
    gate.lock();
    setBusy(true);
    setFailure(null);
    setSigned(false);
    try {
      const updated = await approveProposalFlow(current, { client, webauthn, storage });
      applyProposal(updated);
      setSigned(true);
    } catch (err) {
      if (classifyProposalApprovalFailure(err) === "unauthorized") {
        onUnauthorized();
        return;
      }
      const sf = signingFailure(err);
      // Says "the latest state is shown" only once it is.
      const failAndReload = async (message: string) => {
        setFailure({ kind: sf.kind, message });
        const reloaded = await reloadAfterFailure(current);
        setFailure({ kind: sf.kind, message, reloaded });
      };
      if (sf.kind === "unconfirmed") {
        setUnconfirmed(true);
        await failAndReload(sf.message);
      } else if (sf.kind === "refused") {
        setFailure({
          kind: sf.kind,
          message: `${sf.message} Your account or key is not allowed to approve this proposal. Sign out and sign in with a different key that can approve it.`,
        });
      } else if (sf.kind === "conflict") {
        await failAndReload(`This approval was already submitted (replay refused). ${sf.message}`);
      } else if (sf.kind === "invalid_state") {
        await failAndReload(`This proposal changed or is no longer open. ${sf.message}`);
      } else {
        setFailure({ kind: sf.kind, message: sf.message });
      }
    } finally {
      setBusy(false);
      gate.unlock();
    }
  }, [
    view,
    busy,
    changed,
    unconfirmed,
    client,
    webauthn,
    storage,
    onUnauthorized,
    applyProposal,
    reloadAfterFailure,
    gate,
  ]);

  const onCreateInvite = useCallback(async () => {
    if (view.kind !== "loaded" || invite.kind === "busy" || inviteInFlight.current) {
      return;
    }
    const current = view.proposal;
    const canInvite =
      current.action.action === "key.enroll" ||
      (current.action.action === "person.add" && current.action.first_key === true);
    if (!canInvite || current.status !== "applied") {
      return;
    }
    inviteInFlight.current = true;
    const seq = ++inviteSeq.current;
    gate.lock();
    dispatchInvite({ type: "start" });
    try {
      const created = await createEnrollInviteFlow(current.proposal_id, { client });
      if (seq !== inviteSeq.current) {
        return;
      }
      dispatchInvite({ type: "created", invite: created });
    } catch (err) {
      if (seq !== inviteSeq.current) {
        return;
      }
      const failure = classifyProposalInviteFailure(err);
      if (failure === "unauthorized") {
        dispatchInvite({ type: "reset" });
        onUnauthorized();
        return;
      }
      const message = errorMessage(err);
      if (failure === "refused") {
        dispatchInvite({
          type: "failed",
          message: `Your account is not allowed to create an enrollment invite for this proposal. ${message}`,
        });
      } else if (failure === "invalid-state") {
        const reloaded = await reloadAfterFailure(current);
        if (seq !== inviteSeq.current) {
          return;
        }
        dispatchInvite({
          type: "failed",
          message: withReloadResult(
            `No invite was created: an invite was already issued or used, a key may already have been added with this approval, the link expired, or this proposal is not applied. A new key.enroll approval is needed for a replacement link: start it with New invite link on People. ${message}`,
            reloaded,
          ),
        });
      } else if (failure === "not-found") {
        dispatchInvite({
          type: "failed",
          message: `This proposal was not found. ${message}`,
        });
      } else {
        dispatchInvite({ type: "failed", message });
      }
    } finally {
      inviteInFlight.current = false;
      gate.unlock();
    }
  }, [view, invite.kind, client, onUnauthorized, dispatchInvite, reloadAfterFailure, gate]);

  const onDismissInvite = useCallback(() => {
    inviteSeq.current += 1;
    dispatchInvite({ type: "dismiss" });
    // Updates were held back while the invite was on screen.
    void gate.refresh();
  }, [dispatchInvite, gate]);

  const onRefresh = useCallback(async () => {
    if (busy || proposalInviteBusy(invite) || inviteInFlight.current) {
      return;
    }
    await load();
  }, [busy, invite, load]);

  const onRetry = useCallback(async () => {
    if (view.kind !== "loaded") {
      return;
    }
    const current = view.proposal;
    if (current.action.action !== "policy.change") {
      return;
    }
    if (!proposalPolicyDiffLoaded(current)) {
      await load();
      return;
    }
    await loadPolicy(current, loadSeq.current);
  }, [view, load, loadPolicy]);

  const onSignOutGuarded = useCallback(() => {
    if (busy || proposalInviteBusy(invite) || inviteInFlight.current) {
      return;
    }
    onSignOut?.();
  }, [busy, invite, onSignOut]);

  return (
    <ProposalScreen
      view={view}
      session={session}
      names={names}
      busy={busy}
      error={failure ? withReloadResult(failure.message, failure.reloaded) : null}
      notice={signed && view.kind === "loaded" ? proposalApprovalNotice(view.proposal) : null}
      changed={changed}
      unconfirmed={unconfirmed}
      stale={stale}
      inviteState={invite}
      policyState={policyState}
      keyContext={keyContext}
      onApprove={() => void onApprove()}
      onCreateInvite={() => void onCreateInvite()}
      onDismissInvite={onDismissInvite}
      onRetry={() => void onRetry()}
      onRefresh={() => void onRefresh()}
      onSignOut={onSignOut ? onSignOutGuarded : undefined}
      liveSlot={<LiveStatus status={liveStatus} />}
    />
  );
}
