import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
import { ChangeBox, type ChangeButton } from "../components/ChangeBox";
import { ChangeConfirmation, type Reread } from "../components/ChangeConfirmation";
import { ChangePeople } from "../components/ChangePeople";
import { ChangeRisks } from "../components/ChangeRisks";
import { CopyField } from "../components/CopyField";
import { FieldList } from "../components/FieldList";
import { Link } from "../components/Link";
import { LIVE_UNHEALTHY_MESSAGE, LiveStatus } from "../components/LiveStatus";
import { ProblemBanner } from "../components/ProblemBanner";
import { RejectConfirmation } from "../components/RejectConfirmation";
import { SignedFields } from "../components/SignedFields";
import { StaleNote } from "../components/StaleNote";
import { StarterSummary } from "../components/StarterSummary";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { TextBlock } from "../components/TextBlock";
import { matchStarterChange } from "../policy/setup";
import { changeState, signedBy } from "../lib/changestate";
import { changeWords, knowsAction, proposalActionRows, revokedKey, type ChangeWords } from "../lib/changewords";
import { formatTimestamp, formatWhen } from "../lib/keystate";
import { unlistedChanges } from "../lib/policyleaves";
import {
  canBeRejected,
  leavesOffAdmins,
  OWN_KEY_GOES,
  OWN_PLACE_GOES,
  rejectLineAfterRead,
} from "../lib/rejectwords";
import { failureAfterRead, sameSigning, type SigningFailureLine } from "../lib/signing";
import { textHasHiddenCharacters } from "../lib/text";
import {
  createRefreshGate,
  LIVE_REQUEST_TIMEOUT_MS,
  useEvents,
  type LiveFeedStatus,
} from "../lib/useEvents";
import { usePeopleNames } from "../lib/usePeopleNames";
import { useRejectSigning, type RejectState } from "../lib/useRejectSigning";
import type { SigningStage } from "../lib/useReleaseSigning";
import { useRevokeFacts, type KeyContext } from "../lib/useRevokeFacts";
import { screenTestId, TEST_IDS } from "../testids";

export function proposalActionJson(action: Proposal["action"]): string {
  try {
    return JSON.stringify(action, null, 2) ?? "";
  } catch {
    return "";
  }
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
    diff.base_policy_hash !== proposal.action.base_policy_hash ||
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
    policy.base_policy_hash === proposal.action.base_policy_hash &&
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

/** No count: the gate's list and "Also in this change" overlap, so neither number is all of it. */
export function formatProposalEffectSentence(effect: ProposalEffect): string {
  return effect.kind === "loosening"
    ? "May loosen the gate."
    : effect.kind === "tightening"
      ? "Tightens the gate."
      : "No proven gate effect.";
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
  for (const cls of check.rule.classes ?? []) {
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
 * Why nobody may approve the change here now, or null when all of it is on the page.
 * Riskiness never disables Approve; not having all of the change does.
 */
export function proposalApproveBlock(
  proposal: Proposal,
  policyState: ProposalPolicyState,
): string | null {
  if (!knowsAction(proposal.action)) {
    return "This page doesn't know everything your key would sign, so it can't be approved here.";
  }
  if (proposal.action.action !== "policy.change") {
    return null;
  }
  if (!proposalPolicyDiffLoaded(proposal)) {
    return "The list of changes is missing or doesn't match. Approve stays off until all of the change has loaded.";
  }
  switch (policyState.kind) {
    case "loaded":
      return proposalPolicyMatches(proposal, policyState.policy)
        ? null
        : "The full text doesn't match this change, so it can't be approved here.";
    case "error":
      return "The full change didn't load. Approve stays off until all of it has loaded.";
    default:
      return "Loading the full change… Approve stays off until all of it has loaded.";
  }
}

/**
 * Whether the change takes away this admin's own key or admin place, so that the gate would
 * refuse their reject. "can't tell": a read failed, and then the gate decides. `keyOwner` is
 * whose key a key.revoke removes, once that is known; an owner never changes.
 */
export type OwnRemoval = "key" | "place" | "none" | "checking" | "can't tell";

export function ownRemoval(
  { action }: Pick<Proposal, "action">,
  policy: ProposalPolicy | null,
  policyState: ProposalPolicyState,
  keyContext: KeyContext,
  keyOwner: string | null,
  adminId: string,
): OwnRemoval {
  const unread = ({ kind }: ProposalPolicyState | KeyContext) =>
    kind === "idle" || kind === "loading" ? "checking" : "can't tell";
  switch (action.action) {
    case "policy.change":
      return policy ? (leavesOffAdmins(policy, adminId) ? "place" : "none") : unread(policyState);
    case "key.revoke":
      return keyOwner ? (keyOwner === adminId ? "key" : "none") : unread(keyContext);
    default:
      return "none";
  }
}

const OWN_REMOVAL_WORDS: Partial<Record<OwnRemoval, string>> = { key: OWN_KEY_GOES, place: OWN_PLACE_GOES };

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

function BeforeAfter({ before, after }: { before: string; after: string }) {
  return (
    <div className="proposal-change-values">
      <div>
        <span className="field-label">Before</span> <code className="mono break-all">{before}</code>
      </div>
      <div>
        <span className="field-label">After</span> <code className="mono break-all">{after}</code>
      </div>
    </div>
  );
}

/** True when both rules documents are open on the page, and not only under Technical details. */
function showsFullPolicies(diff: ProposalPolicyDiff, policy: ProposalPolicy): boolean {
  return (
    proposalDiffOmittedTotal(diff) > 0 ||
    diff.changes.some(({ path }) => policyChangePathIsRule(path)) ||
    proposalFullTextChanges(diff).some(
      ({ path }) =>
        policyValueAtPath(policy.base, path) === undefined &&
        policyValueAtPath(policy.proposed, path) === undefined,
    )
  );
}

/** Both rules documents in full, each with its own warning. */
function FullPolicies({ policy }: { policy: ProposalPolicy }) {
  return (
    <>
      {([["old", "base", policy.base], ["new", "proposed", policy.proposed]] as const).map(
        ([age, name, document]) => {
          const text = JSON.stringify(document, null, 2);
          return (
            <div key={age}>
              <TextBlock text={text} label={`Full ${name} policy (${age})`} />
              {textHasHiddenCharacters(text) ? (
                <p className="warning-banner" role="status">
                  The full {age} policy contains hidden or direction-changing characters.
                </p>
              ) : null}
            </div>
          );
        },
      )}
    </>
  );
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
          The list of changes is missing or doesn&apos;t match.
        </p>
      </section>
    );
  }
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
  const unlisted = loadedPolicy
    ? unlistedChanges(loadedPolicy.base, loadedPolicy.proposed, diff.changes)
    : [];
  return (
    <>
      <section
        className="detail-section"
        data-testid={TEST_IDS.proposalDiff}
        aria-labelledby="proposal-diff-title"
      >
        <h3 id="proposal-diff-title">What changes</h3>
        <p data-testid={TEST_IDS.proposalEffect}>
          {formatProposalEffectSentence(proposal.effect)}{" "}
          <Link to="/policy">View today&apos;s rules</Link>
        </p>
        {omittedTotal > 0 ? (
          <p className="hint">
            The gate&apos;s own list is cut short. It shows {diff.changes.length} of its{" "}
            {diff.total_changes} changes (omitted: {diff.omitted.loosening} loosening,{" "}
            {diff.omitted.tightening} tightening, {diff.omitted.neutral} neutral).
          </p>
        ) : null}
        <div data-testid={TEST_IDS.proposalChanges}>
          {groups.length === 0 ? (
            <p className="status-text">The gate&apos;s own list is empty.</p>
          ) : (
            groups.map((group) => (
              <div key={group.key} className="proposal-change-group">
                <h4>{group.label}</h4>
                <ul className="plain-list">
                  {group.changes.map((change, index) => (
                    <li key={`${change.path}-${index}`} className="proposal-change">
                      <div>{change.summary}</div>
                      <div className="hint mono break-all">{change.path}</div>
                      <BeforeAfter before={change.before || "(empty)"} after={change.after || "(empty)"} />
                      {policyDiffChangeIsShortened(change) ? (
                        <p className="hint">
                          {loadedPolicy ? "Value shortened; see full text below." : "Value shortened."}
                        </p>
                      ) : null}
                    </li>
                  ))}
                </ul>
              </div>
            ))
          )}
          {unlisted.length > 0 ? (
            <div className="proposal-change-group" data-testid={TEST_IDS.proposalUnlisted}>
              <h4>Also in this change</h4>
              <ul className="plain-list">
                {unlisted.map(({ path, before, after }) => (
                  <li key={path} className="proposal-change">
                    <div className="mono break-all">{path}</div>
                    <BeforeAfter before={before ?? "(not set)"} after={after ?? "(not set)"} />
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      </section>
      {needsFullText || !loadedPolicy ? (
        <section
          className="detail-section"
          data-testid={TEST_IDS.proposalFullText}
          aria-labelledby="proposal-fulltext-title"
        >
          <h3 id="proposal-fulltext-title">Full text</h3>
          {policyState.kind === "loading" ? (
            <p className="status-text" role="status">
              Loading the full change…
            </p>
          ) : null}
          {policyState.kind === "error" ? (
            <p className="warning-banner" role="status">
              {policyState.message}
            </p>
          ) : null}
          {policyState.kind === "loaded" && !loadedPolicy ? (
            <p className="warning-banner" role="status">
              The full text doesn&apos;t match this change.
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
              {showsFullPolicies(diff, loadedPolicy) ? (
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
                      Some values do not map to one policy field; the full old and new
                      policies are shown below.
                    </p>
                  ) : null}
                  <FullPolicies policy={loadedPolicy} />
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
  /** What the key confirmation, or a signature on its way, waits for. */
  stage?: SigningStage | null;
  failure?: SigningFailureLine | null;
  /** The key confirmation is open. */
  confirming?: boolean;
  /** How far the reader is with rejecting it. */
  reject?: RejectState;
  changed?: boolean;
  /** An answer was lost and the proposal hasn't been read since. */
  unconfirmed?: boolean;
  /** How the last live read went: after a failed one, what is shown may be out of date. */
  reread?: Reread;
  live?: LiveFeedStatus;
  inviteState?: ProposalInviteState;
  policyState?: ProposalPolicyState;
  keyContext?: KeyContext;
  now?: number;
  onApprove?: () => void;
  onConfirm?: () => void;
  onCloseConfirmation?: () => void;
  onReject?: () => void;
  onConfirmReject?: () => void;
  onCloseReject?: () => void;
  onCreateInvite?: () => void;
  onDismissInvite?: () => void;
  onRetry?: () => void;
  onRefresh?: () => void;
  onSignOut?: () => void;
}

export function ProposalScreen(props: ProposalScreenProps) {
  const { view, session, names = null, live = "connecting", reread = "ok", onRefresh } = props;
  const locked =
    Boolean(props.stage) ||
    Boolean(props.reject?.stage) ||
    proposalInviteBusy(props.inviteState ?? { kind: "idle" });
  const policy =
    view.kind === "loaded" &&
    props.policyState?.kind === "loaded" &&
    proposalPolicyMatches(view.proposal, props.policyState.policy)
      ? props.policyState.policy
      : null;
  const now = props.now ?? Date.now();
  const words =
    view.kind === "loaded"
      ? changeWords({
          proposal: view.proposal,
          policy,
          names,
          keyContext: props.keyContext ?? { kind: "idle" },
          session,
          now,
        })
      : null;
  return (
    <section
      className="screen pr-detail-screen proposal-screen"
      data-testid={screenTestId(TEST_IDS.proposal, view.kind === "loaded")}
      aria-labelledby="proposal-title"
    >
      <div className="screen-heading pr-detail-heading">
        <div className="pr-detail-heading-text">
          {words && view.kind === "loaded" ? (
            <p className="hint">
              {words.kind}. Suggested {formatWhen(view.proposal.created_at)}
            </p>
          ) : null}
          <h2 id="proposal-title" className="proposal-title">
            {words ? <bdi>{words.title}</bdi> : "Approve a change"}
          </h2>
        </div>
        <div className="screen-actions">
          <LiveStatus status={live} />
          {onRefresh ? (
            <button
              type="button"
              className="button button-secondary"
              onClick={onRefresh}
              disabled={locked}
            >
              Refresh
            </button>
          ) : null}
        </div>
      </div>

      <StaleNote stale={reread !== "ok" && view.kind === "loaded"} />
      {reread === "chain_invalid" && live !== "unhealthy" ? (
        <ProblemBanner message={LIVE_UNHEALTHY_MESSAGE} />
      ) : null}
      {view.kind === "loading" ? (
        <p className="status-text" role="status" data-testid={TEST_IDS.proposalLoading}>
          Loading proposal…
        </p>
      ) : null}
      {view.kind === "error" ? <ProblemBanner message={view.message} /> : null}

      {view.kind === "loaded" && words ? (
        <LoadedProposal
          {...props}
          proposal={view.proposal}
          words={words}
          policy={policy}
          now={now}
          names={names}
          live={live}
          reread={reread}
          locked={locked}
        />
      ) : null}
    </section>
  );
}

function LoadedProposal({
  proposal,
  words,
  policy,
  locked,
  session,
  names,
  now,
  live,
  reread,
  stage = null,
  failure = null,
  confirming = false,
  reject = { stage: null, begun: null },
  changed = false,
  unconfirmed = false,
  inviteState = { kind: "idle" },
  policyState = { kind: "idle" },
  keyContext = { kind: "idle" },
  onApprove,
  onConfirm,
  onCloseConfirmation,
  onReject,
  onConfirmReject,
  onCloseReject,
  onCreateInvite,
  onDismissInvite,
  onRetry,
  onSignOut,
}: ProposalScreenProps & {
  proposal: Proposal;
  words: ChangeWords;
  policy: ProposalPolicy | null;
  locked: boolean;
  now: number;
  names: Record<string, string> | null;
  live: LiveFeedStatus;
  reread: Reread;
}) {
  const { action } = proposal;
  const { person } = session;
  const approveRef = useRef<HTMLButtonElement>(null);
  const rejectRef = useRef<HTMLButtonElement>(null);
  const boxRef = useRef<HTMLElement>(null);
  // The reader's own name needs no answer.
  const state = changeState(proposal, person.person_id, { [person.person_id]: person.github_login, ...names }, now);
  const block = proposalApproveBlock(proposal, policyState);
  const starterChoices = policy
    ? matchStarterChange(policy.base, policy.proposed, person.person_id)
    : null;
  const diff = proposalPolicyDiffLoaded(proposal);
  const known = knowsAction(action);
  // Kept after a failed read of the keys: an owner never changes.
  const [keyOwner, setKeyOwner] = useState<string | null>(null);
  const owner = revokedKey(action, keyContext)?.person.person_id ?? keyOwner;
  if (owner !== keyOwner) {
    setKeyOwner(owner);
  }
  const mayReject = state.rejectable && person.roles.includes("admin");
  const removal = ownRemoval(proposal, policy, policyState, keyContext, owner, person.person_id);
  const rejectBlock = mayReject ? (OWN_REMOVAL_WORDS[removal] ?? null) : null;
  const buttons: ChangeButton[] = [];
  if (state.open && onApprove) {
    buttons.push({
      label:
        stage === null || confirming
          ? "Approve"
          : stage === "checking"
            ? "Checking the latest state…"
            : "Sending your signature…",
      variant: "primary",
      testId: TEST_IDS.proposalApproveButton,
      buttonRef: approveRef,
      onClick: onApprove,
      disabled: stage !== null || reject.stage !== null || block !== null || changed || unconfirmed,
    });
  }
  // Not being able to read or approve all of it is no reason to let it stand.
  if (mayReject && !rejectBlock && onReject) {
    buttons.push({
      label:
        reject.stage === null || reject.begun
          ? "Reject"
          : reject.stage === "starting"
            ? "Starting…"
            : reject.stage === "checking"
              ? "Checking the latest state…"
              : "Sending your signature…",
      variant: "secondary",
      testId: TEST_IDS.proposalRejectButton,
      buttonRef: rejectRef,
      onClick: onReject,
      disabled: stage !== null || reject.stage !== null || removal === "checking" || changed || unconfirmed,
    });
  }
  const failureText = failure ? withReloadResult(failure.message, failure.reloaded) : null;
  const signedText = (
    <>
      <TextBlock text={proposal.display} label="What a key signs" testId={TEST_IDS.proposalDisplay} />
      <SignedFields rows={proposalActionRows(action)} />
      <TextBlock
        text={proposalActionJson(action)}
        label="Exact signed action (JSON)"
        className="action-json"
      />
    </>
  );

  return (
    <>
      <p className="proposal-sentence" data-testid={TEST_IDS.proposalPeopleSentence}>
        {words.sentence}
      </p>
      <ChangeRisks words={words} />
      <div className="pr-detail-layout">
        <ChangeBox
          proposal={proposal}
          state={state}
          names={names}
          personId={person.person_id}
          block={block}
          // Reading the rules again would hold up what the gate is asked about them.
          onRetry={known && !locked ? onRetry : undefined}
          rejectBlock={rejectBlock}
          changed={changed}
          error={confirming || reject.begun ? null : failureText}
          buttons={buttons}
          onSwitchKey={locked ? undefined : onSignOut}
          boxRef={boxRef}
        />
        <div className="pr-detail-main">
          {known ? null : (
            <section className="detail-section" aria-labelledby="proposal-full-title">
              <h3 id="proposal-full-title">What a key would sign</h3>
              {signedText}
            </section>
          )}
          <ChangePeople
            proposal={proposal}
            policy={policy}
            names={names}
            keyContext={keyContext}
            session={session}
          />
          {starterChoices ? (
            <div data-testid={TEST_IDS.proposalStarterSummary}>
              <StarterSummary choices={starterChoices} />
              <p className="hint">These lines are about the rules in this change. Today&apos;s rules may differ.</p>
              {proposal.status === "applied" ? (
                <p>
                  <Link to="/setup">Setup: require the check on GitHub</Link>
                </p>
              ) : null}
            </div>
          ) : null}
          <PolicyChangeDetails proposal={proposal} policyState={policyState} />
          <InviteSection
            proposal={proposal}
            session={session}
            inviteState={inviteState}
            onCreateInvite={onCreateInvite}
            onDismissInvite={onDismissInvite}
          />

          <TechnicalDetails>
            {known ? signedText : null}
            <FieldList
              fields={[
                { label: "Digest", value: proposal.digest, mono: true, testId: TEST_IDS.proposalDigest },
                { label: "Proposal", value: proposal.proposal_id, mono: true },
                { label: "Created (UTC)", value: formatTimestamp(proposal.created_at) },
                { label: "Applies at (UTC)", value: formatTimestamp(proposal.applies_at) },
                { label: "Expires at (UTC)", value: formatTimestamp(proposal.expires_at) },
              ]}
            />
            {policy && !(diff && showsFullPolicies(diff, policy)) ? <FullPolicies policy={policy} /> : null}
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
                      <tr key={approval.seq}>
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
      </div>
      {confirming ? (
        <ChangeConfirmation
          proposal={proposal}
          words={words}
          state={state}
          session={session}
          block={block}
          changed={changed}
          reread={reread}
          live={live}
          stage={stage}
          failure={failure}
          unconfirmed={unconfirmed}
          onConfirm={() => onConfirm?.()}
          onClose={() => onCloseConfirmation?.()}
          returnFocus={() =>
            approveRef.current?.disabled === false ? approveRef.current : boxRef.current
          }
        />
      ) : null}
      {reject.begun ? (
        <RejectConfirmation
          proposal={proposal}
          words={words}
          state={state}
          begun={reject.begun}
          stage={reject.stage}
          login={person.github_login}
          changed={changed}
          reread={reread}
          live={live}
          error={failureText}
          onConfirm={() => onConfirmReject?.()}
          onClose={() => onCloseReject?.()}
          returnFocus={() =>
            rejectRef.current?.disabled === false ? rejectRef.current : boxRef.current
          }
        />
      ) : null}
    </>
  );
}

/**
 * How somebody gets another link. It names the people for whom People has the button
 * (personStatus "no-link" and "no-key"), because no answer here says how this one stands.
 */
function AnotherLink({ linked }: { linked: boolean }) {
  return (
    <>
      Another link needs a new approval. An admin can suggest one on{" "}
      {linked ? <Link to="/people">People</Link> : "People"}: New invite link is there for somebody
      with no open link and no usable or waiting key.
    </>
  );
}

/**
 * The conditions of the gate's CreateEnrollInvite. No answer says whether the link was made
 * or used, or what the rules ask now, so these say when the gate makes one, not that it will.
 */
const LINK_CONDITIONS = {
  firstKey:
    "This change covers one invite link for their first key. The gate makes it only once, only for an admin, and only if they never had a key. It makes none if the rules now ask for a second approval.",
  newKey:
    "This change is for one new key. The gate makes one invite link for it, only once, only for an admin or the person it is for, and only if no key was added with it yet.",
};

/** The one invite link that some applied changes give; nothing for the others. */
function InviteSection({
  proposal,
  session,
  inviteState,
  onCreateInvite,
  onDismissInvite,
}: Pick<ProposalScreenProps, "session" | "onCreateInvite" | "onDismissInvite"> & {
  proposal: Proposal;
  inviteState: ProposalInviteState;
}) {
  const { action } = proposal;
  if (proposal.status !== "applied" || !knowsAction(action)) {
    return null;
  }
  const includesFirstKey = action.action === "person.add" && action.first_key === true;
  if (action.action === "person.add" && !includesFirstKey) {
    return (
      <p>
        This change covers no invite link. <AnotherLink linked />
      </p>
    );
  }
  if ((action.action !== "key.enroll" && !includesFirstKey) || !onCreateInvite) {
    return null;
  }
  const inviteBusy = proposalInviteBusy(inviteState);
  const invite = inviteState.kind === "created" ? inviteState.invite : null;
  return (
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
          >
            Dismiss
          </button>
        </div>
      ) : (
        <>
          <ProblemBanner message={inviteState.kind === "error" ? inviteState.message : null} />
          <p>
            {includesFirstKey ? LINK_CONDITIONS.firstKey : LINK_CONDITIONS.newKey} The link works once
            and runs out 15 minutes after it is made.
          </p>
          {action.action === "key.enroll" &&
          action.person_id === session.person.person_id ? (
            <p>
              {inviteBusy ? "My keys" : <Link to="/keys">My keys</Link>} can use this change too, without
              a link, unless it was already used or the key you signed in with is still waiting.
            </p>
          ) : null}
          <p className="hint">
            The invite is shown once and is never stored or logged. <AnotherLink linked={!inviteBusy} />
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
            disabled={inviteBusy}
          >
            {inviteBusy ? "Creating invite…" : "Create enrollment invite"}
          </button>
        </>
      )}
    </section>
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
  const [stage, setStage] = useState<SigningStage | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [failure, setFailure] = useState<SigningFailureLine | null>(null);
  // An answer was lost and no read of the proposal has succeeded since: the
  // signature may have counted, so nobody signs again until one does.
  const [unconfirmed, setUnconfirmed] = useState(false);
  const [reread, setReread] = useState<Reread>("ok");
  /** Raised when a time passes that the words depend on. */
  const [tick, setTick] = useState(0);
  const [invite, setInvite] = useState<ProposalInviteState>({ kind: "idle" });
  const [policyState, setPolicyState] = useState<ProposalPolicyState>({ kind: "idle" });
  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);
  const { names, refreshNames } = usePeopleNames(client);
  const [changed, setChanged] = useState(false);
  /** One key prompt and the signature it sends; null once it has ended or was left. */
  const attemptRef = useRef<{ controller: AbortController; sent: boolean } | null>(null);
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

  // Leaving the page closes an open key prompt, and a key touched after that sends nothing.
  useEffect(
    () => () => {
      const attempt = attemptRef.current;
      attemptRef.current = null;
      if (attempt && !attempt.sent) {
        attempt.controller.abort();
      }
    },
    [],
  );

  // Whose key goes and whether it is their last one. Hints beside the signed
  // ids, so nothing waits for them and a failure only says so.
  const revoking = view.kind === "loaded" && view.proposal.action.action === "key.revoke";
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
    setReread("ok");
    setView({ kind: "loaded", proposal: next });
  }, []);

  const personId = session.person.person_id;
  /** Applies a read that signs the same thing, and drops what it makes untrue. */
  const applyRead = useCallback(
    (before: Proposal, next: Proposal) => {
      const settled =
        next.status !== "pending" || (signedBy(next, personId) && !signedBy(before, personId));
      applyProposal(next);
      setUnconfirmed(false);
      setFailure((line) =>
        line?.reject ? rejectLineAfterRead(line, next, personId) : failureAfterRead(line, "shown", settled),
      );
    },
    [applyProposal, personId],
  );

  const resetRejectRef = useRef<() => void>(() => undefined);
  const load = useCallback(async () => {
    if (gate.isLocked()) {
      return;
    }
    resetRejectRef.current();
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
    setConfirming(false);
    setReread("ok");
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
      setReread(err instanceof FlowError && err.code === "chain_invalid" ? "chain_invalid" : "failed");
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

  // No event says that a change ran out or is due, so read it again just after that. A gate
  // whose clock is behind, or that hasn't applied it yet, is asked again a little later.
  const open = view.kind === "loaded" ? view.proposal : null;
  useEffect(() => {
    if (open?.status !== "pending" && open?.status !== "approved") {
      return;
    }
    const now = Date.now();
    const times = [Date.parse(open.applies_at)];
    if (open.status === "pending") {
      times.push(Date.parse(open.expires_at));
    }
    const waits = times.filter((time) => time > now).map((time) => time - now + 1000);
    // The last one is when the status should have changed.
    if (times.at(-1)! <= now) {
      waits.push(30_000);
    }
    const timer = setTimeout(
      () => {
        setTick((count) => count + 1);
        void gate.refresh();
      },
      Math.min(...waits, 2_000_000_000),
    );
    return () => clearTimeout(timer);
  }, [open, tick, gate]);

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
        return "shown";
      } catch (reloadErr) {
        if (classifyProposalApprovalFailure(reloadErr) === "unauthorized") {
          onUnauthorized();
        }
        return "failed";
      }
    },
    [client, proposalId, onUnauthorized, applyRead],
  );

  const reject = useRejectSigning({
    client,
    webauthn,
    personId,
    gate,
    shown: () => proposalRef.current,
    latest: () => {
      const current = proposalRef.current;
      return current && canBeRejected(current.status) && !changed && !unconfirmed ? current : null;
    },
    take: (before, after) => (sameSigning(before, after) ? applyRead(before, after) : setChanged(true)),
    reread: reloadAfterFailure,
    say: setFailure,
    onLost: () => setUnconfirmed(true),
    onUnauthorized,
  });
  resetRejectRef.current = reject.reset;

  const onConfirm = async () => {
    const current = proposalRef.current;
    if (
      view.kind !== "loaded" ||
      !current ||
      // An answer that arrived but isn't drawn yet: never sign what isn't on screen.
      view.proposal !== current ||
      attemptRef.current ||
      changed ||
      unconfirmed ||
      reject.stage !== null ||
      gate.isLocked() ||
      !changeState(current, personId, null, Date.now()).open ||
      proposalApproveBlock(current, policyState) !== null
    ) {
      return;
    }
    const attempt = { controller: new AbortController(), sent: false };
    attemptRef.current = attempt;
    // After every await: an attempt that has ended may touch neither the state nor the gate.
    const isCurrent = () => attemptRef.current === attempt;
    gate.lock();
    setStage("prompt");
    setFailure(null);
    try {
      const updated = await approveProposalFlow(current, {
        client,
        webauthn,
        storage,
        signal: attempt.controller.signal,
        onSending: () => {
          attempt.sent = true;
          setStage("sending");
        },
      });
      if (!isCurrent()) {
        return;
      }
      if (sameSigning(current, updated)) {
        applyRead(current, updated);
        setConfirming(false);
      } else {
        setChanged(true);
      }
    } catch (err) {
      const failed = signingFailure(err);
      if (failed.kind === "unauthorized") {
        onUnauthorized();
        return;
      }
      if (!isCurrent()) {
        return;
      }
      const { kind } = failed;
      const message =
        kind === "refused"
          ? `${failed.message} Your account or key is not allowed to approve this proposal. To try a different key, sign out and sign in with it.`
          : kind === "conflict"
            ? `This approval was already submitted (replay refused). ${failed.message}`
            : kind === "invalid_state"
              ? `This proposal changed or is no longer open. ${failed.message}`
              : failed.message;
      setFailure({ kind, message });
      if (kind === "unconfirmed" || kind === "conflict" || kind === "invalid_state") {
        setUnconfirmed(kind === "unconfirmed");
        setStage("checking");
        // Says "the latest state is shown" only once it is.
        const reloaded = await reloadAfterFailure(current);
        if (isCurrent()) {
          setFailure({ kind, message, reloaded });
        }
      }
    } finally {
      if (isCurrent()) {
        attemptRef.current = null;
        setStage(null);
        gate.unlock();
      }
    }
  };

  const onCloseConfirmation = () => {
    const attempt = attemptRef.current;
    if (attempt && !attempt.sent) {
      // Don't wait for the prompt: some browsers never settle it.
      attemptRef.current = null;
      attempt.controller.abort();
      setStage(null);
      gate.unlock();
    }
    // A signature that was sent still arrives, and then the box says what came of it.
    setConfirming(false);
  };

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
          message: `No invite link was made: the gate refused your account. ${message}`,
        });
      } else if (failure === "invalid-state") {
        // Applied is final and says nothing about the link, so there is nothing to read again.
        dispatchInvite({
          type: "failed",
          message: `No invite link was made: the gate said that this change can't give one. ${message}`,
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
  }, [view, invite.kind, client, onUnauthorized, dispatchInvite, gate]);

  const onDismissInvite = useCallback(() => {
    inviteSeq.current += 1;
    dispatchInvite({ type: "dismiss" });
    // Updates were held back while the invite was on screen.
    void gate.refresh();
  }, [dispatchInvite, gate]);

  const busy = stage !== null || reject.stage !== null;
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
      stage={stage}
      failure={failure}
      confirming={confirming}
      reject={reject}
      changed={changed}
      unconfirmed={unconfirmed}
      reread={reread}
      live={liveStatus}
      inviteState={invite}
      policyState={policyState}
      keyContext={keyContext}
      onApprove={() => {
        if (reject.stage || reject.begun) {
          return;
        }
        setFailure(null);
        setConfirming(true);
      }}
      onConfirm={() => void onConfirm()}
      onCloseConfirmation={onCloseConfirmation}
      onReject={() => void (confirming || stage ? undefined : reject.start())}
      onConfirmReject={() => void reject.confirm()}
      onCloseReject={reject.close}
      onCreateInvite={() => void onCreateInvite()}
      onDismissInvite={onDismissInvite}
      onRetry={() => void onRetry()}
      onRefresh={() => void onRefresh()}
      onSignOut={onSignOut ? onSignOutGuarded : undefined}
    />
  );
}
