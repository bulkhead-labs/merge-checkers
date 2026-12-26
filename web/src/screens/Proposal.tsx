import { useCallback, useEffect, useReducer, useRef, useState } from "react";
import type { ApiClient, EnrollmentInvite, Proposal, Session } from "../api/client";
import {
  approveProposalFlow,
  createEnrollInviteFlow,
  errorMessage,
  FlowError,
  loadProposal,
  type StorageLike,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { FieldList } from "../components/FieldList";
import { ProblemBanner } from "../components/ProblemBanner";
import { StatusBadge } from "../components/StatusBadge";
import { TextBlock } from "../components/TextBlock";
import { TEST_IDS } from "../testids";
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

export function proposalApprovalNotice(updated: Proposal): string {
  if (updated.status === "applied") {
    return "Approval recorded — proposal applied.";
  }
  if (updated.status === "approved") {
    return `Approval recorded — quorum met; applies at ${formatTimestamp(updated.applies_at)} after quorum; awaiting delay.`;
  }
  if (updated.status === "superseded" || updated.status === "expired") {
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

export interface ProposalScreenProps {
  view: ProposalView;
  session: Session;
  busy?: boolean;
  error?: string | null;
  notice?: string | null;
  inviteState?: ProposalInviteState;
  onApprove?: () => void;
  onCreateInvite?: () => void;
  onDismissInvite?: () => void;
  onRefresh?: () => void;
  onSignOut?: () => void;
}

export function ProposalScreen({
  view,
  session,
  busy = false,
  error = null,
  notice = null,
  inviteState = { kind: "idle" },
  onApprove,
  onCreateInvite,
  onDismissInvite,
  onRefresh,
  onSignOut,
}: ProposalScreenProps) {
  const refreshLocked = busy || proposalInviteBusy(inviteState);
  return (
    <section
      className="screen proposal-screen"
      data-testid={TEST_IDS.proposal}
      aria-labelledby="proposal-title"
    >
      <div className="screen-heading">
        <div>
          <h2 id="proposal-title">Proposal approval</h2>
          {view.kind === "loaded" ? (
            <p className="hint mono break-all">{view.proposal.proposal_id}</p>
          ) : null}
        </div>
        {onRefresh ? (
          <button
            type="button"
            className="button-secondary"
            onClick={onRefresh}
            disabled={refreshLocked}
          >
            Refresh
          </button>
        ) : null}
      </div>

      {view.kind === "loading" ? (
        <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
          Loading proposal…
        </p>
      ) : null}
      {view.kind === "error" ? <ProblemBanner message={view.message} /> : null}

      {view.kind === "loaded" ? (
        <LoadedProposal
          proposal={view.proposal}
          session={session}
          busy={busy}
          error={error}
          notice={notice}
          inviteState={inviteState}
          onApprove={onApprove}
          onCreateInvite={onCreateInvite}
          onDismissInvite={onDismissInvite}
          onSignOut={onSignOut}
        />
      ) : null}
    </section>
  );
}

function LoadedProposal({
  proposal,
  session,
  busy,
  error,
  notice,
  inviteState,
  onApprove,
  onCreateInvite,
  onDismissInvite,
  onSignOut,
}: {
  proposal: Proposal;
  session: Session;
  busy: boolean;
  error: string | null;
  notice: string | null;
  inviteState: ProposalInviteState;
  onApprove?: () => void;
  onCreateInvite?: () => void;
  onDismissInvite?: () => void;
  onSignOut?: () => void;
}) {
  const actionType = proposalActionType(proposal.action);
  const rows = proposalActionRows(proposal.action);
  const actionJson = proposalActionJson(proposal.action);
  const delayNote = proposalDelayNote(proposal);
  const canApprove = proposal.status === "pending" && Boolean(onApprove);
  const canCreateInvite =
    actionType === "key.enroll" &&
    proposal.status === "applied" &&
    Boolean(onCreateInvite);
  const invite = inviteState.kind === "created" ? inviteState.invite : null;
  const inviteBusy = proposalInviteBusy(inviteState);
  const navigationLocked = busy || inviteBusy;
  const remaining = Math.max(
    0,
    proposal.quorum.required_people - proposal.quorum.approved_people,
  );
  return (
    <>
      <div className="release-status-row">
        <StatusBadge status={proposal.status} />
        <span>
          Action type: <span className="mono">{actionType}</span>
        </span>
      </div>
      <ProblemBanner message={error} />
      {notice ? (
        <div className="success-panel" role="status" data-testid={TEST_IDS.statusBanner}>
          {notice}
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
        <TextBlock text={actionJson} label="Exact signed action (JSON)" className="action-json" />
        <FieldList
          fields={[
            {
              label: "Digest",
              value: proposal.digest,
              mono: true,
              testId: TEST_IDS.proposalDigest,
            },
            { label: "Created (UTC)", value: formatTimestamp(proposal.created_at) },
            { label: "Applies at (UTC)", value: formatTimestamp(proposal.applies_at) },
            { label: "Expires at (UTC)", value: formatTimestamp(proposal.expires_at) },
          ]}
        />
      </section>

      <section className="detail-section" aria-labelledby="proposal-display-title">
        <h3 id="proposal-display-title">Display text</h3>
        <TextBlock
          text={proposal.display}
          label="What you are signing"
          testId={TEST_IDS.proposalDisplay}
        />
        <p className="hint">
          This is the server's plain-text display of the exact change. Policy changes are never rendered as HTML
          here; check the exact signed action fields and digest before approving.
        </p>
      </section>

      <section className="detail-section" aria-labelledby="proposal-quorum-title">
        <h3 id="proposal-quorum-title">Quorum and approvals</h3>
        <div className="quorum-panel" data-testid={TEST_IDS.proposalQuorum}>
          <strong>
            {proposal.quorum.approved_people} / {proposal.quorum.required_people}
          </strong>{" "}
          people approved · {proposal.quorum.satisfied ? "satisfied" : "not yet satisfied"}
        </div>
        <p className="hint">If you started this change, your approval counts.</p>
        {proposal.approvals.length === 0 ? (
          <p className="status-text">No approvals recorded yet.</p>
        ) : (
          <div className="table-wrap">
            <table className="data-table approvals-table">
              <thead>
                <tr>
                  <th scope="col">Person</th>
                  <th scope="col">Credential ID</th>
                  <th scope="col">Signed at</th>
                  <th scope="col">Seq</th>
                </tr>
              </thead>
              <tbody>
                {proposal.approvals.map((approval) => {
                  const isYou = approval.person_id === session.person.person_id;
                  return (
                    <tr key={`${approval.person_id}-${approval.credential_id}-${approval.seq}`}>
                      <td className="mono break-all">
                        {approval.person_id}
                        {isYou ? " (You)" : ""}
                      </td>
                      <td className="mono break-all">{approval.credential_id}</td>
                      <td>{formatTimestamp(approval.signed_at)}</td>
                      <td>{approval.seq}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {delayNote ? (
          <p className="warning-banner" role="status">
            {delayNote}
          </p>
        ) : null}
        {proposal.status === "pending" ? (
          <p className="hint">
            {remaining === 0
              ? "Waiting for admin approvals."
              : `Waiting for ${remaining} more admin approval${remaining === 1 ? "" : "s"}.`}
          </p>
        ) : null}
        {proposal.status === "applied" ? (
          <div className="success-panel">Proposal applied.</div>
        ) : null}
        {proposal.status === "expired" ? (
          <p className="status-text">This proposal expired before quorum was reached.</p>
        ) : null}
        {proposal.status === "superseded" ? (
          <p className="status-text">
            This proposal was superseded by a newer policy or change.
          </p>
        ) : null}
      </section>

      {canCreateInvite ? (
        <section className="detail-section" aria-labelledby="proposal-invite-title">
          <h3 id="proposal-invite-title">Enrollment invite</h3>
          {invite ? (
            <div className="invite-panel" data-testid={TEST_IDS.proposalInvitePanel}>
              <div className="warning-banner" role="status">
                This invite URL is shown once and is not stored or logged. Select and copy it now; it expires at{" "}
                {formatTimestamp(invite.expires_at)} (15 minutes after creation) and cannot be shown again.
              </div>
              <TextBlock
                text={invite.url}
                label="One-time enrollment invite URL"
                testId={TEST_IDS.proposalInviteUrl}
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
                className="button-secondary"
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
                This applied key enrollment proposal can authorize one enrollment invite. The invite is shown once,
                is never stored or logged, and expires after 15 minutes.
              </p>
              {inviteBusy ? (
                <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
                  Enrollment invite creation is in progress. Refresh, sign out and navigation are locked until it
                  finishes so the one-time invite URL is not lost.
                </p>
              ) : null}
              <button
                type="button"
                className="button-primary"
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

      <section className="detail-section" aria-labelledby="proposal-sign-title">
        <h3 id="proposal-sign-title">Approve</h3>
        {canApprove ? (
          <>
            <p>
              Approving uses a fresh WebAuthn assertion over the digest above with user verification required.
              The assertion must come from the key you signed in with.
            </p>
            <button
              type="button"
              className="button-primary"
              data-testid={TEST_IDS.proposalApproveButton}
              onClick={onApprove}
              disabled={busy}
            >
              {busy ? "Waiting for your key…" : "Approve with your key"}
            </button>
          </>
        ) : null}
        {proposal.status === "pending" && !onApprove ? (
          <p className="status-text">This proposal is pending and waiting for admin approvals.</p>
        ) : null}
        {proposal.status === "approved" ? (
          <p className="status-text">
            Quorum is met; this proposal will apply automatically at the delay time above.
          </p>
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
      </section>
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
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [invite, dispatchInvite] = useReducer(proposalInviteReducer, { kind: "idle" });
  const inviteSeq = useRef(0);
  const inviteInFlight = useRef(false);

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

  const load = useCallback(async () => {
    inviteSeq.current += 1;
    dispatchInvite({ type: "reset" });
    setView({ kind: "loading" });
    try {
      const proposal = await loadProposal(proposalId, { client });
      setView({ kind: "loaded", proposal });
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setView({ kind: "error", message: errorMessage(err) });
    }
  }, [client, proposalId, onUnauthorized]);

  useEffect(() => {
    void load();
  }, [load]);

  const onApprove = useCallback(async () => {
    if (view.kind !== "loaded" || busy || view.proposal.status !== "pending") {
      return;
    }
    const current = view.proposal;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await approveProposalFlow(current, { client, webauthn, storage });
      setView({ kind: "loaded", proposal: updated });
      setNotice(proposalApprovalNotice(updated));
    } catch (err) {
      const failure = classifyProposalApprovalFailure(err);
      if (failure === "unauthorized") {
        onUnauthorized();
        return;
      }
      const message = errorMessage(err);
      if (failure === "refused") {
        setError(
          `${message} Your account or key is not allowed to approve this proposal. Sign out and sign in with a different key that can approve it.`,
        );
      } else if (failure === "conflict") {
        setError(`This approval was already submitted (replay refused). ${message}`);
      } else if (failure === "invalid-state") {
        setError(`This proposal changed or is no longer open; the latest state is shown. ${message}`);
        try {
          const fresh = await loadProposal(proposalId, { client });
          setView({ kind: "loaded", proposal: fresh });
        } catch (reloadErr) {
          if (classifyProposalApprovalFailure(reloadErr) === "unauthorized") {
            onUnauthorized();
            return;
          }
          setError(message);
        }
      } else {
        setError(message);
      }
    } finally {
      setBusy(false);
    }
  }, [view, busy, client, webauthn, storage, proposalId, onUnauthorized]);

  const onCreateInvite = useCallback(async () => {
    if (view.kind !== "loaded" || invite.kind === "busy" || inviteInFlight.current) {
      return;
    }
    const current = view.proposal;
    if (current.action.action !== "key.enroll" || current.status !== "applied") {
      return;
    }
    inviteInFlight.current = true;
    const seq = ++inviteSeq.current;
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
        dispatchInvite({
          type: "failed",
          message: `No invite was created: an invite was already issued or this proposal is not applied. The proposal was refreshed. ${message}`,
        });
        try {
          const fresh = await loadProposal(proposalId, { client });
          if (seq === inviteSeq.current) {
            setView({ kind: "loaded", proposal: fresh });
          }
        } catch (reloadErr) {
          if (
            seq === inviteSeq.current &&
            classifyProposalInviteFailure(reloadErr) === "unauthorized"
          ) {
            onUnauthorized();
          }
        }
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
    }
  }, [view, invite.kind, client, proposalId, onUnauthorized]);

  const onDismissInvite = useCallback(() => {
    inviteSeq.current += 1;
    dispatchInvite({ type: "dismiss" });
  }, []);

  const onRefresh = useCallback(async () => {
    if (busy || proposalInviteBusy(invite) || inviteInFlight.current) {
      return;
    }
    setError(null);
    setNotice(null);
    await load();
  }, [busy, invite, load]);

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
      busy={busy}
      error={error}
      notice={notice}
      inviteState={invite}
      onApprove={() => void onApprove()}
      onCreateInvite={() => void onCreateInvite()}
      onDismissInvite={onDismissInvite}
      onRefresh={() => void onRefresh()}
      onSignOut={onSignOut ? onSignOutGuarded : undefined}
    />
  );
}
