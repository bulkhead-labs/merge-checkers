import { useCallback, useEffect, useState } from "react";
import type { ApiClient, Proposal, Session } from "../api/client";
import {
  approveProposalFlow,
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

type RawProposalAction = Record<string, unknown>;

function rawProposalAction(action: Proposal["action"]): RawProposalAction {
  if (typeof action === "object" && action !== null) {
    return action as unknown as RawProposalAction;
  }
  return {};
}

/** The runtime signed-action object carries `action`; fall back to `type` for safety. */
export function proposalActionType(action: Proposal["action"]): string {
  const raw = rawProposalAction(action);
  if (typeof raw.action === "string" && raw.action !== "") {
    return raw.action;
  }
  if (typeof raw.type === "string" && raw.type !== "") {
    return raw.type;
  }
  return "unknown";
}

function actionText(value: unknown): string {
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  if (value === null || value === undefined) {
    return "";
  }
  try {
    return JSON.stringify(value) ?? "";
  } catch {
    return String(value);
  }
}

function signedUnixTime(value: unknown): string {
  if (typeof value === "number" && Number.isFinite(value)) {
    return formatExpiresUnix(value);
  }
  return actionText(value);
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
  const raw = rawProposalAction(action);
  const type = proposalActionType(action);
  const rows: ProposalActionRow[] = [
    { label: "action", value: actionText(raw.action) },
    { label: "org", value: actionText(raw.org) },
    { label: "base_policy_hash", value: actionText(raw.base_policy_hash), mono: true },
    { label: "applies_at", value: signedUnixTime(raw.applies_at), mono: true },
    { label: "nonce", value: actionText(raw.nonce), mono: true },
    { label: "expires", value: signedUnixTime(raw.expires), mono: true },
  ];
  switch (type) {
    case "policy.change":
      rows.push({ label: "policy_hash", value: actionText(raw.policy_hash), mono: true });
      break;
    case "person.add":
      rows.push({ label: "github_login", value: actionText(raw.github_login) });
      rows.push({ label: "roles", value: actionText(raw.roles), mono: true });
      break;
    case "key.enroll":
      rows.push({ label: "person_id", value: actionText(raw.person_id), mono: true });
      break;
    case "key.revoke":
      rows.push({ label: "credential_id", value: actionText(raw.credential_id), mono: true });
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

export interface ProposalScreenProps {
  view: ProposalView;
  session: Session;
  busy?: boolean;
  error?: string | null;
  notice?: string | null;
  onApprove?: () => void;
  onRefresh?: () => void;
  onSignOut?: () => void;
}

export function ProposalScreen({
  view,
  session,
  busy = false,
  error = null,
  notice = null,
  onApprove,
  onRefresh,
  onSignOut,
}: ProposalScreenProps) {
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
          <button type="button" className="button-secondary" onClick={onRefresh} disabled={busy}>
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
          onApprove={onApprove}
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
  onApprove,
  onSignOut,
}: {
  proposal: Proposal;
  session: Session;
  busy: boolean;
  error: string | null;
  notice: string | null;
  onApprove?: () => void;
  onSignOut?: () => void;
}) {
  const actionType = proposalActionType(proposal.action);
  const rows = proposalActionRows(proposal.action);
  const actionJson = proposalActionJson(proposal.action);
  const delayNote = proposalDelayNote(proposal);
  const canApprove = proposal.status === "pending" && Boolean(onApprove);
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
              disabled={busy}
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
}

export function ProposalPage({
  client,
  webauthn,
  storage,
  session,
  proposalId,
  onUnauthorized,
  onSignOut,
}: ProposalPageProps) {
  const [view, setView] = useState<ProposalView>({ kind: "loading" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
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

  const onRefresh = useCallback(async () => {
    setError(null);
    setNotice(null);
    await load();
  }, [load]);

  return (
    <ProposalScreen
      view={view}
      session={session}
      busy={busy}
      error={error}
      notice={notice}
      onApprove={() => void onApprove()}
      onRefresh={() => void onRefresh()}
      onSignOut={onSignOut}
    />
  );
}
