import { useCallback, useEffect, useState } from "react";
import type {
  ApiClient,
  ReleaseAction,
  ReleaseRequest,
  Session,
} from "../api/client";
import {
  approveReleaseRequestFlow,
  errorMessage,
  FlowError,
  loadReleaseRequest,
  type StorageLike,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { FieldList } from "../components/FieldList";
import { Link } from "../components/Link";
import { ProblemBanner } from "../components/ProblemBanner";
import { StatusBadge } from "../components/StatusBadge";
import { TextBlock } from "../components/TextBlock";
import { TEST_IDS } from "../testids";
import { checkContextFor } from "../lib/checkname";
import { formatTimestamp } from "./Keys";
import { prDetailPath } from "./Holds";

export function formatExpiresUnix(unixSeconds: number): string {
  const date = new Date(unixSeconds * 1000);
  if (Number.isNaN(date.getTime())) {
    return String(unixSeconds);
  }
  return `${unixSeconds} (${date.toISOString().replace(".000Z", "Z")})`;
}

export interface ReleaseActionRow {
  label: string;
  value: string;
  mono?: boolean;
  hint?: string;
}

export function releaseActionRows(action: ReleaseAction): ReleaseActionRow[] {
  return [
    { label: "action", value: action.action },
    { label: "org", value: action.org },
    { label: "repo", value: action.repo },
    { label: "pr", value: String(action.pr) },
    { label: "head", value: action.head, mono: true },
    { label: "base", value: action.base, mono: true },
    { label: "base_ref", value: action.base_ref, mono: true },
    {
      label: "check",
      value: checkContextFor(action.base_ref) || "—",
      mono: true,
      hint: `base ${action.base.length > 7 ? action.base.slice(0, 7) : action.base}`,
    },
    { label: "decision", value: action.decision, mono: true },
    { label: "policy_hash", value: action.policy_hash, mono: true },
    { label: "nonce", value: action.nonce, mono: true },
    { label: "expires", value: formatExpiresUnix(action.expires), mono: true },
  ];
}

export function releaseApprovalNotice(updated: ReleaseRequest): string {
  if (updated.status === "released" || updated.quorum.satisfied) {
    return "Release recorded.";
  }
  const remaining = Math.max(0, updated.quorum.required_people - updated.quorum.approved_people);
  return `Approval recorded — waiting for ${remaining} more people.`;
}

export type ReleaseApprovalFailure = "unauthorized" | "conflict" | "refused" | "error";

export function classifyReleaseApprovalFailure(error: unknown): ReleaseApprovalFailure {
  if (error instanceof FlowError) {
    if (error.status === 401) {
      return "unauthorized";
    }
    if (error.status === 409) {
      return "conflict";
    }
    if (error.status === 403) {
      return "refused";
    }
  }
  return "error";
}

export type ReleaseRequestView =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "loaded"; request: ReleaseRequest };

export interface ReleaseRequestScreenProps {
  view: ReleaseRequestView;
  session: Session;
  busy?: boolean;
  error?: string | null;
  notice?: string | null;
  onApprove?: () => void;
  onRefresh?: () => void;
}

export function ReleaseRequestScreen({
  view,
  session,
  busy = false,
  error = null,
  notice = null,
  onApprove,
  onRefresh,
}: ReleaseRequestScreenProps) {
  return (
    <section className="screen release-request-screen" data-testid={TEST_IDS.releaseRequest} aria-labelledby="release-request-title">
      <div className="screen-heading">
        <div>
          <h2 id="release-request-title">Release confirmation</h2>
          {view.kind === "loaded" ? (
            <p className="hint mono break-all">{view.request.release_request_id}</p>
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
          Loading release request…
        </p>
      ) : null}
      {view.kind === "error" ? <ProblemBanner message={view.message} /> : null}

      {view.kind === "loaded" ? (
        <LoadedReleaseRequest
          request={view.request}
          session={session}
          busy={busy}
          error={error}
          notice={notice}
          onApprove={onApprove}
        />
      ) : null}
    </section>
  );
}

function LoadedReleaseRequest({
  request,
  session,
  busy,
  error,
  notice,
  onApprove,
}: {
  request: ReleaseRequest;
  session: Session;
  busy: boolean;
  error: string | null;
  notice: string | null;
  onApprove?: () => void;
}) {
  const action = request.action;
  const prLink = prDetailPath(action.org, action.repo, action.pr);
  const canApprove = request.status === "open" && !request.quorum.satisfied && Boolean(onApprove);
  return (
    <>
      <div className="release-status-row">
        <StatusBadge status={request.status} />
        <Link to={prLink}>
          View pull request <span className="mono">{action.org}/{action.repo}#{action.pr}</span>
        </Link>
      </div>
      <ProblemBanner message={error} />
      {notice ? (
        <div className="success-panel" role="status" data-testid={TEST_IDS.statusBanner}>
          {notice}
        </div>
      ) : null}

      <section className="detail-section" aria-labelledby="release-action-title">
        <h3 id="release-action-title">Exact signed action fields</h3>
        <div className="table-wrap">
          <table className="data-table action-fields">
            <thead>
              <tr>
                <th scope="col">Field</th>
                <th scope="col">Value</th>
              </tr>
            </thead>
            <tbody>
              {releaseActionRows(action).map((row) => (
                <tr key={row.label}>
                  <th scope="row">{row.label}</th>
                  <td className={row.mono ? "mono break-all" : undefined}>
                    {row.value}
                    {row.hint ? <span className="check-context-base hint">{row.hint}</span> : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <FieldList
          fields={[
            { label: "Digest", value: request.digest, mono: true },
            { label: "Created", value: formatTimestamp(request.created_at) },
            { label: "Expires", value: formatTimestamp(request.expires_at) },
          ]}
        />
      </section>

      <section className="detail-section" aria-labelledby="release-display-title">
        <h3 id="release-display-title">Display text</h3>
        <TextBlock text={request.display} label="What you are signing" />
        <p className="hint">
          This release is for one commit only. A new push after a release gets a fresh decision and holds again.
        </p>
      </section>

      <section className="detail-section" aria-labelledby="release-quorum-title">
        <h3 id="release-quorum-title">Quorum and approvals</h3>
        <div className="quorum-panel" data-testid={TEST_IDS.releaseQuorum}>
          <strong>{request.quorum.approved_people} / {request.quorum.required_people}</strong> people approved ·{" "}
          {request.quorum.satisfied ? "satisfied" : "not yet satisfied"}
        </div>
        {request.approvals.length === 0 ? (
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
                {request.approvals.map((approval) => {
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
      </section>

      <section className="detail-section" aria-labelledby="release-sign-title">
        <h3 id="release-sign-title">Sign</h3>
        {canApprove ? (
          <>
            <p>
              Signing uses a fresh WebAuthn assertion over the digest above with user verification required.
            </p>
            <button
              type="button"
              className="button-primary"
              data-testid={TEST_IDS.releaseApproveButton}
              onClick={onApprove}
              disabled={busy}
            >
              {busy ? "Waiting for your key…" : "Sign release with your key"}
            </button>
          </>
        ) : null}
        {request.status === "released" || request.quorum.satisfied ? (
          <div className="success-panel">
            Release complete: {request.quorum.approved_people} of {request.quorum.required_people} people approved this exact
            action.
          </div>
        ) : null}
        {request.status === "expired" ? (
          <p className="status-text">
            This release request expired before quorum was reached. Start a new release from the pull request.
          </p>
        ) : null}
        {request.status === "superseded" ? (
          <p className="status-text">
            This release request was superseded by a newer commit, base or policy. Open the pull request for the current
            decision.
          </p>
        ) : null}
        {request.status === "open" && !request.quorum.satisfied && !onApprove ? (
          <p className="status-text">This request is open and waiting for approvals.</p>
        ) : null}
      </section>
    </>
  );
}

export interface ReleaseRequestPageProps {
  client: ApiClient;
  webauthn: WebAuthnClient;
  storage?: StorageLike | null;
  session: Session;
  requestId: string;
  onUnauthorized: () => void;
}

export function ReleaseRequestPage({
  client,
  webauthn,
  storage,
  session,
  requestId,
  onUnauthorized,
}: ReleaseRequestPageProps) {
  const [view, setView] = useState<ReleaseRequestView>({ kind: "loading" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setView({ kind: "loading" });
    try {
      const request = await loadReleaseRequest(requestId, { client });
      setView({ kind: "loaded", request });
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setView({ kind: "error", message: errorMessage(err) });
    }
  }, [client, requestId, onUnauthorized]);

  useEffect(() => {
    void load();
  }, [load]);

  const onApprove = useCallback(async () => {
    if (view.kind !== "loaded" || busy) {
      return;
    }
    const current = view.request;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await approveReleaseRequestFlow(current, { client, webauthn, storage });
      setView({ kind: "loaded", request: updated });
      setNotice(releaseApprovalNotice(updated));
    } catch (err) {
      const failure = classifyReleaseApprovalFailure(err);
      if (failure === "unauthorized") {
        onUnauthorized();
        return;
      }
      const message = errorMessage(err);
      if (failure === "conflict") {
        setError(`This release request changed; the latest state is shown. ${message}`);
        try {
          const fresh = await loadReleaseRequest(requestId, { client });
          setView({ kind: "loaded", request: fresh });
        } catch (reloadErr) {
          if (classifyReleaseApprovalFailure(reloadErr) === "unauthorized") {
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
  }, [view, busy, client, webauthn, storage, requestId, onUnauthorized]);

  const onRefresh = useCallback(async () => {
    setError(null);
    setNotice(null);
    await load();
  }, [load]);

  return (
    <ReleaseRequestScreen
      view={view}
      session={session}
      busy={busy}
      error={error}
      notice={notice}
      onApprove={() => void onApprove()}
      onRefresh={() => void onRefresh()}
    />
  );
}
