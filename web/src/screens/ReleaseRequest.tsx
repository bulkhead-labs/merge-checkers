import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  type ApiClient,
  type ReleaseAction,
  type ReleaseRequest,
  type Session,
} from "../api/client";
import {
  approveReleaseRequestFlow,
  errorMessage,
  FlowError,
  gateErrorMessage,
  loadExplain,
  loadReleaseRequest,
  signingFailure,
  withReloadResult,
  type ReloadResult,
  type StorageLike,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { FieldList } from "../components/FieldList";
import { Link } from "../components/Link";
import { LiveStatus } from "../components/LiveStatus";
import { ProblemBanner } from "../components/ProblemBanner";
import { SignPanel } from "../components/SignPanel";
import { StatusBadge } from "../components/StatusBadge";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { screenTestId, TEST_IDS } from "../testids";
import { checkContextFor } from "../lib/checkname";
import { personName, viewerReasonText } from "../lib/prwords";
import { sameSigning } from "../lib/signing";
import { createRefreshGate, LIVE_REQUEST_TIMEOUT_MS, useEvents } from "../lib/useEvents";
import { usePeopleNames } from "../lib/usePeopleNames";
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
  if (updated.status === "expired" || updated.status === "superseded") {
    return "Approval recorded — the request is no longer open.";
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

export function releaseRefusalMessage(viewerReason: string | null): string {
  const base = "Nothing was released. You're not allowed to release this.";
  return viewerReason ? `${base} ${viewerReason}` : base;
}

export type ReleaseRequestView =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "loaded"; request: ReleaseRequest };

export interface ReleaseRequestScreenProps {
  view: ReleaseRequestView;
  session: Session;
  names?: Record<string, string> | null;
  busy?: boolean;
  error?: string | null;
  notice?: string | null;
  changed?: boolean;
  onApprove?: () => void;
  onRefresh?: () => void;
  liveSlot?: ReactNode;
}

export function ReleaseRequestScreen({
  view,
  session,
  names = null,
  busy = false,
  error = null,
  notice = null,
  changed = false,
  onApprove,
  onRefresh,
  liveSlot,
}: ReleaseRequestScreenProps) {
  return (
    <section
      className="screen release-request-screen"
      data-testid={screenTestId(TEST_IDS.releaseRequest, view.kind === "loaded")}
      aria-labelledby="release-request-title"
    >
      <div className="screen-heading">
        <div>
          <h2 id="release-request-title">Release confirmation</h2>
        </div>
        <div className="screen-actions">
          {liveSlot}
          {onRefresh ? (
            <button
              type="button"
              className="button button-secondary"
              onClick={onRefresh}
              disabled={busy}
            >
              Refresh
            </button>
          ) : null}
        </div>
      </div>

      {view.kind === "loading" ? (
        <p className="status-text" role="status" data-testid={TEST_IDS.releaseRequestLoading}>
          Loading release request…
        </p>
      ) : null}
      {view.kind === "error" ? <ProblemBanner message={view.message} /> : null}

      {view.kind === "loaded" ? (
        <LoadedReleaseRequest
          request={view.request}
          session={session}
          names={names}
          busy={busy}
          error={error}
          notice={notice}
          changed={changed}
          onApprove={onApprove}
        />
      ) : null}
    </section>
  );
}

function LoadedReleaseRequest({
  request,
  session,
  names,
  busy,
  error,
  notice,
  changed,
  onApprove,
}: {
  request: ReleaseRequest;
  session: Session;
  names: Record<string, string> | null;
  busy: boolean;
  error: string | null;
  notice: string | null;
  changed: boolean;
  onApprove?: () => void;
}) {
  const action = request.action;
  const prLink = prDetailPath(action.org, action.repo, action.pr);
  const canApprove = request.status === "open" && !request.quorum.satisfied && Boolean(onApprove);

  const quorum = (
    <div className="quorum-panel" data-testid={TEST_IDS.releaseQuorum}>
      <strong>
        {request.quorum.approved_people} / {request.quorum.required_people}
      </strong>{" "}
      people approved · {request.quorum.satisfied ? "satisfied" : "not yet satisfied"}
    </div>
  );

  const signers =
    request.approvals.length === 0 ? (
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
            {request.approvals.map((approval) => (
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
        <div className="warning-banner" role="status" data-testid="release-request-changed">
          This request changed. Reload the page before signing.
        </div>
      ) : null}
      <ProblemBanner message={error} />
      {notice ? (
        <div className="success-panel" role="status" data-testid={TEST_IDS.statusBanner}>
          {notice}
        </div>
      ) : null}
      {request.status === "released" || request.quorum.satisfied ? (
        <div className="success-panel">
          Release complete: {request.quorum.approved_people} of {request.quorum.required_people}{" "}
          people approved this exact action.
        </div>
      ) : null}
      {request.status === "expired" ? (
        <p className="status-text">
          This request expired. Nothing was released.{" "}
          <Link to={prLink}>Back to the pull request</Link>
        </p>
      ) : null}
      {request.status === "superseded" ? (
        <p className="status-text">
          This release request was superseded by a newer commit, base or policy. Open the pull
          request for the current decision.
        </p>
      ) : null}
      {request.status === "open" && !request.quorum.satisfied && !onApprove ? (
        <p className="status-text">This request is open and waiting for approvals.</p>
      ) : null}
      {canApprove ? (
        <p>
          Signing uses a fresh WebAuthn assertion over the digest above with user verification
          required.
        </p>
      ) : null}
    </>
  );

  const footer = canApprove ? (
    <button
      type="button"
      className="button button-primary"
      data-testid={TEST_IDS.releaseApproveButton}
      onClick={onApprove}
      disabled={busy || changed}
    >
      {busy ? "Waiting for your key…" : "Sign release with your key"}
    </button>
  ) : null;

  return (
    <div className="signing-layout">
      <div className="signing-main">
        <section className="detail-section" aria-labelledby="release-approving-title">
          <h3 id="release-approving-title">What you&apos;re approving</h3>
          <div className="release-status-row">
            <StatusBadge status={request.status} />
            <Link to={prLink}>
              View pull request{" "}
              <span className="mono">
                {action.org}/{action.repo}#{action.pr}
              </span>
            </Link>
          </div>
          <p>
            Releasing records this decision as released for one commit only. A new push after a
            release gets a fresh decision and holds again.
          </p>
        </section>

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
              { label: "Created", value: formatTimestamp(request.created_at) },
              { label: "Expires", value: formatTimestamp(request.expires_at) },
            ]}
          />
        </section>

        <TechnicalDetails>
          <FieldList
            fields={[
              {
                label: "Release request",
                value: request.release_request_id,
                mono: true,
              },
            ]}
          />
          {request.approvals.length > 0 ? (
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
                  {request.approvals.map((approval) => (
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
        signedText={request.display}
        signedTextTestId={TEST_IDS.releaseDisplay}
        digest={request.digest}
        digestTestId={TEST_IDS.releaseDigest}
        callouts={callouts}
        footer={footer}
      />
    </div>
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
  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);
  const { names, refreshNames } = usePeopleNames(client);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [signed, setSigned] = useState(false);
  const [changed, setChanged] = useState(false);
  const requestRef = useRef<ReleaseRequest | null>(null);
  const loadSeq = useRef(0);
  const loadingRef = useRef(false);
  const missedRef = useRef(false);
  const quietRef = useRef<(token: number) => Promise<void>>(async () => undefined);

  const gate = useMemo(
    () => createRefreshGate((token) => quietRef.current(token)),
    [],
  );

  const applyLoaded = useCallback((request: ReleaseRequest) => {
    requestRef.current = request;
    setView({ kind: "loaded", request });
  }, []);

  const load = useCallback(async () => {
    if (gate.isLocked()) {
      return;
    }
    const seq = ++loadSeq.current;
    // Only the newest load may render, and never under an open key prompt.
    const superseded = () => seq !== loadSeq.current || gate.isLocked();
    gate.invalidate();
    requestRef.current = null;
    loadingRef.current = true;
    missedRef.current = false;
    refreshNames();
    setView({ kind: "loading" });
    setChanged(false);
    setError(null);
    setSigned(false);
    try {
      const request = await loadReleaseRequest(requestId, { client });
      if (superseded()) {
        return;
      }
      loadingRef.current = false;
      applyLoaded(request);
      if (missedRef.current) {
        void gate.refresh();
      }
    } catch (err) {
      if (superseded()) {
        return;
      }
      loadingRef.current = false;
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setView({ kind: "error", message: gateErrorMessage(err) });
    }
  }, [client, requestId, onUnauthorized, applyLoaded, gate, refreshNames]);

  useEffect(() => {
    void load();
  }, [load]);

  quietRef.current = async (token: number) => {
    if (loadingRef.current) {
      // The load may already have read older state; refetch when it settles.
      missedRef.current = true;
      return;
    }
    const current = requestRef.current;
    if (!current) {
      return;
    }
    refreshNames();
    try {
      const next = await loadReleaseRequest(requestId, { client: liveClient });
      if (!gate.isCurrent(token)) {
        return;
      }
      if (!sameSigning(current, next)) {
        // Never swap what is being signed; keep the old view and block Sign.
        setChanged(true);
        return;
      }
      applyLoaded(next);
    } catch (err) {
      if (err instanceof FlowError && err.status === 401 && gate.isCurrent(token)) {
        onUnauthorized();
      }
      // Keep the old data on a quiet refresh failure.
    }
  };

  // Expiry sends no event, so refetch once just after expires_at.
  useEffect(() => {
    if (view.kind !== "loaded" || view.request.status !== "open") {
      return;
    }
    const expires = Date.parse(view.request.expires_at);
    if (!Number.isFinite(expires)) {
      return;
    }
    const delay = Math.min(Math.max(0, expires - Date.now()) + 1000, 2_000_000_000);
    const timer = setTimeout(() => {
      void gate.refresh();
    }, delay);
    return () => clearTimeout(timer);
  }, [view, gate]);

  const liveStatus = useEvents({
    client,
    eventTypes: ["release.recorded", "decision.*", "pr.snapshot", "policy.version"],
    onRefresh: () => gate.refresh(),
  });

  /** Reloads after a failed signature and says what is on screen now. */
  const reloadAfterFailure = useCallback(
    async (current: ReleaseRequest): Promise<ReloadResult> => {
      try {
        const fresh = await loadReleaseRequest(requestId, { client });
        if (!sameSigning(current, fresh)) {
          setChanged(true);
          return "changed";
        }
        applyLoaded(fresh);
        return "shown";
      } catch (reloadErr) {
        if (reloadErr instanceof FlowError && reloadErr.status === 401) {
          onUnauthorized();
        }
        return "failed";
      }
    },
    [client, requestId, onUnauthorized, applyLoaded],
  );

  const onApprove = useCallback(async () => {
    if (view.kind !== "loaded" || busy || changed || gate.isLocked()) {
      return;
    }
    const current = view.request;
    gate.lock();
    setBusy(true);
    setError(null);
    setSigned(false);
    try {
      const updated = await approveReleaseRequestFlow(current, { client, webauthn, storage });
      applyLoaded(updated);
      setSigned(true);
    } catch (err) {
      const failure = signingFailure(err);
      if (failure.kind === "unauthorized") {
        onUnauthorized();
        return;
      }
      if (failure.kind === "cancelled" || failure.kind === "key_error") {
        setError(failure.message);
        return;
      }
      if (failure.kind === "refused") {
        let viewerReason: string | null = null;
        try {
          const fresh = await loadExplain(client, {
            owner: current.action.org,
            repo: current.action.repo,
            number: current.action.pr,
          });
          if (fresh.decision_id === current.action.decision) {
            viewerReason = viewerReasonText(fresh.viewer);
          }
        } catch {
          // A failed explain never changes the refusal itself.
        }
        setError(releaseRefusalMessage(viewerReason));
        return;
      }
      if (
        failure.kind === "conflict" ||
        failure.kind === "invalid_state" ||
        failure.kind === "unconfirmed"
      ) {
        const message =
          failure.kind === "unconfirmed"
            ? failure.message
            : `This release request changed. ${failure.message}`;
        setError(message);
        setError(withReloadResult(message, await reloadAfterFailure(current)));
        return;
      }
      setError(failure.message);
    } finally {
      setBusy(false);
      gate.unlock();
    }
  }, [
    view,
    busy,
    changed,
    client,
    webauthn,
    storage,
    onUnauthorized,
    gate,
    applyLoaded,
    reloadAfterFailure,
  ]);

  return (
    <ReleaseRequestScreen
      view={view}
      session={session}
      names={names}
      busy={busy}
      error={error}
      notice={signed && view.kind === "loaded" ? releaseApprovalNotice(view.request) : null}
      changed={changed}
      onApprove={() => void onApprove()}
      onRefresh={() => void load()}
      liveSlot={<LiveStatus status={liveStatus} />}
    />
  );
}
