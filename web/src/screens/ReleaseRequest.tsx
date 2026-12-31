import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import type { ApiClient, ReleaseRequest, Session } from "../api/client";
import {
  FlowError,
  gateErrorMessage,
  loadReleaseRequest,
  withReloadResult,
  type StorageLike,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { FieldList } from "../components/FieldList";
import { Link } from "../components/Link";
import { LiveStatus } from "../components/LiveStatus";
import { OverruledDenies } from "../components/OverruledDenies";
import { ProblemBanner } from "../components/ProblemBanner";
import { SignedFields } from "../components/SignedFields";
import { SignPanel } from "../components/SignPanel";
import { StaleNote } from "../components/StaleNote";
import { StatusBadge } from "../components/StatusBadge";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { screenTestId, TEST_IDS } from "../testids";
import { denyCount, overruledIds, REASON_HIDDEN } from "../lib/denywords";
import { personName } from "../lib/prwords";
import { releaseActionRows, releaseApprovalNotice, REQUEST_EXPIRED } from "../lib/releasewords";
import { textHasHiddenCharacters } from "../lib/text";
import { useEvents } from "../lib/useEvents";
import { usePeopleNames } from "../lib/usePeopleNames";
import { useReleaseSigning } from "../lib/useReleaseSigning";
import { formatTimestamp } from "./Keys";
import { prDetailPath } from "../lib/prpaths";

export {
  formatExpiresUnix,
  releaseActionRows,
  releaseApprovalNotice,
  releaseRefusalMessage,
} from "../lib/releasewords";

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
  names?: Record<string, string> | null;
  busy?: boolean;
  error?: string | null;
  notice?: string | null;
  changed?: boolean;
  /** An answer was lost and the request hasn't been read since. */
  unconfirmed?: boolean;
  /** The last reread failed, so the page shows an older answer. */
  stale?: boolean;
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
  unconfirmed = false,
  stale = false,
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

      <StaleNote stale={stale && view.kind === "loaded"} />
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
          unconfirmed={unconfirmed}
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
  unconfirmed,
  onApprove,
}: {
  request: ReleaseRequest;
  session: Session;
  names: Record<string, string> | null;
  busy: boolean;
  error: string | null;
  notice: string | null;
  changed: boolean;
  unconfirmed: boolean;
  onApprove?: () => void;
}) {
  const action = request.action;
  const prLink = prDetailPath(action.org, action.repo, action.pr);
  const denies = overruledIds(action).length;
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
          {REQUEST_EXPIRED} <Link to={prLink}>Back to the pull request</Link>
        </p>
      ) : null}
      {request.status === "superseded" ? (
        <p className="status-text">
          This release request was superseded by a newer commit, base, policy or deny. Open the pull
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
      disabled={busy || changed || unconfirmed}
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
          {denies > 0 ? (
            <>
              <p>It overrules {denyCount(denies)}:</p>
              <OverruledDenies request={request} names={names} />
              {request.overrules.some((deny) => textHasHiddenCharacters(deny.reason)) ? (
                <p className="warning-banner">{REASON_HIDDEN}</p>
              ) : null}
              <p>A new push needs a new release, because the {denies === 1 ? "deny stays" : "denies stay"}.</p>
            </>
          ) : null}
        </section>

        <section className="detail-section" aria-labelledby="release-action-title">
          <h3 id="release-action-title">Exact signed action fields</h3>
          <SignedFields rows={releaseActionRows(action)} />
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
  const [status, setStatus] = useState<Exclude<ReleaseRequestView, { kind: "loaded" }>>({
    kind: "loading",
  });
  const { names, refreshNames } = usePeopleNames(client);
  const loadSeq = useRef(0);
  const loadingRef = useRef(false);
  const missedRef = useRef(false);
  /** The answer that was on screen when a reread failed; any newer one ends it. */
  const [staleRequest, setStaleRequest] = useState<ReleaseRequest | null>(null);

  const signing = useReleaseSigning({
    client,
    webauthn,
    storage,
    personId: session.person.person_id,
    onUnauthorized,
    refetch: async (readRequest) => {
      if (loadingRef.current) {
        // The load may already have read older state; refetch when it settles.
        missedRef.current = true;
        return;
      }
      if (readRequest) {
        refreshNames();
        const shown = shownRef.current;
        const found = await readRequest();
        if (found === "failed" || found === "chain_invalid") {
          setStaleRequest(shown);
        } else if (found === "changed") {
          setStaleRequest(null);
        }
      }
    },
  });
  const { gate, request, busy, failure, signed, changed, show, reset } = signing;

  const shownRef = useRef(request);
  shownRef.current = request;

  const load = useCallback(async () => {
    if (gate.isLocked()) {
      return;
    }
    const seq = ++loadSeq.current;
    // Only the newest load may render, and never under an open key prompt.
    const superseded = () => seq !== loadSeq.current || gate.isLocked();
    gate.invalidate();
    loadingRef.current = true;
    missedRef.current = false;
    refreshNames();
    reset();
    setStatus({ kind: "loading" });
    try {
      const loaded = await loadReleaseRequest(requestId, { client });
      if (superseded()) {
        return;
      }
      loadingRef.current = false;
      show(loaded);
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
      setStatus({ kind: "error", message: gateErrorMessage(err) });
    }
  }, [client, requestId, onUnauthorized, gate, refreshNames, reset, show]);

  useEffect(() => {
    void load();
  }, [load]);

  const liveStatus = useEvents({
    client,
    eventTypes: ["release.recorded", "deny.recorded", "decision.*", "pr.snapshot", "policy.version"],
    onRefresh: () => gate.refresh(),
  });

  return (
    <ReleaseRequestScreen
      view={request ? { kind: "loaded", request } : status}
      session={session}
      names={names}
      busy={busy}
      error={failure ? withReloadResult(failure.message, failure.reloaded) : null}
      notice={signed && request ? releaseApprovalNotice(request) : null}
      changed={changed}
      unconfirmed={signing.unconfirmed}
      stale={staleRequest !== null && staleRequest === request}
      onApprove={() => void signing.sign()}
      onRefresh={() => void load()}
      liveSlot={<LiveStatus status={liveStatus} />}
    />
  );
}
