import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiClient, ReleaseRequest } from "../api/client";
import {
  approveReleaseRequestFlow,
  FlowError,
  loadExplain,
  loadReleaseRequest,
  signingFailure,
  type ReloadResult,
  type StorageLike,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { viewerReasonText } from "./prwords";
import { releaseRefusalMessage } from "./releasewords";
import { sameSigning } from "./signing";
import { createRefreshGate, LIVE_REQUEST_TIMEOUT_MS, type RefreshGate } from "./useEvents";

/** Why the last attempt failed, and how the reload after it went. */
export interface ReleaseSigningFailure {
  message: string;
  reloaded?: ReloadResult;
}

export interface UseReleaseSigningOptions {
  client: ApiClient;
  webauthn: WebAuthnClient;
  storage?: StorageLike | null;
  onUnauthorized: () => void;
  /** Runs for every live refetch the gate lets through. */
  refetch: (token: number) => Promise<void>;
}

export interface ReleaseSigning {
  gate: RefreshGate;
  /** Exactly what the key signs; only an answer that signs the same replaces it. */
  request: ReleaseRequest | null;
  busy: boolean;
  failure: ReleaseSigningFailure | null;
  /** The gate recorded a signature made here. */
  signed: boolean;
  /** A read found that the request would now sign something else. */
  changed: boolean;
  hasRequest: () => boolean;
  show: (request: ReleaseRequest) => void;
  reset: () => void;
  refetchRequest: (token: number) => Promise<void>;
  sign: () => Promise<void>;
}

/**
 * Signs one release request. Both places a person can release use this, so
 * there is one refresh gate and one set of rules: what is on screen is what is
 * signed, and it is never swapped for something else.
 */
export function useReleaseSigning({
  client,
  webauthn,
  storage,
  onUnauthorized,
  refetch,
}: UseReleaseSigningOptions): ReleaseSigning {
  const [request, setRequest] = useState<ReleaseRequest | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<ReleaseSigningFailure | null>(null);
  const [signed, setSigned] = useState(false);
  const [changed, setChanged] = useState(false);
  const requestRef = useRef<ReleaseRequest | null>(null);
  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);
  const refetchRef = useRef(refetch);
  refetchRef.current = refetch;

  const gate = useMemo(() => createRefreshGate((token) => refetchRef.current(token)), []);

  const show = useCallback((next: ReleaseRequest) => {
    requestRef.current = next;
    setRequest(next);
  }, []);

  const reset = useCallback(() => {
    requestRef.current = null;
    setRequest(null);
    setChanged(false);
    setFailure(null);
    setSigned(false);
  }, []);

  const refetchRequest = useCallback(
    async (token: number) => {
      const current = requestRef.current;
      if (!current) {
        return;
      }
      try {
        const next = await loadReleaseRequest(current.release_request_id, { client: liveClient });
        if (!gate.isCurrent(token)) {
          return;
        }
        if (!sameSigning(current, next)) {
          // Never swap what is being signed; keep the old view and block Sign.
          setChanged(true);
          return;
        }
        show(next);
      } catch (err) {
        if (err instanceof FlowError && err.status === 401 && gate.isCurrent(token)) {
          onUnauthorized();
        }
        // Keep the old data on a quiet refresh failure.
      }
    },
    [gate, liveClient, onUnauthorized, show],
  );

  // Expiry sends no event, so refetch once just after expires_at.
  useEffect(() => {
    if (request?.status !== "open") {
      return;
    }
    const expires = Date.parse(request.expires_at);
    if (!Number.isFinite(expires)) {
      return;
    }
    const delay = Math.min(Math.max(0, expires - Date.now()) + 1000, 2_000_000_000);
    const timer = setTimeout(() => {
      void gate.refresh();
    }, delay);
    return () => clearTimeout(timer);
  }, [request, gate]);

  /** Reloads after a failed signature and says what is on screen now. */
  const reloadAfterFailure = async (current: ReleaseRequest): Promise<ReloadResult> => {
    try {
      const fresh = await loadReleaseRequest(current.release_request_id, { client });
      if (!sameSigning(current, fresh)) {
        setChanged(true);
        return "changed";
      }
      show(fresh);
      return "shown";
    } catch (reloadErr) {
      if (reloadErr instanceof FlowError && reloadErr.status === 401) {
        onUnauthorized();
      }
      return "failed";
    }
  };

  const sign = async (): Promise<void> => {
    if (!request || busy || changed || gate.isLocked()) {
      return;
    }
    const current = request;
    gate.lock();
    setBusy(true);
    setFailure(null);
    setSigned(false);
    try {
      const updated = await approveReleaseRequestFlow(current, { client, webauthn, storage });
      show(updated);
      setSigned(true);
    } catch (err) {
      const failed = signingFailure(err);
      if (failed.kind === "unauthorized") {
        onUnauthorized();
        return;
      }
      if (failed.kind === "refused") {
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
        setFailure({ message: releaseRefusalMessage(viewerReason) });
        return;
      }
      if (
        failed.kind === "conflict" ||
        failed.kind === "invalid_state" ||
        failed.kind === "unconfirmed"
      ) {
        const message =
          failed.kind === "unconfirmed"
            ? failed.message
            : `This release request changed. ${failed.message}`;
        setFailure({ message });
        setFailure({ message, reloaded: await reloadAfterFailure(current) });
        return;
      }
      setFailure({ message: failed.message });
    } finally {
      setBusy(false);
      gate.unlock();
    }
  };

  return {
    gate,
    request,
    busy,
    failure,
    signed,
    changed,
    hasRequest: () => requestRef.current !== null,
    show,
    reset,
    refetchRequest,
    sign,
  };
}
