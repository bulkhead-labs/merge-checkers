import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiClient, ReleaseRequest } from "../api/client";
import {
  approveReleaseRequestFlow,
  FlowError,
  loadExplain,
  loadReleaseRequest,
  signingFailure,
  type ReloadResult,
  type SigningFailureKind,
  type StorageLike,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { viewerReasonText } from "./prwords";
import type { Answer } from "./releasefacts";
import { hasSigned, releaseRefusalMessage } from "./releasewords";
import { failureAfterRead, sameSigning, type SigningFailureLine } from "./signing";
import { createRefreshGate, LIVE_REQUEST_TIMEOUT_MS, type RefreshGate } from "./useEvents";

/**
 * What a reread of the request found. "changed": it would sign something else.
 * "dropped": the answer came too late to count. The old view stays for all but
 * "shown".
 */
export type RequestReadResult = "shown" | "changed" | "dropped" | "failed" | "chain_invalid";

/**
 * How one signing attempt ended. It says so even when reset() or show() came
 * first, so a page can still tell the person. "unconfirmed": the signature was
 * sent and may have counted. "none": there is nothing to tell, because no prompt
 * opened or the person has to sign in again.
 */
export type SignOutcome =
  | { kind: "recorded"; request: ReleaseRequest }
  | { kind: "failed"; message: string }
  | { kind: "unconfirmed"; message: string }
  | { kind: "none" };

export type SigningStage = "prompt" | "sending" | "checking";

/** One key prompt and the signature it sends. */
interface SigningAttempt {
  controller: AbortController;
  /** The signature is on its way, so aborting can't take it back. */
  sent: boolean;
  /** Settles when the attempt is ended from outside, so sign() waits no longer. */
  ended: Promise<null>;
  end: () => void;
}

export interface UseReleaseSigningOptions {
  client: ApiClient;
  webauthn: WebAuthnClient;
  storage?: StorageLike | null;
  /** The person signing; their signature on the request ends an older failure. */
  personId: string;
  onUnauthorized: () => void;
  /**
   * Runs for every live refetch the gate lets through. `readRequest` rereads
   * the request; it is null when there is none on screen. The page's own reads
   * may apply only while `isCurrent()`.
   */
  refetch: (
    readRequest: (() => Promise<RequestReadResult>) | null,
    isCurrent: () => boolean,
  ) => Promise<void>;
  /**
   * Called as a read or a signature starts; what it returns takes the answer, also
   * one that arrives after the attempt was ended.
   */
  listen?: () => (answer: Answer) => void;
  /** Asked at the click; false refuses to sign before any key prompt. */
  canSign?: (request: ReleaseRequest) => boolean;
}

export interface ReleaseSigning {
  gate: RefreshGate;
  /** Exactly what the key signs; only an answer that signs the same replaces it. */
  request: ReleaseRequest | null;
  busy: boolean;
  /**
   * What busy waits for: the key, the gate's answer to the signature, which can't
   * be taken back any more, or the reads after an answer that was a failure.
   */
  stage: SigningStage | null;
  failure: SigningFailureLine | null;
  /**
   * A signature was sent and its answer was lost, and no read of the request has
   * succeeded since. It may have counted, so sign() refuses.
   */
  unconfirmed: boolean;
  /** The gate recorded a signature made here. */
  signed: boolean;
  /** A read found that the request would now sign something else. */
  changed: boolean;
  /** Puts a request on screen as a new start: nothing from before carries over. */
  show: (request: ReleaseRequest) => void;
  /** What is known right now, which may be newer than what was last rendered. */
  latest: () => Pick<ReleaseSigning, "request" | "changed" | "failure">;
  /**
   * Takes the request off screen. Late answers about it no longer change
   * anything here. An open key prompt is closed and nothing is sent; a signature
   * already sent still arrives, and sign() still resolves with its result. Says
   * which of the two it ended, "unconfirmed" when an earlier result isn't known
   * yet, or null.
   */
  reset: () => "aborted" | "sent" | "unconfirmed" | null;
  sign: () => Promise<SignOutcome>;
}

/**
 * Signs one release request. What is on screen is what is signed: while the key
 * prompt is open nothing is refetched, and an answer that would sign something
 * else never replaces it.
 */
export function useReleaseSigning({
  client,
  webauthn,
  storage,
  personId,
  onUnauthorized,
  refetch,
  listen,
  canSign,
}: UseReleaseSigningOptions): ReleaseSigning {
  const [request, setRequest] = useState<ReleaseRequest | null>(null);
  const [stage, setStage] = useState<SigningStage | null>(null);
  const [failure, setFailureState] = useState<SigningFailureLine | null>(null);
  const [unconfirmed, setUnconfirmedState] = useState(false);
  const [signed, setSigned] = useState(false);
  const [changed, setChangedState] = useState(false);
  // sign() and late answers read these, never what was last rendered.
  const requestRef = useRef<ReleaseRequest | null>(null);
  const failureRef = useRef<SigningFailureLine | null>(null);
  const changedRef = useRef(false);
  const unconfirmedRef = useRef(false);
  const attemptRef = useRef<SigningAttempt | null>(null);
  /** Raised when another request, or none, goes on screen. */
  const epochRef = useRef(0);
  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);
  const refetchRef = useRef<(token: number) => Promise<void>>(async () => undefined);

  const canSignRef = useRef(canSign);
  canSignRef.current = canSign;

  const listenRef = useRef(listen);
  listenRef.current = listen;

  const gate = useMemo(() => createRefreshGate((token) => refetchRef.current(token)), []);

  const setFailure = useCallback((next: SigningFailureLine | null) => {
    failureRef.current = next;
    setFailureState(next);
  }, []);

  const setChanged = useCallback((next: boolean) => {
    changedRef.current = next;
    setChangedState(next);
  }, []);

  const setUnconfirmed = useCallback((next: boolean) => {
    unconfirmedRef.current = next;
    setUnconfirmedState(next);
  }, []);

  /** Shows a newer answer about the request on screen; it signs the same thing. */
  const apply = useCallback((next: ReleaseRequest) => {
    requestRef.current = next;
    setRequest(next);
  }, []);

  const latest = useCallback(
    () => ({
      request: requestRef.current,
      changed: changedRef.current,
      failure: failureRef.current,
    }),
    [],
  );

  const reset = useCallback((): "aborted" | "sent" | "unconfirmed" | null => {
    const unknown = unconfirmedRef.current;
    epochRef.current += 1;
    requestRef.current = null;
    setRequest(null);
    setChanged(false);
    setUnconfirmed(false);
    setFailure(null);
    setSigned(false);
    const attempt = attemptRef.current;
    if (!attempt) {
      // The gate stays as it is: the page's own reads use it too.
      return unknown ? "unconfirmed" : null;
    }
    // Don't wait for the prompt or the answer: either may never settle.
    attemptRef.current = null;
    if (!attempt.sent) {
      attempt.controller.abort();
    }
    attempt.end();
    setStage(null);
    gate.unlock();
    return attempt.sent ? "sent" : "aborted";
  }, [gate, setChanged, setFailure, setUnconfirmed]);

  const show = useCallback(
    (next: ReleaseRequest) => {
      reset();
      apply(next);
    },
    [reset, apply],
  );

  // Leaving the page ends the attempt too. The gate stays locked, so a page that
  // is gone refetches nothing.
  useEffect(
    () => () => {
      const attempt = attemptRef.current;
      attemptRef.current = null;
      if (attempt && !attempt.sent) {
        attempt.controller.abort();
      }
      attempt?.end();
    },
    [],
  );

  /** Applies a read that signs the same thing, and drops what it makes untrue. */
  const applyRead = (before: ReleaseRequest, next: ReleaseRequest) => {
    const settled =
      next.status !== "open" ||
      next.quorum.satisfied ||
      (hasSigned(next, personId) && !hasSigned(before, personId));
    apply(next);
    // The signature is on it or it isn't: the result is known now.
    setUnconfirmed(false);
    setFailure(failureAfterRead(failureRef.current, "shown", settled));
  };

  const refetchRequest = async (
    current: ReleaseRequest,
    isCurrent: () => boolean,
    epoch: number,
  ): Promise<RequestReadResult> => {
    const dropped = () => !isCurrent() || epoch !== epochRef.current;
    if (dropped()) {
      return "dropped";
    }
    const tell = listenRef.current?.();
    try {
      const next = await loadReleaseRequest(current.release_request_id, { client: liveClient });
      if (dropped()) {
        return "dropped";
      }
      if (!sameSigning(current, next)) {
        // Never swap what is being signed; keep the old view and block Sign.
        setChanged(true);
        setFailure(failureAfterRead(failureRef.current, "changed", false));
        return "changed";
      }
      applyRead(current, next);
      tell?.({ kind: "request", request: next });
      return "shown";
    } catch (err) {
      // Keep the old data on a quiet refresh failure.
      if (err instanceof FlowError && err.status === 401 && isCurrent()) {
        onUnauthorized();
      }
      if (dropped()) {
        return "dropped";
      }
      setFailure(failureAfterRead(failureRef.current, "failed", false));
      return err instanceof FlowError && err.code === "chain_invalid" ? "chain_invalid" : "failed";
    }
  };
  refetchRef.current = (token) => {
    const current = requestRef.current;
    const epoch = epochRef.current;
    const isCurrent = () => gate.isCurrent(token);
    return refetch(current ? () => refetchRequest(current, isCurrent, epoch) : null, isCurrent);
  };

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

  /**
   * Reloads after a failed signature and says what is on screen now, or null when
   * the attempt was ended meanwhile. It runs under the lock, so it has the time
   * limit of a live refetch.
   */
  const reloadAfterFailure = async (
    current: ReleaseRequest,
    isCurrent: () => boolean,
  ): Promise<ReloadResult | null> => {
    const tell = listenRef.current?.();
    try {
      const fresh = await loadReleaseRequest(current.release_request_id, { client: liveClient });
      if (!isCurrent()) {
        return null;
      }
      if (!sameSigning(current, fresh)) {
        setChanged(true);
        return "changed";
      }
      applyRead(current, fresh);
      tell?.({ kind: "request", request: fresh });
      return "shown";
    } catch (reloadErr) {
      if (reloadErr instanceof FlowError && reloadErr.status === 401) {
        onUnauthorized();
      }
      return isCurrent() ? "failed" : null;
    }
  };

  const loadViewerReason = async (
    current: ReleaseRequest,
    isCurrent: () => boolean,
  ): Promise<string | null> => {
    const tell = listenRef.current?.();
    try {
      const fresh = await loadExplain(liveClient, {
        owner: current.action.org,
        repo: current.action.repo,
        number: current.action.pr,
      });
      if (isCurrent()) {
        // It can show more than the reason: a deny, the release or a newer decision.
        tell?.({ kind: "explain", explain: fresh, reason: true });
      }
      return fresh.decision_id === current.action.decision ? viewerReasonText(fresh.viewer) : null;
    } catch {
      // A failed explain never changes the refusal itself.
      return null;
    }
  };

  const sign = async (): Promise<SignOutcome> => {
    const current = requestRef.current;
    if (
      !current ||
      // An answer that arrived but isn't drawn yet: never sign what isn't on screen.
      !request ||
      !sameSigning(request, current) ||
      attemptRef.current ||
      changedRef.current ||
      unconfirmedRef.current ||
      gate.isLocked() ||
      current.status !== "open" ||
      current.quorum.satisfied ||
      (canSignRef.current && !canSignRef.current(current))
    ) {
      return { kind: "none" };
    }
    let end = () => {};
    const ended = new Promise<null>((resolve) => {
      end = () => resolve(null);
    });
    const attempt: SigningAttempt = { controller: new AbortController(), sent: false, ended, end };
    attemptRef.current = attempt;
    // After every await: an attempt that was ended may touch neither the state
    // nor the gate, which can belong to another request by now.
    const isCurrent = () => attemptRef.current === attempt;
    const fail = (kind: SigningFailureKind, message: string): SignOutcome => {
      if (isCurrent()) {
        setFailure({ kind, message });
        setUnconfirmed(kind === "unconfirmed");
      }
      return { kind: kind === "unconfirmed" ? kind : "failed", message };
    };
    gate.lock();
    setStage("prompt");
    setFailure(null);
    setSigned(false);
    const tell = listenRef.current?.();
    try {
      const updated = await approveReleaseRequestFlow(current, {
        client,
        webauthn,
        storage,
        signal: attempt.controller.signal,
        onSending: () => {
          attempt.sent = true;
          setStage("sending");
        },
      });
      tell?.({ kind: "request", request: updated });
      if (isCurrent()) {
        apply(updated);
        setSigned(true);
      }
      return { kind: "recorded", request: updated };
    } catch (err) {
      const failed = signingFailure(err);
      if (failed.kind === "conflict" || failed.kind === "invalid_state") {
        tell?.({ kind: "signature refused", request: current });
      }
      if (isCurrent() && attempt.sent) {
        setStage("checking");
      }
      if (failed.kind === "unauthorized") {
        // The session is over, whatever is on screen by now.
        onUnauthorized();
        return { kind: "none" };
      }
      if (failed.kind === "refused") {
        const reason = isCurrent()
          ? await Promise.race([loadViewerReason(current, isCurrent), ended])
          : null;
        return fail(failed.kind, releaseRefusalMessage(reason));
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
        const outcome = fail(failed.kind, message);
        const reloaded = isCurrent()
          ? await Promise.race([reloadAfterFailure(current, isCurrent), ended])
          : null;
        if (reloaded) {
          setFailure({ kind: failed.kind, message, reloaded });
        }
        return outcome;
      }
      return fail(failed.kind, failed.message);
    } finally {
      if (isCurrent()) {
        attemptRef.current = null;
        setStage(null);
        gate.unlock();
      }
    }
  };

  return {
    gate,
    request,
    busy: stage !== null,
    stage,
    failure,
    unconfirmed,
    signed,
    changed,
    show,
    latest,
    reset,
    sign,
  };
}
