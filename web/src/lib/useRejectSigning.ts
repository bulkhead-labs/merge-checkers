import { useCallback, useEffect, useRef, useState } from "react";
import type { ApiClient, Proposal, RejectBeginResponse } from "../api/client";
import {
  beginRejectFlow,
  finishRejectFlow,
  REJECT_WRONG_ANSWER_CODE,
  SIGNATURE_UNCONFIRMED,
  signingFailure,
  toFlowError,
  type ReloadResult,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import {
  REJECT_TOO_LATE,
  REJECT_TTL_MS,
  REJECT_WRONG_ANSWER,
  refusedLine,
  rejectLineAfterRead,
  rejectRefusalLine,
  rejectStartLine,
} from "./rejectwords";
import type { SigningFailureLine } from "./signing";
import type { RefreshGate } from "./useEvents";
import type { SigningStage } from "./useReleaseSigning";

export interface RejectState {
  /** What a running attempt waits for; "starting" is before any key prompt. */
  stage: "starting" | SigningStage | null;
  /** The gate's checked answer, and what the key signs. The dialog is open while it is set. */
  begun: RejectBeginResponse | null;
}

const IDLE: RejectState = { stage: null, begun: null };

export interface UseRejectSigningOptions {
  client: ApiClient;
  webauthn: WebAuthnClient;
  personId: string;
  /** The page's one refresh gate: nothing is read while the key prompt is open. */
  gate: RefreshGate;
  /** The change as last read. */
  shown: () => Proposal | null;
  /** The same, or null when a reject of it may not go on. */
  latest: () => Proposal | null;
  /** Takes in the change from the answer to a signature. */
  take: (before: Proposal, after: Proposal) => void;
  /** Reads the change while the gate is locked. */
  reread: (before: Proposal) => Promise<ReloadResult>;
  /** The page's one line about the last try, which is also Approve's. */
  say: (line: SigningFailureLine | null) => void;
  /** The answer to a signature was lost: nobody signs before the change was read again. */
  onLost: () => void;
  onUnauthorized: () => void;
}

export interface RejectSigning extends RejectState {
  start: () => Promise<void>;
  confirm: () => Promise<void>;
  /** Closes the dialog, whatever it was doing; a signature already sent still arrives. */
  close: () => void;
  /** Forgets everything, for a page that starts over. */
  reset: () => void;
}

/**
 * Rejects one suggested change. The gate answers first, before any key prompt, and what it
 * answered is what the key signs. A refused signature uses that answer up, so the dialog
 * closes and the person starts again.
 */
export function useRejectSigning(options: UseRejectSigningOptions): RejectSigning {
  const { client, webauthn, personId, gate } = options;
  const [state, setDrawn] = useState<RejectState>(IDLE);
  const stateRef = useRef<RejectState>(IDLE);
  const attemptRef = useRef<{ controller: AbortController; sent: boolean } | null>(null);
  /** Raised when the reader starts or leaves, so a late answer to begin finds nothing. */
  const epochRef = useRef(0);
  const optionsRef = useRef(options);
  optionsRef.current = options;

  const setState = useCallback((next: RejectState) => {
    stateRef.current = next;
    setDrawn(next);
  }, []);

  /** Ends an attempt whose signature wasn't sent. Some browsers never settle the prompt. */
  const abort = useCallback(() => {
    const attempt = attemptRef.current;
    if (attempt && !attempt.sent) {
      attemptRef.current = null;
      attempt.controller.abort();
      gate.unlock();
    }
  }, [gate]);

  const reset = useCallback(() => {
    epochRef.current += 1;
    abort();
    setState(IDLE);
  }, [abort, setState]);

  // Leaving the page closes the prompt. The gate stays locked, so a page that is gone reads nothing.
  useEffect(
    () => () => {
      const attempt = attemptRef.current;
      attemptRef.current = null;
      epochRef.current += 1;
      if (attempt && !attempt.sent) {
        attempt.controller.abort();
      }
    },
    [],
  );

  // By elapsed time: the clocks of the gate and the browser can differ.
  const { begun } = state;
  useEffect(() => {
    if (!begun) {
      return;
    }
    const timer = setTimeout(() => {
      // A dialog that says why it has stopped can stay, and a signature on its way goes on.
      if (!attemptRef.current?.sent && optionsRef.current.latest()) {
        reset();
        optionsRef.current.say(refusedLine(REJECT_TOO_LATE));
      }
    }, REJECT_TTL_MS);
    return () => clearTimeout(timer);
  }, [begun, reset]);

  const start = async () => {
    const change = optionsRef.current.latest();
    if (!change || stateRef.current !== IDLE || gate.isLocked()) {
      return;
    }
    const epoch = ++epochRef.current;
    setState({ stage: "starting", begun: null });
    optionsRef.current.say(null);
    try {
      const answer = await beginRejectFlow(client, change);
      if (epoch === epochRef.current) {
        // News that came meanwhile can have closed it, and then the page says so.
        setState(optionsRef.current.latest() ? { stage: null, begun: answer } : IDLE);
      }
    } catch (error) {
      const failed = toFlowError(error, "");
      if (failed.status === 401) {
        optionsRef.current.onUnauthorized();
        return;
      }
      if (epoch !== epochRef.current) {
        return;
      }
      setState(IDLE);
      const line = failed.code === REJECT_WRONG_ANSWER_CODE ? refusedLine(REJECT_WRONG_ANSWER) : rejectStartLine(failed);
      // News that came meanwhile can have closed it, and then there is nothing to try again.
      const now = optionsRef.current.shown();
      optionsRef.current.say(now ? rejectLineAfterRead(line, now, personId) : line);
      if (failed.status !== undefined) {
        // The page said that it could be rejected.
        void gate.refresh();
      }
    }
  };

  const confirm = async () => {
    const { begun: signs, stage } = stateRef.current;
    const change = optionsRef.current.latest();
    if (
      !signs ||
      // Never sign what isn't on screen yet.
      signs !== state.begun ||
      stage ||
      !change ||
      attemptRef.current ||
      gate.isLocked()
    ) {
      return;
    }
    const attempt = { controller: new AbortController(), sent: false };
    attemptRef.current = attempt;
    const isCurrent = () => attemptRef.current === attempt;
    /** Shows the stage; a dialog that the reader has closed stays closed. */
    const show = (next: SigningStage | null) => setState({ stage: next, begun: stateRef.current.begun });
    const end = (next: RejectState) => {
      attemptRef.current = null;
      setState(next);
      gate.unlock();
    };
    gate.lock();
    show("prompt");
    optionsRef.current.say(null);
    try {
      const rejected = await finishRejectFlow(signs, {
        client,
        webauthn,
        signal: attempt.controller.signal,
        onSending: () => {
          attempt.sent = true;
          show("sending");
        },
      });
      if (isCurrent()) {
        optionsRef.current.take(change, rejected);
        end(IDLE);
      }
    } catch (error) {
      const failed = signingFailure(error);
      if (failed.kind === "unauthorized") {
        optionsRef.current.onUnauthorized();
        return;
      }
      if (!isCurrent()) {
        return;
      }
      if (!attempt.sent) {
        // The gate still has the reject that was started.
        optionsRef.current.say({ ...failed, reject: true });
        end({ stage: null, begun: signs });
        return;
      }
      const refusal = toFlowError(error, "");
      // Without the gate's code, the answer isn't the gate's.
      const lost = failed.kind === "unconfirmed" || !refusal.code;
      if (lost) {
        optionsRef.current.onLost();
      }
      show("checking");
      const reloaded = await optionsRef.current.reread(change);
      if (!isCurrent()) {
        return;
      }
      const line: SigningFailureLine = {
        ...(lost ? { kind: "unconfirmed", message: SIGNATURE_UNCONFIRMED, reject: true } : rejectRefusalLine(refusal)),
        reloaded,
      };
      const now = reloaded === "shown" ? optionsRef.current.shown() : null;
      optionsRef.current.say(now ? rejectLineAfterRead(line, now, personId) : line);
      end(IDLE);
    }
  };

  const close = useCallback(() => {
    if (attemptRef.current?.sent) {
      // It still arrives, and then the box says what came of it.
      setState({ stage: stateRef.current.stage, begun: null });
    } else {
      reset();
    }
  }, [reset, setState]);

  return { ...state, start, confirm, close, reset };
}
