import { useCallback, useEffect, useRef, useState } from "react";
import type { ApiClient, DenyBeginResponse } from "../api/client";
import {
  beginDenyFlow,
  DENY_WRONG_ANSWER_CODE,
  finishDenyFlow,
  signingFailure,
  toFlowError,
  type PullRef,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import {
  DENY_ALREADY,
  DENY_TOO_LATE,
  DENY_TTL_MS,
  DENY_WRONG_ANSWER,
  denyRefusal,
  denyStartError,
  reasonIsReady,
  type DenyLine,
} from "./denywords";
import { namesDeny, readerDenied, type Answer, type Known } from "./releasefacts";
import type { SigningStage } from "./useReleaseSigning";
import type { RefreshGate } from "./useEvents";

/** What the dialog shows. `begun` is the gate's checked answer, and what the key signs. */
export type DenyStep =
  | { step: "reason"; busy: boolean; error: string | null }
  | { step: "key"; begun: DenyBeginResponse; stage: SigningStage | null; error: string | null };

/** One key prompt and the signature it sends. */
interface DenyAttempt {
  id: string;
  controller: AbortController;
  /** The signature is on its way, so aborting can't take it back. */
  sent: boolean;
  /** The reader closed the dialog after that. The attempt goes on without it. */
  closed: boolean;
  /** Why the gate refused it, while the page is read to see if it recorded the deny after all. */
  refused: string | null;
}

export interface UseDenySigningOptions {
  client: ApiClient;
  webauthn: WebAuthnClient;
  pull: PullRef;
  personId: string;
  /** The page's one refresh gate: nothing is read while the key prompt is open. */
  gate: RefreshGate;
  /** What the page has been told, as last drawn. */
  known: Known | null;
  /** The same, right now. */
  latest: () => Known;
  /** Takes in the answer to a signature. */
  tell: (answer: Answer) => void;
  /** Hands the decision box the attempt's last line; null takes away the line of that deny. */
  say: (deny: string, line: DenyLine | null) => void;
  /** Reads the page while the gate is locked. It ends by itself. */
  readPage: (isCurrent: () => boolean) => Promise<unknown>;
  onUnauthorized: () => void;
}

export interface DenySigning {
  /** Null while the dialog is closed. */
  dialog: DenyStep | null;
  /** Kept for this pull request while the page is open, and nowhere else. */
  reason: string;
  setReason: (reason: string) => void;
  open: () => void;
  /** Closes the dialog, whatever it was doing; a signature already sent still arrives. */
  close: () => void;
  /** Starts the deny with the typed reason. */
  next: () => Promise<void>;
  back: () => void;
  confirm: () => Promise<void>;
}

/**
 * Denies one pull request: the reason, then the key. What the key signs is what the gate
 * answered to the reason, and it is on screen. A lost or refused answer never reads as "not
 * recorded": the page is read again, and an answer that names the deny settles it.
 */
export function useDenySigning(options: UseDenySigningOptions): DenySigning {
  const { client, webauthn, pull, personId, gate, known } = options;
  const [dialog, setDialogState] = useState<DenyStep | null>(null);
  const [reason, setReasonState] = useState("");
  const dialogRef = useRef<DenyStep | null>(null);
  const reasonRef = useRef("");
  const attemptRef = useRef<DenyAttempt | null>(null);
  /** The last deny whose signature was sent: its reason goes once an answer names it. */
  const sentRef = useRef<string | null>(null);
  /** Raised as the dialog opens, closes or starts again, so a late answer finds nothing. */
  const epochRef = useRef(0);
  const optionsRef = useRef(options);
  optionsRef.current = options;

  const setDialog = useCallback((next: DenyStep | null) => {
    epochRef.current += 1;
    dialogRef.current = next;
    setDialogState(next);
  }, []);
  const setReason = useCallback((next: string) => {
    reasonRef.current = next;
    setReasonState(next);
  }, []);
  const askAgain = useCallback(
    (error: string | null) => setDialog({ step: "reason", busy: false, error }),
    [setDialog],
  );

  /** Ends an attempt whose signature wasn't sent. */
  const abort = useCallback(() => {
    const attempt = attemptRef.current;
    if (!attempt || attempt.sent) {
      return false;
    }
    attemptRef.current = null;
    attempt.controller.abort();
    gate.unlock();
    return true;
  }, [gate]);

  const recorded = useCallback(() => {
    sentRef.current = null;
    setReason("");
    setDialog(null);
  }, [setReason, setDialog]);

  const open = useCallback(() => {
    if (sentRef.current && namesDeny(optionsRef.current.latest(), sentRef.current)) {
      recorded();
    }
    askAgain(null);
  }, [askAgain, recorded]);

  const close = useCallback(() => {
    const current = dialogRef.current;
    if (!current) {
      return;
    }
    const attempt = attemptRef.current;
    setDialog(null);
    if (abort()) {
      optionsRef.current.say(attempt!.id, { deny: attempt!.id, state: "cancelled", text: "Nothing was signed." });
    } else if (attempt?.refused) {
      attemptRef.current = null;
      optionsRef.current.say(attempt.id, { deny: attempt.id, state: "failed", text: attempt.refused });
      gate.unlock();
    } else if (attempt && !attempt.closed) {
      attempt.closed = true;
      optionsRef.current.say(attempt.id, {
        deny: attempt.id,
        state: "sent",
        text: "Your signature was sent. Waiting for the gate's answer.",
      });
      gate.unlock();
    }
  }, [abort, gate, setDialog]);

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

  // A failed or late answer can be to a deny that was recorded. Any answer can say so.
  useEffect(() => {
    const attempt = attemptRef.current;
    if (known && sentRef.current && (!attempt || attempt.closed) && namesDeny(known, sentRef.current)) {
      attemptRef.current = null;
      recorded();
    }
  }, [known, recorded]);

  // The reader denied it somewhere else, so the gate would refuse what the key signs.
  useEffect(() => {
    if (known && dialog?.step === "key" && !attemptRef.current && readerDenied(known)) {
      askAgain(DENY_ALREADY);
    }
  }, [known, dialog, askAgain]);

  // By elapsed time: the clocks of the gate and the browser can differ.
  const begunId = dialog?.step === "key" ? dialog.begun.deny_id : null;
  useEffect(() => {
    if (!begunId) {
      return;
    }
    const timer = setTimeout(() => {
      if (attemptRef.current?.sent) {
        return;
      }
      abort();
      askAgain(DENY_TOO_LATE);
    }, DENY_TTL_MS);
    return () => clearTimeout(timer);
  }, [begunId, abort, askAgain]);

  const next = async () => {
    const current = dialogRef.current;
    const wanted = reasonRef.current;
    if (current?.step !== "reason" || current.busy || !reasonIsReady(wanted)) {
      return;
    }
    setDialog({ step: "reason", busy: true, error: null });
    const epoch = epochRef.current;
    try {
      const begun = await beginDenyFlow(client, pull, wanted);
      if (epoch === epochRef.current) {
        setDialog({ step: "key", begun, stage: null, error: null });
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
      askAgain(failed.code === DENY_WRONG_ANSWER_CODE ? DENY_WRONG_ANSWER : denyStartError(failed));
      if (failed.status === 403 || failed.status === 409) {
        // The page said that the reader can deny.
        void gate.refresh();
      }
    }
  };

  const back = useCallback(() => {
    if (dialogRef.current?.step === "key" && !attemptRef.current?.sent) {
      abort();
      askAgain(null);
    }
  }, [abort, askAgain]);

  const confirm = async () => {
    const current = dialogRef.current;
    if (
      current?.step !== "key" ||
      // Never sign what isn't on screen yet.
      dialog?.step !== "key" ||
      dialog.begun !== current.begun ||
      attemptRef.current ||
      gate.isLocked()
    ) {
      return;
    }
    const { begun } = current;
    const { action, deny_id: id } = begun;
    const attempt: DenyAttempt = { id, controller: new AbortController(), sent: false, closed: false, refused: null };
    attemptRef.current = attempt;
    const isCurrent = () => attemptRef.current === attempt;
    const show = (stage: SigningStage | null, error: string | null = null) => {
      if (isCurrent() && !attempt.closed) {
        setDialog({ step: "key", begun, stage, error });
      }
    };
    /** Ends the attempt. The gate is this attempt's until the dialog was closed. */
    const end = () => {
      attemptRef.current = null;
      if (attempt.closed) {
        void gate.refresh();
      } else {
        gate.unlock();
      }
    };
    gate.lock();
    show("prompt");
    try {
      const { at } = await finishDenyFlow(begun, pull, {
        client,
        webauthn,
        signal: attempt.controller.signal,
        onSending: () => {
          attempt.sent = true;
          sentRef.current = id;
          show("sending");
        },
      });
      if (!isCurrent()) {
        return;
      }
      optionsRef.current.tell({
        kind: "deny recorded",
        deny: { deny_id: id, pr: action.pr, person_id: personId, reason: action.reason, at, overruled: false },
      });
      recorded();
      optionsRef.current.say(id, null);
      end();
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
        // Nothing was sent, so the gate still has the deny that was started.
        show(null, failed.message);
        end();
        return;
      }
      if (failed.kind === "unconfirmed") {
        setDialog(null);
        optionsRef.current.say(id, { deny: id, state: "unconfirmed", text: failed.message });
        end();
        return;
      }
      const text = denyRefusal(toFlowError(error, ""));
      if (!attempt.closed) {
        attempt.refused = text;
        show("checking");
        await optionsRef.current.readPage(isCurrent);
        if (!isCurrent()) {
          return;
        }
      }
      if (namesDeny(optionsRef.current.latest(), id)) {
        recorded();
        optionsRef.current.say(id, null);
      } else if (attempt.closed) {
        optionsRef.current.say(id, { deny: id, state: "failed", text });
      } else {
        askAgain(text);
      }
      end();
    }
  };

  return { dialog, reason, setReason, open, close, next, back, confirm };
}
