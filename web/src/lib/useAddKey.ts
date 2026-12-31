import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  AddKeyConfirmation,
  AddKeyConfirmResponse,
  ApiClient,
  ProposalSummary,
  Session,
} from "../api/client";
import {
  beginAddKeyFlow,
  confirmAddKeyFlow,
  finishAddKeyFlow,
  FlowError,
  gateErrorMessage,
  loadProposal,
  signingFailure,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import {
  addKeyResult,
  beginProblem,
  CLOSED,
  confirmFailure,
  createFailure,
  finishFailure,
  isChainInvalid,
  ranOut,
  type AddKeyAttempt,
  type KeyRequest,
} from "./addkey";
import { LIVE_REQUEST_TIMEOUT_MS } from "./useEvents";
import type { KeyList } from "./useKeyList";

/** What the open dialog signs or creates. Nothing replaces it while it is open. */
export type AddKeyStep =
  | { kind: "confirm"; confirm: AddKeyConfirmation; proposal: ProposalSummary; expiresAt: string }
  | { kind: "create"; window: AddKeyConfirmResponse; expiresAt: string };

/** One go at adding a key, from the button until the dialog is over. */
interface Run {
  step: AddKeyStep | null;
  /** Set while a key prompt is open or its answer is on its way. */
  controller: AbortController | null;
  /** The new key is on its way, so closing can't take it back. */
  sent: boolean;
  /** The person closed the dialog while it was. */
  closed: boolean;
}

interface Notice {
  text: string;
  tone: "info" | "bad";
}

export interface UseAddKeyOptions {
  client: ApiClient;
  webauthn: WebAuthnClient;
  session: Session;
  list: KeyList;
  onStart: () => void;
  onUnauthorized: () => void;
  now: () => number;
}

export type AddKey = ReturnType<typeof useAddKey>;

/**
 * Adds another key: begin, confirm with the key of this session, then create
 * and send the new one. Every step starts with a click, and nothing is retried.
 */
export function useAddKey({
  client,
  webauthn,
  session,
  list,
  onStart,
  onUnauthorized,
  now,
}: UseAddKeyOptions) {
  const [opening, setOpening] = useState(false);
  const [step, setStep] = useState<AddKeyStep | null>(null);
  const [closed, setClosed] = useState(false);
  const [phase, setPhase] = useState<"ready" | "prompt" | "sending">("ready");
  /** What failed while the step stayed open. */
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  /** The key that this try sent last. */
  const [attempt, setAttempt] = useState<AddKeyAttempt | null>(null);
  /** Keys from earlier tries that the gate may have added, or may still add. */
  const [earlier, setEarlier] = useState<AddKeyAttempt[]>([]);
  const [request, setRequest] = useState<KeyRequest | null>(null);
  const [requestRead, setRequestRead] = useState<"ok" | "checking" | "failed" | "chain_invalid">("ok");
  // Clicks and late answers go by these, never by what was last rendered.
  const runRef = useRef<Run | null>(null);
  const mountedRef = useRef(false);
  const requestSeq = useRef(0);
  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);
  const personId = session.person.person_id;

  const end = useCallback((next: Notice | null = null) => {
    runRef.current = null;
    setOpening(false);
    setStep(null);
    setClosed(false);
    setPhase("ready");
    setError(null);
    setNotice(next);
  }, []);

  /** True when the session is over: sign-in replaces the page and nothing is claimed. */
  const signedOut = (err: unknown): boolean => {
    if (!(err instanceof FlowError && err.status === 401)) {
      return false;
    }
    if (mountedRef.current) {
      end();
      setAttempt(null);
      setEarlier([]);
      setRequest(null);
      onUnauthorized();
    }
    return true;
  };

  // Leaving the page closes the prompt, and no late answer changes anything.
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      const run = runRef.current;
      runRef.current = null;
      if (run && !run.sent) {
        run.controller?.abort();
      }
    };
  }, []);

  const showRequest = (next: KeyRequest | null) => {
    requestSeq.current += 1;
    setRequest(next);
    setRequestRead("ok");
  };

  const openStep = (run: Run, next: AddKeyStep) => {
    run.step = next;
    run.controller = null;
    setStep(next);
    setPhase("ready");
    setError(null);
  };

  const start = async () => {
    if (runRef.current) {
      return;
    }
    const run: Run = { step: null, controller: null, sent: false, closed: false };
    runRef.current = run;
    setOpening(true);
    setNotice(null);
    // A new try doesn't answer what became of the keys before it.
    setEarlier(
      [...earlier, ...(attempt ? [attempt] : [])].filter(
        (sent) => addKeyResult(sent, list.latestKeys())?.kind === "unknown",
      ),
    );
    setAttempt(null);
    onStart();
    try {
      const answer = await beginAddKeyFlow(liveClient);
      if (runRef.current !== run) {
        return;
      }
      const problem = beginProblem(answer, session);
      if (problem) {
        end({ text: problem, tone: "bad" });
        return;
      }
      const { proposal, confirm } = answer;
      if (!confirm) {
        end();
        showRequest(proposal);
        return;
      }
      setOpening(false);
      showRequest(null);
      openStep(run, { kind: "confirm", confirm, proposal, expiresAt: confirm.expires_at });
    } catch (err) {
      if (!signedOut(err) && runRef.current === run) {
        end({ text: gateErrorMessage(err), tone: "bad" });
      }
    }
  };

  /** The run whose key prompt may open now for the step on screen, or null. */
  const beginPrompt = (): Run | null => {
    const run = runRef.current;
    if (!run || !step || run.step !== step || run.controller) {
      return null;
    }
    if (now() >= Date.parse(step.expiresAt)) {
      end({ text: ranOut(step.expiresAt), tone: "info" });
      return null;
    }
    run.controller = new AbortController();
    setPhase("prompt");
    setError(null);
    return run;
  };

  /** The step is still open for another go. */
  const allowRetry = (run: Run, message: string | null) => {
    run.controller = null;
    run.sent = false;
    setPhase("ready");
    setError(message);
  };

  const confirm = async () => {
    const run = step?.kind === "confirm" ? beginPrompt() : null;
    if (!run || step?.kind !== "confirm") {
      return;
    }
    try {
      const window = await confirmAddKeyFlow(step.confirm, {
        client: liveClient,
        webauthn,
        signal: run.controller!.signal,
        onSending: () => setPhase("sending"),
      });
      if (runRef.current === run) {
        openStep(run, { kind: "create", window, expiresAt: window.expires_at });
      }
    } catch (err) {
      if (signedOut(err) || runRef.current !== run) {
        return;
      }
      const failed = signingFailure(err);
      if (failed.kind === "cancelled" || failed.kind === "key_error") {
        allowRetry(run, failed.message);
      } else {
        end({ text: confirmFailure(err), tone: "bad" });
      }
    }
  };

  const create = async () => {
    const run = step?.kind === "create" ? beginPrompt() : null;
    if (!run || step?.kind !== "create") {
      return;
    }
    setAttempt(null);
    let sent: AddKeyAttempt | null = null;
    try {
      const credential = await finishAddKeyFlow(step.window, {
        client: liveClient,
        webauthn,
        signal: run.controller!.signal,
        personId,
        onSending: (credentialId) => {
          run.sent = true;
          sent = { credentialId, personId, finish: null, after: 0 };
          setAttempt(sent);
          setPhase("sending");
        },
      });
      if (runRef.current === run) {
        list.onAdded(credential);
        setAttempt({ ...sent!, finish: { kind: "added", credential } });
        end();
      }
    } catch (err) {
      if (signedOut(err) || runRef.current !== run) {
        return;
      }
      if (!sent) {
        allowRetry(run, createFailure(err));
        return;
      }
      const answered: AddKeyAttempt = {
        ...(sent as AddKeyAttempt),
        finish: finishFailure(err),
        after: list.lastRead(),
      };
      setAttempt(answered);
      // Nothing is said about the new key before the list has answered.
      const signedIn = await list.readKeys();
      if (!signedIn || runRef.current !== run) {
        return;
      }
      if (addKeyResult(answered, list.latestKeys())?.kind === "retry" && !run.closed) {
        allowRetry(run, null);
      } else {
        end();
      }
    }
  };

  /** What is known now about the key that was sent last. */
  const result = attempt && addKeyResult(attempt, list.keys);
  const earlierResults = earlier.flatMap((sent) => {
    const known = addKeyResult(sent, list.keys);
    return known ? [{ ...known, credentialId: sent.credentialId }] : [];
  });

  const close = () => {
    const run = runRef.current;
    if (!run?.step) {
      return;
    }
    if (run.sent) {
      run.closed = true;
      setClosed(true);
      return;
    }
    run.controller?.abort();
    // A refused key keeps its own sentence, which the page shows now.
    end(result ? null : { text: CLOSED, tone: "info" });
  };

  // A step that runs out closes by itself while no key prompt is open.
  useEffect(() => {
    if (!step || phase !== "ready") {
      return;
    }
    const left = Date.parse(step.expiresAt) - now();
    const timer = setTimeout(
      () => end({ text: ranOut(step.expiresAt), tone: "info" }),
      Math.min(Math.max(0, left), 2_000_000_000),
    );
    return () => clearTimeout(timer);
  }, [step, phase, now, end]);

  /** Rereads the request on screen, and drops a notice about an attempt that is over. */
  const refresh = async () => {
    setNotice(null);
    if (!request) {
      return;
    }
    const seq = ++requestSeq.current;
    setRequestRead("checking");
    try {
      const next = await loadProposal(request.proposal_id, { client: liveClient });
      if (seq === requestSeq.current) {
        showRequest(next);
      }
    } catch (err) {
      if (!signedOut(err) && seq === requestSeq.current) {
        setRequestRead(isChainInvalid(err) ? "chain_invalid" : "failed");
      }
    }
  };

  return {
    opening,
    /** Nothing can be started now. */
    busy: opening || step !== null,
    /** The step on screen; null while its dialog is closed. */
    step: closed ? null : step,
    phase,
    error,
    notice,
    result,
    earlierResults,
    request,
    requestRead,
    start,
    confirm,
    create,
    close,
    refresh,
  };
}
