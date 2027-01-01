import type { Proposal, RejectBeginResponse } from "../api/client";
import type { ChangeState } from "../lib/changestate";
import { knowsAction, type ChangeWords } from "../lib/changewords";
import { REJECT_EFFECTS, REJECT_SENTENCE, rejectActionRows } from "../lib/rejectwords";
import type { RejectState } from "../lib/useRejectSigning";
import type { LiveFeedStatus } from "../lib/useEvents";
import { eventLogWarnings, MayBeOld, type Reread } from "./ChangeConfirmation";
import { KeyConfirmation } from "./KeyConfirmation";

export interface RejectConfirmationProps {
  proposal: Proposal;
  words: ChangeWords;
  state: ChangeState;
  /** The gate's checked answer: what the key signs. */
  begun: RejectBeginResponse;
  stage: RejectState["stage"];
  login: string;
  /** A read found another change than the one the key would reject. */
  changed: boolean;
  reread: Reread;
  live: LiveFeedStatus;
  error: string | null;
  onConfirm: () => void;
  onClose: () => void;
  returnFocus?: () => HTMLElement | null;
}

/** Asks for a key to reject one change. An approval doesn't stop it, and being closed does. */
export function RejectConfirmation({
  proposal,
  words,
  state,
  begun,
  stage,
  login,
  changed,
  reread,
  live,
  error,
  onConfirm,
  onClose,
  returnFocus,
}: RejectConfirmationProps) {
  const stopped = changed
    ? "What this page shows has changed. Close this and reload the page."
    : state.rejectable
      ? null
      : `${state.title}. ${state.text[0]}`;
  return (
    <KeyConfirmation
      title={
        knowsAction(proposal.action) ? (
          <>
            Reject “<bdi>{words.title}</bdi>”?
          </>
        ) : (
          "Reject this change?"
        )
      }
      sentence={REJECT_SENTENCE}
      warnings={eventLogWarnings(live, reread)}
      points={
        stopped
          ? []
          : [
              ...REJECT_EFFECTS,
              <>
                If the gate accepts your signature, it is recorded as <bdi>{login}</bdi>.
              </>,
            ]
      }
      signs={{ rows: rejectActionRows(begun.action), text: begun.display, digest: begun.options.challenge }}
      error={error}
      message={
        stopped ? <p className="key-confirmation-block">{stopped}</p> : <MayBeOld live={live} reread={reread} />
      }
      phase={stopped ? "blocked" : stage === "starting" ? "ready" : (stage ?? "ready")}
      actionLabel="Reject with your key"
      onConfirm={onConfirm}
      onClose={onClose}
      returnFocus={returnFocus}
    />
  );
}
