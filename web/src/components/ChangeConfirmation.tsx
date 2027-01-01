import type { Proposal, Session } from "../api/client";
import { withReloadResult } from "../auth/flows";
import type { ChangeState } from "../lib/changestate";
import { proposalActionRows, type ChangeWords } from "../lib/changewords";
import type { SigningFailureLine } from "../lib/signing";
import type { LiveFeedStatus } from "../lib/useEvents";
import type { SigningStage } from "../lib/useReleaseSigning";
import { ChangeRisks } from "./ChangeRisks";
import { KeyConfirmation, type KeyWarning } from "./KeyConfirmation";
import { LIVE_UNHEALTHY_MESSAGE } from "./LiveStatus";

const GATE_CHECKS = "The gate checks again when you sign.";

/** How the last reread of the change went. */
export type Reread = "ok" | "failed" | "chain_invalid";

/** The event log's own warning, for a dialog about a change. */
export function eventLogWarnings(live: LiveFeedStatus, reread: Reread): KeyWarning[] {
  return live === "unhealthy" || reread === "chain_invalid"
    ? [{ id: "event-log", tone: "bad", content: LIVE_UNHEALTHY_MESSAGE }]
    : [];
}

/** Says when the page may not have heard of the newest state. */
export function MayBeOld({ live, reread }: { live: LiveFeedStatus; reread: Reread }) {
  return (
    <>
      {live === "off" ? (
        <p className="hint">Live updates are off, so this page may not notice a change. {GATE_CHECKS}</p>
      ) : null}
      {reread === "failed" ? <p className="hint">Couldn&apos;t check for changes. {GATE_CHECKS}</p> : null}
    </>
  );
}

export interface ChangeConfirmationProps {
  proposal: Proposal;
  words: ChangeWords;
  state: ChangeState;
  session: Session;
  /** Why the page doesn't let anyone approve it now. */
  block: string | null;
  changed: boolean;
  reread: Reread;
  live: LiveFeedStatus;
  stage: SigningStage | null;
  failure: SigningFailureLine | null;
  /** An answer was lost and the change hasn't been read since. */
  unconfirmed: boolean;
  onConfirm: () => void;
  onClose: () => void;
  returnFocus?: () => HTMLElement | null;
}

/**
 * Asks for a key to approve one change. All it says comes from the page's own
 * words and state on every render, so the two can't disagree.
 */
export function ChangeConfirmation({
  proposal,
  words,
  state,
  session,
  block,
  changed,
  reread,
  live,
  stage,
  failure,
  unconfirmed,
  onConfirm,
  onClose,
  returnFocus,
}: ChangeConfirmationProps) {
  const stopped = changed
    ? "What your key would sign has changed. Close this and start again."
    : !state.open
      ? `${state.title}. ${state.text[0]}`
      : block;
  return (
    <KeyConfirmation
      title={<bdi>{words.question}</bdi>}
      sentence={words.sentence}
      warnings={eventLogWarnings(live, reread)}
      points={
        stopped
          ? []
          : [
              ...state.text,
              <>
                If the gate accepts your approval, it is recorded as <bdi>{session.person.github_login}</bdi>.
              </>,
              "It must be the key you signed in with. For a different key, sign out and sign in with it first.",
            ]
      }
      signs={{
        rows: proposalActionRows(proposal.action),
        text: proposal.display,
        digest: proposal.digest,
      }}
      error={
        failure
          ? failure.reloaded === "failed"
            ? `${failure.message} We couldn't load the latest state. Close this and use Refresh before you try again.`
            : withReloadResult(failure.message, failure.reloaded)
          : null
      }
      message={
        stopped ? (
          <p className="key-confirmation-block">{stopped}</p>
        ) : (
          <MayBeOld live={live} reread={failure?.reloaded === "failed" ? "ok" : reread} />
        )
      }
      phase={stopped ? "blocked" : (stage ?? (unconfirmed ? "blocked" : "ready"))}
      actionLabel="Approve with your key"
      onConfirm={onConfirm}
      onClose={onClose}
      returnFocus={returnFocus}
    >
      <ChangeRisks words={words} inDialog />
    </KeyConfirmation>
  );
}
