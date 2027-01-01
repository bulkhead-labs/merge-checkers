import type { Ref } from "react";
import type { Proposal } from "../api/client";
import type { ChangeState } from "../lib/changestate";
import { formatWhen } from "../lib/keystate";
import { personName } from "../lib/prwords";
import { TEST_IDS } from "../testids";
import { Button } from "./Button";
import { ProblemBanner } from "./ProblemBanner";

export interface ChangeButton {
  label: string;
  variant: "primary" | "secondary";
  testId: string;
  disabled?: boolean;
  buttonRef?: Ref<HTMLButtonElement>;
  onClick?: () => void;
}

export interface ChangeBoxProps {
  proposal: Proposal;
  state: ChangeState;
  names: Record<string, string> | null;
  personId: string;
  /** Why it can't be approved here now, beside the button. */
  block: string | null;
  /** Loads again what is missing for that. */
  onRetry?: () => void;
  /** Why the reader can't reject it. */
  rejectBlock: string | null;
  /** A read found that the change would sign something else. */
  changed: boolean;
  error: string | null;
  buttons: ChangeButton[];
  /** Missing while a request that can't be repeated is on its way. */
  onSwitchKey?: () => void;
  boxRef?: Ref<HTMLElement>;
}

/** The decision box of a change: how it stands, who approved it, then what the reader can do. */
export function ChangeBox({
  proposal,
  state,
  names,
  personId,
  block,
  onRetry,
  rejectBlock,
  changed,
  error,
  buttons,
  onSwitchKey,
  boxRef,
}: ChangeBoxProps) {
  const { approvals, quorum } = proposal;
  return (
    <aside ref={boxRef} tabIndex={-1} className="decision-box" aria-label="Decision">
      <div
        className="decision-box-words"
        role="status"
        data-testid={TEST_IDS.proposalState}
        data-state={proposal.status}
      >
        <h3 className="decision-box-title">{state.title}</h3>
        {state.text.map((sentence) => (
          <p key={sentence}>{sentence}</p>
        ))}
        <p data-testid={TEST_IDS.proposalQuorum}>
          {quorum.approved_people} of {quorum.required_people}{" "}
          {quorum.required_people === 1 ? "approval" : "approvals"} so far
          {approvals.length === 0 ? "." : ":"}
        </p>
        {approvals.length > 0 ? (
          <ul className="plain-list">
            {approvals.map((approval) => (
              <li key={approval.seq}>
                <bdi>{personName(approval.person_id, names, personId)}</bdi>, {formatWhen(approval.signed_at)}
              </li>
            ))}
          </ul>
        ) : null}
      </div>
      {changed ? (
        <div className="warning-banner" role="status" data-testid={TEST_IDS.proposalChanged}>
          This request changed. Reload the page before signing.
        </div>
      ) : null}
      <ProblemBanner message={error} />
      {state.open && block ? (
        <div className="warning-banner">
          <span role="status" data-testid={TEST_IDS.proposalApproveBlocked}>
            {block}
          </span>{" "}
          {onRetry ? (
            <button
              type="button"
              className="link-button"
              data-testid={TEST_IDS.proposalRetryButton}
              onClick={onRetry}
            >
              Retry
            </button>
          ) : null}
        </div>
      ) : null}
      {rejectBlock ? (
        <p className="hint" data-testid={TEST_IDS.proposalRejectBlocked}>
          {rejectBlock}
        </p>
      ) : null}
      {buttons.length > 0 ? (
        <div className="decision-box-actions">
          {buttons.map(({ label, testId, buttonRef, ...button }) => (
            <Button key={testId} ref={buttonRef} data-testid={testId} {...button}>
              {label}
            </Button>
          ))}
        </div>
      ) : null}
      {state.open ? (
        <p className="hint">
          Only admins can approve or reject. The gate checks when you sign. To approve, it must be the
          key you signed in with.
        </p>
      ) : state.rejectable ? (
        <p className="hint">Only admins can reject. The gate checks that first.</p>
      ) : null}
      {state.open && onSwitchKey ? (
        <p className="hint">
          Not your key?{" "}
          <button type="button" className="link-button" onClick={onSwitchKey}>
            Sign out and sign in with a different key
          </button>
        </p>
      ) : null}
    </aside>
  );
}
