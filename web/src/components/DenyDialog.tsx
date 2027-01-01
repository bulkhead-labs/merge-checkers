import type { ReactNode } from "react";
import {
  DENY_REASON_MAX,
  denyEffects,
  plainSpaces,
  reasonIsReady,
  reasonLength,
  refusedCharacter,
} from "../lib/denywords";
import type { Known } from "../lib/releasefacts";
import { denyActionRows } from "../lib/releasewords";
import type { DenySigning, DenyStep } from "../lib/useDenySigning";
import { TEST_IDS } from "../testids";
import { Button } from "./Button";
import { Dialog } from "./Dialog";
import { KeyConfirmation } from "./KeyConfirmation";
import { ProblemBanner } from "./ProblemBanner";

export interface DenyDialogProps {
  deny: DenySigning;
  dialog: DenyStep;
  /** The title on the page when the reader chose Deny. It isn't signed. */
  title: string | null;
  repo: string;
  number: number;
  login: string;
  /** All that the page has been told. */
  known: Known;
  returnFocus?: () => HTMLElement | null;
}

/** Denies a pull request in two steps: the reason, then the key that signs the gate's answer. */
export function DenyDialog({ deny, dialog, title, repo, number, login, known, returnFocus }: DenyDialogProps) {
  const heading = title ? (
    <>
      Deny “<bdi>{title}</bdi>”?
    </>
  ) : (
    <>
      Deny{" "}
      <bdi>
        {repo} #{number}
      </bdi>
      ?
    </>
  );
  if (dialog.step === "reason") {
    return <ReasonStep deny={deny} dialog={dialog} heading={heading} returnFocus={returnFocus} />;
  }
  const { begun, stage, error } = dialog;
  const { action } = begun;
  return (
    <KeyConfirmation
      title={heading}
      sentence={
        <>
          You&apos;re denying{" "}
          <bdi>
            <strong>
              {action.org}/{action.repo} #{action.pr}
            </strong>
          </bdi>
          : “<bdi>{action.reason}</bdi>”
        </>
      }
      points={[
        ...denyEffects(begun, known),
        <>
          It is recorded as <bdi>{login}</bdi>.
        </>,
      ]}
      signs={{ rows: denyActionRows(action), text: begun.display, digest: begun.options.challenge }}
      error={error}
      phase={stage ?? "ready"}
      actionLabel="Deny with your key"
      onConfirm={() => void deny.confirm()}
      onClose={deny.close}
      onBack={deny.back}
      returnFocus={returnFocus}
    />
  );
}

function ReasonStep({
  deny: { reason, setReason, next, close },
  dialog: { busy, error },
  heading,
  returnFocus,
}: {
  deny: DenySigning;
  dialog: Extract<DenyStep, { step: "reason" }>;
  heading: ReactNode;
  returnFocus?: () => HTMLElement | null;
}) {
  const refused = refusedCharacter(reason);
  const length = reasonLength(reason);
  return (
    <Dialog
      open
      title={heading}
      onClose={close}
      className="key-confirmation"
      testId={TEST_IDS.denyDialog}
      returnFocus={returnFocus}
      actions={
        <>
          <div className="key-confirmation-message">
            <ProblemBanner message={error} />
          </div>
          <Button data-testid={TEST_IDS.denyClose} onClick={close}>
            Cancel
          </Button>
          <Button
            variant="primary"
            data-testid={TEST_IDS.denyContinue}
            disabled={!reasonIsReady(reason)}
            aria-disabled={busy ? true : undefined}
            onClick={busy ? undefined : () => void next()}
          >
            {busy ? "Starting…" : "Continue"}
          </Button>
        </>
      }
    >
      <div className="form-field">
        <label className="field-label" htmlFor="deny-reason">
          Why?
        </label>
        <textarea
          id="deny-reason"
          rows={3}
          data-testid={TEST_IDS.denyReason}
          value={reason}
          readOnly={busy}
          aria-invalid={refused !== null || length > DENY_REASON_MAX}
          aria-describedby="deny-reason-count deny-reason-readers"
          onChange={({ target }) => {
            const typed = plainSpaces(target.value);
            if (typed !== target.value) {
              // Written here, so that the caret stays where it is.
              const caret = target.selectionStart;
              target.value = typed;
              target.setSelectionRange?.(caret, caret);
            }
            setReason(typed);
          }}
        />
        <p className={length > DENY_REASON_MAX ? "field-error" : "hint"} id="deny-reason-count">
          {length} of {DENY_REASON_MAX}
        </p>
        {refused ? (
          <p className="field-error" role="alert">
            This character can&apos;t be used here: {refused}.
          </p>
        ) : null}
        <p className="hint" id="deny-reason-readers">
          Everyone who can read this gate can see your reason.
        </p>
      </div>
    </Dialog>
  );
}
