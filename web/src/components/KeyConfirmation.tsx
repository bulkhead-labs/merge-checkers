import { useEffect, useRef, type ReactNode } from "react";
import { TEST_IDS } from "../testids";
import { Button } from "./Button";
import { Callout } from "./Callout";
import { Details } from "./Details";
import { Dialog } from "./Dialog";
import { FieldList } from "./FieldList";
import { ProblemBanner } from "./ProblemBanner";
import { SignedFields, type SignedFieldRow } from "./SignedFields";
import { TextBlock } from "./TextBlock";

export interface KeyWarning {
  id: string;
  tone: "warning" | "bad";
  content: ReactNode;
}

export interface KeyConfirmationProps {
  title: ReactNode;
  /** What will happen, built from what is signed. */
  sentence: ReactNode;
  /** Short lines below it, which are true whatever happens next. */
  points?: ReactNode[];
  /** Always in view, never inside the closed section. */
  warnings?: KeyWarning[];
  /** Directly below the sentence. */
  children?: ReactNode;
  /** Exactly what the key signs, shown in a closed section. No rows: the text has it all. */
  signs: { rows: SignedFieldRow[]; text: string; digest: string };
  /** What failed, beside the buttons. It is an alert of its own. */
  error?: string | null;
  /** The state, below the error. */
  message?: ReactNode;
  /**
   * "checking": signing failed and the page looks up what is true now. "blocked":
   * this can't be signed any more, so there is no key button.
   */
  phase: "ready" | "prompt" | "sending" | "checking" | "blocked";
  actionLabel: string;
  onConfirm: () => void;
  onClose: () => void;
  /** Goes back to the step before, until the signature is on its way. */
  onBack?: () => void;
  returnFocus?: () => HTMLElement | null;
}

/**
 * Asks for a key on the page the person is reading. It only draws and reports
 * clicks: what is signed, and whether it still may be, is up to the page.
 */
export function KeyConfirmation({
  title,
  sentence,
  points = [],
  warnings = [],
  children,
  signs,
  error,
  message,
  phase,
  actionLabel,
  onConfirm,
  onClose,
  onBack,
  returnFocus,
}: KeyConfirmationProps) {
  const closeRef = useRef<HTMLButtonElement>(null);
  const busy = phase !== "ready" && phase !== "blocked";
  const unsent = phase === "ready" || phase === "prompt";

  useEffect(() => {
    // The key button is gone; if it had the focus, nothing has it now.
    if (phase === "blocked" && document.activeElement === document.body) {
      closeRef.current?.focus();
    }
  }, [phase]);

  return (
    <Dialog
      open
      title={title}
      onClose={onClose}
      className="key-confirmation"
      testId={TEST_IDS.keyConfirmation}
      returnFocus={returnFocus}
      actions={
        <>
          <div className="key-confirmation-message">
            {/* Not inside the status: screen readers would read it twice. */}
            <ProblemBanner message={error} />
            <div role="status">{message}</div>
          </div>
          {onBack && unsent ? (
            <Button data-testid={TEST_IDS.keyConfirmationBack} onClick={onBack}>
              Back
            </Button>
          ) : null}
          <Button ref={closeRef} data-testid={TEST_IDS.keyConfirmationClose} onClick={onClose}>
            {unsent ? "Cancel" : "Close"}
          </Button>
          {phase === "blocked" ? null : (
            // Not `disabled` while busy: that would drop the focus.
            <Button
              variant="primary"
              data-testid={TEST_IDS.keyConfirmationConfirm}
              aria-disabled={busy ? true : undefined}
              onClick={busy ? undefined : onConfirm}
            >
              {phase === "prompt"
                ? "Waiting for your key…"
                : phase === "sending"
                  ? "Sending your signature…"
                  : phase === "checking"
                    ? "Checking the latest state…"
                    : actionLabel}
            </Button>
          )}
        </>
      }
    >
      <p className="key-confirmation-sentence">{sentence}</p>
      {children}
      {warnings.map((warning) => (
        <Callout key={warning.id} tone={warning.tone}>
          {warning.content}
        </Callout>
      ))}
      {points.length > 0 ? (
        <ul className="key-confirmation-points">
          {points.map((point, index) => (
            <li key={index}>{point}</li>
          ))}
        </ul>
      ) : null}
      <Details summary="Exactly what your key signs" testId={TEST_IDS.keyConfirmationSigns}>
        {signs.rows.length > 0 ? <SignedFields rows={signs.rows} /> : null}
        <TextBlock
          text={signs.text}
          label="What you are signing"
          testId={TEST_IDS.keyConfirmationText}
        />
        <FieldList
          fields={[
            {
              label: "Digest",
              value: signs.digest,
              mono: true,
              testId: TEST_IDS.keyConfirmationDigest,
            },
          ]}
        />
        <p className="hint">
          Signing uses a fresh WebAuthn assertion over the digest above with user verification
          required.
        </p>
      </Details>
    </Dialog>
  );
}
