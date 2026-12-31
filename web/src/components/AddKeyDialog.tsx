import type { PolicyDocument } from "../api/client";
import { newKeyWaitText, openUntil } from "../lib/addkey";
import type { AddKey } from "../lib/useAddKey";
import { proposalActionRows } from "../screens/Proposal";
import { TEST_IDS } from "../testids";
import { Button } from "./Button";
import { Dialog } from "./Dialog";
import { KeyConfirmation } from "./KeyConfirmation";
import { ProblemBanner } from "./ProblemBanner";

export interface AddKeyDialogProps {
  add: AddKey;
  /** The rules as they are now; null while they aren't known. */
  policy: PolicyDocument | null;
  returnFocus: () => HTMLElement | null;
}

/** The two steps of adding a key. Each has a button of its own: browsers want a click per prompt. */
export function AddKeyDialog({ add, policy, returnFocus }: AddKeyDialogProps) {
  const { step, phase, error, result } = add;
  if (step?.kind === "confirm") {
    const { confirm, proposal } = step;
    const signsRequest = proposal.status === "pending";
    return (
      <KeyConfirmation
        title="First, confirm it's you"
        sentence={
          <>
            Confirm with the key you signed in with. This lets you add <strong>one</strong> new key
            to your own account.
          </>
        }
        points={[
          openUntil(1, step.expiresAt),
          ...(signsRequest
            ? ["Your signature also approves this request. Yours is the only approval still missing."]
            : []),
        ]}
        signs={{
          rows: signsRequest ? proposalActionRows(proposal.action) : [],
          text: confirm.display,
          digest: confirm.options.challenge,
        }}
        error={error}
        phase={phase}
        actionLabel="Use my current key"
        onConfirm={() => void add.confirm()}
        onClose={add.close}
        returnFocus={returnFocus}
      />
    );
  }
  if (step?.kind !== "create") {
    return null;
  }
  const busy = phase !== "ready";
  const checking = result?.kind === "checking";
  const waits = newKeyWaitText(policy);
  return (
    <Dialog
      open
      title="Now add your new key"
      onClose={add.close}
      className="key-confirmation"
      testId={TEST_IDS.addKeyDialog}
      returnFocus={returnFocus}
      actions={
        <>
          <div className="key-confirmation-message">
            <ProblemBanner message={error ?? (result?.kind === "retry" && !busy ? result.text : null)} />
            <div role="status">{checking ? <p>{result.text}</p> : null}</div>
          </div>
          <Button data-testid={TEST_IDS.addKeyClose} onClick={add.close}>
            {phase === "sending" ? "Close" : "Cancel"}
          </Button>
          {/* Not `disabled` while busy: that would drop the focus. */}
          <Button
            variant="primary"
            data-testid={TEST_IDS.addKeyCreate}
            aria-disabled={busy ? true : undefined}
            onClick={busy ? undefined : () => void add.create()}
          >
            {phase === "prompt"
              ? "Waiting for your new key…"
              : phase === "ready"
                ? "Add the new key"
                : checking
                  ? "Checking your keys…"
                  : "Adding your new key…"}
          </Button>
        </>
      }
    >
      <p className="key-confirmation-sentence">
        Plug in your security key, or choose where to save a new passkey. Your browser takes it from
        here.
      </p>
      <ul className="key-confirmation-points">
        <li>{openUntil(2, step.expiresAt)} Use a key that isn&apos;t on your account yet.</li>
        {policy && !policy.release.allow_synced_passkeys ? (
          <li>Your rules don&apos;t accept synced passkeys.</li>
        ) : null}
        {waits ? <li>{waits}</li> : null}
      </ul>
    </Dialog>
  );
}
