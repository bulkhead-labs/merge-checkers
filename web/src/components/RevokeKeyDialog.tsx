import { TEST_IDS } from "../testids";
import { Button } from "./Button";
import { Dialog } from "./Dialog";

/** What the page asks about before it starts revoking somebody's last key. */
export interface RevokeQuestion {
  credentialId: string;
  /** GitHub login, or null for the reader's own key. */
  owner: string | null;
  /** False when the release rules didn't load, so nobody knows which keys work. */
  certain: boolean;
  /** Another key, waiting or refused, would still sign them in. */
  canStillSignIn: boolean;
}

export interface RevokeKeyDialogProps {
  question: RevokeQuestion | null;
  busy?: boolean;
  onConfirm: () => void;
  onClose: () => void;
}

type LastKeyFacts = Omit<RevokeQuestion, "credentialId">;

/** The sentence shared by the dialog and the approval page. */
export function lastKeyText({ owner, certain, canStillSignIn }: LastKeyFacts): string {
  const whose = owner === null ? "your" : `${owner}'s`;
  const lead = certain
    ? `This is ${whose} last usable key.`
    : `This may be ${whose} last usable key. The keys or rules didn't load, so this page can't tell.`;
  const cannot = canStillSignIn ? "release or approve anything" : "sign in, release or approve anything";
  const effect =
    owner === null
      ? `Revoking it can lock you out: without another usable key you can't ${cannot}.`
      : `Without another usable key ${owner} can't ${cannot}.`;
  return `${lead} ${effect}`;
}

/** Asks before the last usable key goes. It is advice: the gate still allows it. */
export function RevokeKeyDialog({ question, busy = false, onConfirm, onClose }: RevokeKeyDialogProps) {
  return (
    <Dialog
      open={question !== null}
      title="Revoke the last usable key?"
      onClose={onClose}
      actions={
        question ? (
          <>
            <Button data-testid={TEST_IDS.revokeKeyCancel} onClick={onClose} disabled={busy}>
              Keep the key
            </Button>
            <Button
              variant="primary"
              data-testid={TEST_IDS.revokeKeyConfirm}
              onClick={onConfirm}
              disabled={busy}
            >
              {busy ? "Opening…" : "Review and revoke"}
            </Button>
          </>
        ) : null
      }
    >
      {question ? (
        <div data-testid={TEST_IDS.revokeKeyDialog}>
          <p>{lastKeyText(question)}</p>
          <p>
            {question.owner === null
              ? "There is no way to recover from this in the browser. Add another key first."
              : "They will need a new invite link that an admin approves."}
          </p>
          <p className="hint">Nothing changes until the revocation is signed on the next page.</p>
        </div>
      ) : null}
    </Dialog>
  );
}
