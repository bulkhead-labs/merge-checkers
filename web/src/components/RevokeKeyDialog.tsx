import { formatWhen, type LastKeyWarning } from "../lib/keystate";
import { TEST_IDS } from "../testids";
import { Button } from "./Button";
import { Dialog } from "./Dialog";

/** What the page asks about before it starts revoking somebody's last key. */
export interface RevokeQuestion {
  credentialId: string;
  /** GitHub login, or null for the reader's own key. */
  owner: string | null;
  warning: LastKeyWarning;
}

export interface RevokeKeyDialogProps {
  question: RevokeQuestion | null;
  busy?: boolean;
  onConfirm: () => void;
  onClose: () => void;
}

const TITLES: Record<LastKeyWarning["kind"], string> = {
  "last-usable": "Revoke the last usable key?",
  "last-waiting": "Revoke this key?",
  "only-active": "Revoke the only active key?",
  unknown: "Revoke this key?",
};

/** What the owner loses, shared by the dialog and the approval page. */
export function lastKeyText(warning: LastKeyWarning, owner: string | null): string {
  const whose = owner === null ? "your" : `${owner}'s`;
  const who = owner ?? "you";
  const cannot = warning.keepsSignIn
    ? "release or approve anything"
    : "sign in, release or approve anything";
  switch (warning.kind) {
    case "last-usable":
      return warning.nextUsableAt
        ? `This is ${whose} last usable key. Without it ${who} can't ${cannot} until another key becomes usable at ${formatWhen(warning.nextUsableAt)}.`
        : `This is ${whose} last usable key. Without it ${who} can't ${cannot}.`;
    case "last-waiting":
      return `This key isn't usable yet, but the release rules refuse ${whose} other keys. Without it ${who} can't ${cannot}.`;
    case "only-active":
      return `This is ${whose} only active key. Without it ${who} can't ${cannot}.`;
    case "unknown":
      return `This page doesn't have the release rules, so it can't tell whether ${whose} other keys can release or approve. If none of them can, ${who} can't without this one.`;
  }
}

/** How the owner gets a new key; null when a waiting key needs no help. */
export function keyRecoveryText(warning: LastKeyWarning, owner: string | null): string | null {
  if (warning.nextUsableAt) {
    return null;
  }
  const who = owner ?? "you";
  const { recovery } = warning;
  switch (recovery.kind) {
    case "admins": {
      const other = owner === null ? "other " : "";
      const signers =
        recovery.count === 1
          ? `${owner === null ? "another" : "an"} admin approves`
          : `${recovery.count} ${other}admins approve`;
      return `To get a new key, ${who} will need a new invite link that ${signers}.`;
    }
    case "none": {
      const first = recovery.canAddFirst
        ? owner === null
          ? " Add another key first and wait until it is usable."
          : ` Another key for ${owner} should be added first, and be usable.`
        : "";
      return `Not enough other admins have a usable key to approve a new invite link now.${first}`;
    }
    case "unknown":
      return `Getting a new key then depends on ${owner === null ? "other " : ""}admins being able to approve a new invite link.`;
  }
}

/** Asks before a last key goes. It is advice: the gate still allows it. */
export function RevokeKeyDialog({ question, busy = false, onConfirm, onClose }: RevokeKeyDialogProps) {
  const recovery = question ? keyRecoveryText(question.warning, question.owner) : null;
  return (
    <Dialog
      open={question !== null}
      title={question ? TITLES[question.warning.kind] : ""}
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
          <p>{lastKeyText(question.warning, question.owner)}</p>
          {recovery ? <p>{recovery}</p> : null}
          <p className="hint">Nothing changes until the revocation is signed on the next page.</p>
        </div>
      ) : null}
    </Dialog>
  );
}
