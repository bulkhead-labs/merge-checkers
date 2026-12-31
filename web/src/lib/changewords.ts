import type { CredentialSummary, Proposal, ProposalPolicy, Session } from "../api/client";
import { backupKind } from "../components/KeyType";
import { keyRecoveryText, lastKeyText } from "../components/RevokeKeyDialog";
import type { SignedFieldRow } from "../components/SignedFields";
import { matchStarterChange } from "../policy/setup";
import { formatWhen, lastKeyWarning } from "./keystate";
import { hasHiddenText } from "./policyleaves";
import { personName } from "./prwords";
import { formatExpiresUnix } from "./releasewords";
import type { KeyContext } from "./useRevokeFacts";

type Action = Proposal["action"];

/** Every signed field of a change, under the gate's own names. */
export function proposalActionRows(action: Action): SignedFieldRow[] {
  const rows: SignedFieldRow[] = [
    { label: "action", value: action.action },
    { label: "org", value: action.org },
    { label: "base_policy_hash", value: action.base_policy_hash, mono: true },
    { label: "applies_at", value: formatExpiresUnix(action.applies_at), mono: true },
    { label: "nonce", value: action.nonce, mono: true },
    { label: "expires", value: formatExpiresUnix(action.expires), mono: true },
  ];
  switch (action.action) {
    case "policy.change":
      rows.push({ label: "policy_hash", value: action.policy_hash, mono: true });
      break;
    case "person.add":
      rows.push({ label: "github_login", value: action.github_login });
      rows.push({ label: "roles", value: JSON.stringify(action.roles), mono: true });
      if (action.first_key === true) {
        rows.push({ label: "first_key", value: "true", mono: true });
      }
      break;
    case "key.enroll":
      rows.push({ label: "person_id", value: action.person_id, mono: true });
      break;
    case "key.revoke":
      rows.push({ label: "credential_id", value: action.credential_id, mono: true });
      break;
  }
  return rows;
}

const ACTIONS = ["policy.change", "person.add", "key.enroll", "key.revoke"];

/**
 * True when this page knows every part of the action. A newer gate could sign
 * something it doesn't, and then nobody may approve it here.
 */
export function knowsAction(action: Action): boolean {
  const known = new Set(proposalActionRows(action).map((row) => row.label));
  return (
    ACTIONS.includes(action.action) &&
    Object.keys(action).every((field) => known.has(field)) &&
    (action.action !== "person.add" ||
      (action.roles.length > 0 && action.roles.every((role) => role === "admin" || role === "member")))
  );
}

export interface ChangeRisk {
  id: "admin" | "loosening" | "egress" | "hidden" | "last-key";
  tone: "warning" | "bad";
  title?: string;
  text?: string;
}

export interface ChangeWords {
  /** The small line above the title. */
  kind: string;
  title: string;
  /** The title as the question that the key answers. */
  question: string;
  sentence: string;
  /** Said on the page and in the confirmation, never in a closed section. */
  risks: ChangeRisk[];
  /** A read that a risk needs is still running. */
  checking: string | null;
}

export interface ChangeFacts {
  proposal: Pick<Proposal, "action" | "effect" | "status" | "policy_diff">;
  /** Both rules documents, only when they match the signed hashes. */
  policy: ProposalPolicy | null;
  names: Record<string, string> | null;
  keyContext: KeyContext;
  session: Session;
  now: number;
}

const KINDS: Record<Action["action"], string> = {
  "policy.change": "Rule change",
  "person.add": "New person",
  "key.enroll": "New key",
  "key.revoke": "Key removal",
};

/** The key that a change removes, when the key list has answered and has it. */
export function revokedKey(action: Action, keyContext: KeyContext): CredentialSummary | null {
  return action.action === "key.revoke" && keyContext.kind === "loaded"
    ? (keyContext.facts.keys.find((key) => key.credential_id === action.credential_id) ?? null)
    : null;
}

/**
 * What a change does, in words. They come from the signed action, the effect the
 * gate worked out for it, and the key list. None of them says how the change stands. The
 * page is shown for good, so they say what is in the change, not what will happen or what
 * somebody can do now.
 */
export function changeWords(facts: ChangeFacts): ChangeWords {
  const { proposal, policy, names, keyContext, session, now } = facts;
  const { action, effect } = proposal;
  const you = session.person.person_id;
  const risks: ChangeRisk[] = [];
  let checking: string | null = null;
  const words = (title: string, sentence: string): ChangeWords => {
    if (effect.kind === "loosening") {
      risks.unshift({ id: "loosening", tone: "bad", title: "This may loosen the gate." });
    }
    if (effect.egress || proposal.policy_diff?.changes?.some((change) => change.egress)) {
      risks.push({ id: "egress", tone: "bad", title: "Sends code or keys to a new destination." });
    }
    return {
      kind: KINDS[action.action] ?? "Change",
      title,
      question: `${title}?`,
      sentence,
      risks,
      checking,
    };
  };
  if (!knowsAction(action)) {
    return {
      ...words(
        "We can't put this change in plain words",
        "It has something that this page doesn't know. All that a key would sign is below.",
      ),
      question: "Approve this change?",
    };
  }
  switch (action.action) {
    case "policy.change": {
      if (policy && hasHiddenText([policy.base, policy.proposed])) {
        risks.push({
          id: "hidden",
          tone: "warning",
          title: "The rules contain hidden or direction-changing characters.",
          text: "They can make text look different from what it is.",
        });
      }
      return policy && matchStarterChange(policy.base, policy.proposed, you)
        ? words("Start with these rules", "This change is a new copy of the rules a new gate has, with the starter choices filled in.")
        : words("Change the rules", "This change is a new copy of the rules.");
    }
    case "person.add": {
      const admin = action.roles.includes("admin");
      if (admin && effect.kind === "loosening") {
        risks.push({
          id: "admin",
          tone: "bad",
          // Not "easier to change": when every admin has to approve, one more makes it harder.
          title: "This lets one more person approve changes.",
          text: "That means changes to the rules, people and keys.",
        });
      }
      return words(
        `Add ${action.github_login} as ${admin ? "an admin" : "a member"}`,
        [
          action.first_key === true
            ? "This change covers one invite link for their first key."
            : "This change covers no invite link: a link needs its own approval.",
          // The gate gives them a new person id, which no rules can list yet (proposals.Apply).
          "It doesn't let them release pull requests.",
          // Not a loosening only when the rules have their own list of admins (policydiff.Classify).
          ...(admin && effect.kind !== "loosening"
            ? ["It doesn't let them approve changes either: the rules it was made for list who can, and it doesn't add them."]
            : []),
        ].join(" "),
      );
    }
    case "key.enroll":
      return words(
        action.person_id === you
          ? "Add a key to your account"
          : `Let ${personName(action.person_id, names)} add a key`,
        "This change is for one new key.",
      );
    case "key.revoke": {
      const key = revokedKey(action, keyContext);
      const mine = key?.person.person_id === you;
      const owner = key
        ? personName(key.person.person_id, { [key.person.person_id]: key.person.github_login, ...names })
        : null;
      let last = false;
      // Said only while somebody can still approve it.
      if (proposal.status === "pending") {
        if (keyContext.kind === "idle" || keyContext.kind === "loading") {
          checking = "Checking whether this is somebody's last usable key…";
        } else if (!key || keyContext.kind === "error") {
          risks.push({
            id: "last-key",
            tone: "warning",
            text: "This page can't tell whether this is somebody's last usable key. Use Refresh to check again.",
          });
        } else {
          const warning = lastKeyWarning(action.credential_id, keyContext.facts, now);
          if (warning) {
            last = !warning.keepsSignIn;
            const whose = mine ? null : owner;
            const recovery = keyRecoveryText(warning, whose);
            risks.push({
              id: "last-key",
              tone: "warning",
              text: `${lastKeyText(warning, whose)}${recovery ? ` ${recovery}` : ""}`,
            });
          }
        }
      }
      if (!key) {
        return words("Remove a key", "Removing a key is for good.");
      }
      return words(
        mine
          ? last
            ? "Remove your last key"
            : "Remove one of your keys"
          : last
            ? `Remove ${owner}'s last key`
            : `Remove a key of ${owner}`,
        `${backupKind(key.backup_eligible)}, added ${formatWhen(key.enrolled_at)}. Removing it is for good.`,
      );
    }
  }
}
