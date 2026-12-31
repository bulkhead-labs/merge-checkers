import type { CredentialSummary, Proposal, ProposalPolicy, Session } from "../api/client";
import { knowsAction, revokedKey } from "../lib/changewords";
import { formatWhen } from "../lib/keystate";
import { personName } from "../lib/prwords";
import type { KeyContext } from "../lib/useRevokeFacts";
import { TEST_IDS } from "../testids";
import { backupKind } from "./KeyType";

type Names = Record<string, string> | null;

const PERSON_LISTS = ["release.approvers", "governance.admins"] as const;
const PERSON_ID = /per_[0-9a-f]{32}/g;

function listAt(
  policy: ProposalPolicy["base"],
  path: (typeof PERSON_LISTS)[number],
): readonly string[] {
  return (path === "release.approvers" ? policy.release.approvers : policy.governance?.admins) ?? [];
}

/** Somebody on a changed list, and what the change does to them there. */
export interface ChangedPerson {
  id: string;
  /** One phrase per changed list; empty when the lists aren't shown in full. */
  marks: string[];
}

const LIST_NAMES = { "release.approvers": "release list", "governance.admins": "admin list" } as const;

/** People in the release and admin lists that this change touches, each once. */
export function changedPeople(proposal: Proposal, policy: ProposalPolicy | null): ChangedPerson[] {
  const diff = proposal.policy_diff;
  if (proposal.action.action !== "policy.change" || !diff?.changes) {
    return [];
  }
  const people = new Map<string, string[]>();
  for (const change of diff.changes) {
    const path = PERSON_LISTS.find((list) => list === change.path);
    if (!path) {
      continue;
    }
    const before = policy ? listAt(policy.base, path) : (change.before.match(PERSON_ID) ?? []);
    const after = policy ? listAt(policy.proposed, path) : (change.after.match(PERSON_ID) ?? []);
    const complete = policy !== null || !change.truncated;
    for (const id of new Set([...before, ...after])) {
      const marks = people.get(id) ?? [];
      people.set(id, marks);
      if (complete) {
        const word = !before.includes(id)
          ? "added to"
          : after.includes(id)
            ? "stays on"
            : "removed from";
        marks.push(`${word} the ${LIST_NAMES[path]}`);
      }
    }
  }
  return [...people].map(([id, marks]) => ({ id, marks }));
}

/** One line about a change to a person or a key, for a list; null for a policy change. */
export function peopleSentence(
  proposal: Pick<Proposal, "action">,
  names: Names,
  session: Session,
  key: CredentialSummary | null,
): string | null {
  const action = proposal.action;
  const you = session.person.person_id;
  switch (action.action) {
    case "person.add": {
      const role = action.roles.includes("admin") ? "an Admin" : "a Member";
      return `Adds ${action.github_login} to this gate as ${role}.`;
    }
    case "key.enroll":
      return `Lets ${personName(action.person_id, names, you)} add a key with a new invite link.`;
    case "key.revoke":
      return key
        ? `Revokes a key of ${personName(key.person.person_id, { [key.person.person_id]: key.person.github_login, ...names }, you)}: ${backupKind(key.backup_eligible)}, added ${formatWhen(key.enrolled_at)}.`
        : "Revokes a key for good.";
    default:
      return null;
  }
}

export interface ChangePeopleProps {
  proposal: Proposal;
  /** Set only when the full policies match this change. */
  policy: ProposalPolicy | null;
  names: Names;
  keyContext: KeyContext;
  session: Session;
}

/** Which names on the page aren't signed, and where the id that is signed stands. */
function unsignedNames(action: Proposal["action"], keyContext: KeyContext, listed: boolean): string | null {
  if (listed) {
    return "Names come from the People list and are not part of what a key signs. The ids beside them are.";
  }
  // An action with something unknown in it has no name in its words, and its ids stand elsewhere.
  if (!knowsAction(action)) {
    return null;
  }
  if (action.action === "key.enroll") {
    return "Names come from the People list and are not part of what a key signs. The person's id is. You'll find it under Technical details.";
  }
  return revokedKey(action, keyContext)
    ? "Whose key this is comes from the key list and is not part of what a key signs. The key's id is. You'll find it under Technical details."
    : null;
}

/** The people a rule change lists by id, and which names on the page aren't signed. */
export function ChangePeople({ proposal, policy, names, keyContext, session }: ChangePeopleProps) {
  const changed = changedPeople(proposal, policy);
  const unsigned = unsignedNames(proposal.action, keyContext, changed.length > 0);
  return (
    <>
      {changed.length > 0 ? (
        <>
          <h4>People in this change</h4>
          <ul className="plain-list" data-testid={TEST_IDS.proposalPeopleNames}>
            {changed.map(({ id, marks }) => (
              <li key={id}>
                <strong>{personName(id, names, session.person.person_id)}</strong>
                {marks.length > 0 ? `, ${marks.join(", ")}` : ""}{" "}
                <span className="mono break-all">{id}</span>
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {unsigned ? <p className="hint">{unsigned}</p> : null}
    </>
  );
}
