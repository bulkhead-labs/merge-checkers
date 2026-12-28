import type {
  CredentialSummary,
  Proposal,
  ProposalPolicy,
  Session,
} from "../api/client";
import { formatWhen, lastKeyWarning } from "../lib/keystate";
import { personName } from "../lib/prwords";
import type { KeyContext } from "../lib/useRevokeFacts";
import { TEST_IDS } from "../testids";
import { Callout } from "./Callout";
import { backupKind } from "./KeyType";
import { keyRecoveryText, lastKeyText } from "./RevokeKeyDialog";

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
  if (proposal.action.action !== "policy.change" || !diff) {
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

/** One plain sentence for a change to a person or a key; null for a policy change. */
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
        : "Revokes the key below for good.";
    default:
      return null;
  }
}

function LastKeyCallout({
  context,
  credentialId,
  names,
  session,
  now,
}: {
  context: KeyContext;
  credentialId: string;
  names: Names;
  session: Session;
  now: number;
}) {
  if (context.kind === "idle" || context.kind === "loading") {
    return (
      <p className="hint" role="status">
        Checking whether this is somebody&apos;s last usable key…
      </p>
    );
  }
  const target =
    context.kind === "loaded"
      ? context.facts.keys.find((key) => key.credential_id === credentialId)
      : undefined;
  if (context.kind === "error" || !target) {
    return (
      <Callout tone="warning" role="status" testId={TEST_IDS.proposalLastKeyWarning}>
        The keys didn&apos;t load, so this page can&apos;t tell whether this is somebody&apos;s last
        usable key. Use Refresh to check again.
      </Callout>
    );
  }
  const warning = lastKeyWarning(credentialId, context.facts, now);
  if (!warning) {
    return null;
  }
  const ownerId = target.person.person_id;
  const owner =
    ownerId === session.person.person_id
      ? null
      : personName(ownerId, { [ownerId]: target.person.github_login, ...names });
  const recovery = keyRecoveryText(warning, owner);
  return (
    <Callout tone="warning" role="status" testId={TEST_IDS.proposalLastKeyWarning}>
      {lastKeyText(warning, owner)}
      {recovery ? ` ${recovery}` : ""}
    </Callout>
  );
}

export interface ChangePeopleProps {
  proposal: Proposal;
  /** Set only when the full policies match this change. */
  policy: ProposalPolicy | null;
  names: Names;
  keyContext: KeyContext;
  session: Session;
  now: number;
}

/**
 * Says who a change is about, beside the signed ids. Logins found by id come
 * from the People list, which is not signed, so the page says so.
 */
export function ChangePeople({
  proposal,
  policy,
  names,
  keyContext,
  session,
  now,
}: ChangePeopleProps) {
  const action = proposal.action;
  const key =
    action.action === "key.revoke" && keyContext.kind === "loaded"
      ? (keyContext.facts.keys.find((item) => item.credential_id === action.credential_id) ?? null)
      : null;
  const sentence = peopleSentence(proposal, names, session, key);
  const changed = changedPeople(proposal, policy);
  if (!sentence && changed.length === 0) {
    return null;
  }
  const unsigned = action.action !== "person.add" && (action.action !== "key.revoke" || key !== null);
  return (
    <>
      {sentence ? <p data-testid={TEST_IDS.proposalPeopleSentence}>{sentence}</p> : null}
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
      {unsigned ? (
        <p className="hint">
          Names come from the People list and are not part of what you sign. The ids are.
        </p>
      ) : null}
      {action.action === "key.revoke" && proposal.status === "pending" ? (
        <LastKeyCallout
          context={keyContext}
          credentialId={action.credential_id}
          names={names}
          session={session}
          now={now}
        />
      ) : null}
    </>
  );
}
