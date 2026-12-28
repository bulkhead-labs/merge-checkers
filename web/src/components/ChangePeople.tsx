import type {
  CredentialSummary,
  PolicyReleaseRule,
  Proposal,
  ProposalPolicy,
  Session,
} from "../api/client";
import { formatWhen, hasOtherActiveKey, isLastUsableKey } from "../lib/keystate";
import { personName } from "../lib/prwords";
import { TEST_IDS } from "../testids";
import { Callout } from "./Callout";
import { backupKind } from "./KeyType";
import { lastKeyText } from "./RevokeKeyDialog";

/** The keys and rules behind a key.revoke change; hints only, never signed. */
export type KeyContext =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "error" }
  | { kind: "loaded"; keys: CredentialSummary[]; release: PolicyReleaseRule | null };

type Names = Record<string, string> | null;

const PERSON_LISTS = ["release.approvers", "governance.admins"] as const;
const PERSON_ID = /per_[0-9a-f]{32}/g;

function listAt(
  policy: ProposalPolicy["base"],
  path: (typeof PERSON_LISTS)[number],
): readonly string[] {
  return (path === "release.approvers" ? policy.release.approvers : policy.governance?.admins) ?? [];
}

/** Ids in the release and admin lists that this change touches, each once. */
export function changedPersonIds(proposal: Proposal, policy: ProposalPolicy | null): string[] {
  const action = proposal.action.action;
  const diff = proposal.policy_diff;
  if (action !== "policy.change" || !diff) {
    return [];
  }
  const ids = new Set<string>();
  for (const change of diff.changes) {
    const path = PERSON_LISTS.find((list) => list === change.path);
    if (!path) {
      continue;
    }
    const shown = `${change.before}\n${change.after}`.match(PERSON_ID) ?? [];
    const full = policy ? [...listAt(policy.base, path), ...listAt(policy.proposed, path)] : [];
    for (const id of [...shown, ...full]) {
      ids.add(id);
    }
  }
  return [...ids];
}

/** One plain sentence for a change to a person or a key; null for a policy change. */
export function peopleSentence(
  proposal: Proposal,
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
      return `Lets ${personName(action.person_id, names, you)} add another key with a new invite link.`;
    case "key.revoke":
      return key
        ? `Revokes a key of ${personName(key.person.person_id, { [key.person.person_id]: key.person.github_login, ...names }, you)}: ${backupKind(key.backup_eligible)}, added ${formatWhen(key.enrolled_at)}.`
        : "Revokes the key below for good.";
    default:
      return null;
  }
}

function LastKeyWarning({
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
    return null;
  }
  const target =
    context.kind === "loaded"
      ? context.keys.find((key) => key.credential_id === credentialId)
      : undefined;
  if (context.kind === "error" || !target) {
    return (
      <Callout tone="warning" role="status" testId={TEST_IDS.proposalLastKeyWarning}>
        The keys didn&apos;t load, so this page can&apos;t tell whether this is somebody&apos;s last
        usable key.
      </Callout>
    );
  }
  const ownerId = target.person.person_id;
  const own = context.keys.filter((key) => key.person.person_id === ownerId);
  if (!isLastUsableKey(own, credentialId, context.release, now)) {
    return null;
  }
  const owner =
    ownerId === session.person.person_id
      ? null
      : personName(ownerId, { [ownerId]: target.person.github_login, ...names });
  return (
    <Callout tone="warning" role="status" testId={TEST_IDS.proposalLastKeyWarning}>
      {lastKeyText({
        owner,
        certain: context.release !== null,
        canStillSignIn: hasOtherActiveKey(own, credentialId),
      })}
      {owner === null ? " There is no way to recover from this in the browser." : ""}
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
      ? (keyContext.keys.find((item) => item.credential_id === action.credential_id) ?? null)
      : null;
  const sentence = peopleSentence(proposal, names, session, key);
  const ids = changedPersonIds(proposal, policy);
  if (!sentence && ids.length === 0) {
    return null;
  }
  const unsigned = action.action !== "person.add" && (action.action !== "key.revoke" || key !== null);
  return (
    <>
      {sentence ? <p data-testid={TEST_IDS.proposalPeopleSentence}>{sentence}</p> : null}
      {ids.length > 0 ? (
        <>
          <h4>People in this change</h4>
          <ul className="plain-list" data-testid={TEST_IDS.proposalPeopleNames}>
            {ids.map((id) => (
              <li key={id}>
                <strong>{personName(id, names, session.person.person_id)}</strong>{" "}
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
        <LastKeyWarning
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
