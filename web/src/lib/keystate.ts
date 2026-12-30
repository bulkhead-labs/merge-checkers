import type {
  CredentialSummary,
  PersonEntry,
  PolicyDocument,
  PolicyReleaseRule,
} from "../api/client";
import { isEffectiveAdmin } from "../policy/people";

export type KeyState = "usable" | "waiting" | "refused" | "revoked";

type KeyFacts = Pick<
  CredentialSummary,
  "credential_id" | "status" | "usable_after" | "backup_eligible" | "aaguid"
>;

/** True when the release rules turn this kind of key away. */
export function keyIsRefused(key: KeyFacts, release: PolicyReleaseRule | null): boolean {
  if (!release) {
    return false;
  }
  if (key.backup_eligible && !release.allow_synced_passkeys) {
    return true;
  }
  const models = release.aaguids ?? [];
  return models.length > 0 && !models.includes(key.aaguid);
}

/**
 * What a key can do now, from facts the page has. It is a display hint: the
 * gate decides when the key is used. An unreadable wait counts as waiting.
 */
export function keyState(key: KeyFacts, release: PolicyReleaseRule | null, now: number): KeyState {
  if (key.status !== "active") {
    return "revoked";
  }
  if (keyIsRefused(key, release)) {
    return "refused";
  }
  return Date.parse(key.usable_after) <= now ? "usable" : "waiting";
}

/** What a page knows when it says what revoking a key does; null didn't load. */
export interface RevokeFacts {
  /** Every key on the gate, not only the owner's. */
  keys: CredentialSummary[];
  policy: PolicyDocument | null;
  people: PersonEntry[] | null;
}

/** How the owner could get a new usable key after losing this one. */
export type KeyRecovery =
  /** Enough other admins can sign for a new invite link. */
  | { kind: "admins"; count: number }
  /** Too few other admins can sign now. canAddFirst: with this key, enough can. */
  | { kind: "none"; canAddFirst: boolean }
  | { kind: "unknown" };

export interface LastKeyWarning {
  /**
   * last-usable: the only key that can release or approve now.
   * last-waiting: it will be the only usable one; the others are refused.
   * only-active: not known to be usable, but it is the only way to sign in.
   * unknown: the rules didn't load, so the other keys may all be refused.
   */
  kind: "last-usable" | "last-waiting" | "only-active" | "unknown";
  /** Another active key, waiting or refused included, still signs them in. */
  keepsSignIn: boolean;
  /** When another key that is only waiting becomes usable. */
  nextUsableAt: string | null;
  recovery: KeyRecovery;
}

/**
 * Who could approve a new invite link once the owner has no usable key. It
 * takes governance.admin_quorum people, or every effective admin when that is
 * not set, so one other admin is not always enough.
 */
function keyRecovery(ownerId: string, facts: RevokeFacts, now: number): KeyRecovery {
  const { keys, policy, people } = facts;
  if (!policy || !people) {
    return { kind: "unknown" };
  }
  const admins = people.filter((person) => isEffectiveAdmin(policy, person)).map((p) => p.person_id);
  const count = policy.governance?.admin_quorum || admins.length;
  const having = (id: string, state: KeyState) =>
    keys.some((key) => key.person.person_id === id && keyState(key, policy.release, now) === state);
  const others = admins.filter((id) => id !== ownerId);
  const ready = others.filter((id) => having(id, "usable")).length;
  if (count > 0 && ready >= count) {
    return { kind: "admins", count };
  }
  const later = others.filter((id) => having(id, "usable") || having(id, "waiting")).length;
  if (count > 0 && later >= count) {
    return { kind: "unknown" };
  }
  const own = admins.includes(ownerId) && having(ownerId, "usable") ? 1 : 0;
  return { kind: "none", canAddFirst: count > 0 && ready + own >= count };
}

/**
 * What to warn about before this key is revoked, or null when the owner keeps
 * another usable key or loses nothing they could use. Display only: the gate
 * still allows the change.
 */
export function lastKeyWarning(
  credentialId: string,
  facts: RevokeFacts,
  now: number,
): LastKeyWarning | null {
  const target = facts.keys.find((key) => key.credential_id === credentialId);
  if (!target || target.status !== "active") {
    return null;
  }
  const ownerId = target.person.person_id;
  const release = facts.policy?.release ?? null;
  const others = facts.keys.filter(
    (key) =>
      key.person.person_id === ownerId && key.credential_id !== credentialId && key.status === "active",
  );
  const recovery = keyRecovery(ownerId, facts, now);
  const state = keyState(target, release, now);
  const warn = (kind: LastKeyWarning["kind"], nextUsableAt: string | null = null) => ({
    kind,
    keepsSignIn: others.length > 0,
    nextUsableAt,
    recovery,
  });
  if (others.length === 0) {
    return warn(release && state === "usable" ? "last-usable" : "only-active");
  }
  if (!release) {
    return warn("unknown");
  }
  if (state === "refused" || others.some((key) => keyState(key, release, now) === "usable")) {
    return null;
  }
  const waiting = others
    .filter((key) => keyState(key, release, now) === "waiting")
    .map((key) => key.usable_after)
    .sort((a, b) => Date.parse(a) - Date.parse(b));
  if (state === "usable") {
    return warn("last-usable", waiting[0] ?? null);
  }
  return waiting.length > 0 ? null : warn("last-waiting");
}

/** The exact time in UTC, with milliseconds when there are any. */
export function formatTimestamp(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toISOString().replace(".000Z", "Z");
}

/** A time to the minute in UTC, for sentences and badges. */
export function formatWhen(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}
