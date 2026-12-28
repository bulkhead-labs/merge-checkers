import type { CredentialSummary, PolicyReleaseRule } from "../api/client";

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

/**
 * True when the person would have no usable key left after revoking this one,
 * counting neither waiting nor refused keys. Without the rules nobody can say
 * which keys are refused, so it answers true and the page asks first.
 */
export function isLastUsableKey(
  personKeys: KeyFacts[],
  credentialId: string,
  release: PolicyReleaseRule | null,
  now: number,
): boolean {
  const target = personKeys.find((key) => key.credential_id === credentialId);
  if (target && target.status !== "active") {
    return false;
  }
  if (!release) {
    return true;
  }
  return !personKeys.some(
    (key) => key.credential_id !== credentialId && keyState(key, release, now) === "usable",
  );
}

/** True when another key, waiting or refused included, still signs the person in. */
export function hasOtherActiveKey(personKeys: KeyFacts[], credentialId: string): boolean {
  return personKeys.some((key) => key.credential_id !== credentialId && key.status === "active");
}

/** A time to the minute in UTC, for sentences and badges. */
export function formatWhen(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}
