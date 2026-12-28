import type { PersonEntry, PolicyDocument } from "../api/client";

/**
 * A copy of the policy with the person added at the end of the release list.
 * Everything else, the number of people needed included, stays as it was. Null
 * when the person is already listed.
 */
export function allowToRelease(policy: PolicyDocument, personId: string): PolicyDocument | null {
  if (policy.release.approvers.includes(personId)) {
    return null;
  }
  const next = structuredClone(policy);
  next.release.approvers.push(personId);
  return next;
}

export function hasAdminRole(person: { roles: readonly string[] }): boolean {
  return person.roles.includes("admin");
}

/** An empty admin list in the policy means every Admin. */
export function isEffectiveAdmin(
  policy: PolicyDocument,
  person: Pick<PersonEntry, "person_id" | "roles">,
): boolean {
  if (!hasAdminRole(person)) {
    return false;
  }
  const admins = policy.governance?.admins ?? [];
  return admins.length === 0 || admins.includes(person.person_id);
}

/**
 * Ticks or unticks one id and keeps the order of the others. An id that the
 * loaded policy already had goes back to its old place, so unticking and
 * ticking again is not a change.
 */
export function togglePersonId(selected: string[], id: string, loaded: string[]): string[] {
  if (selected.includes(id)) {
    return selected.filter((other) => other !== id);
  }
  const place = loaded.indexOf(id);
  if (place < 0) {
    return [...selected, id];
  }
  const after = new Set(loaded.slice(place + 1));
  const at = selected.findIndex((other) => after.has(other) || !loaded.includes(other));
  return at < 0 ? [...selected, id] : [...selected.slice(0, at), id, ...selected.slice(at)];
}
