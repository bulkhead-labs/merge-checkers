import { formatTimestamp } from "../lib/keystate";

/** Option A key labels: what the gate actually knows about a credential. */
export function backupKind(backupEligible: boolean): string {
  return backupEligible ? "Synced passkey" : "Hardware or device key";
}

/** Tells one person's keys apart without the credential id. */
export function keyLabel(key: { backup_eligible: boolean; enrolled_at: string }): string {
  return `${backupKind(key.backup_eligible)}, added ${formatTimestamp(key.enrolled_at)}`;
}

export interface KeyTypeProps {
  backupEligible: boolean;
  aaguid?: string;
  approvedAaguids?: string[] | null;
}

/**
 * Shared key label for Enroll, Create organization, My keys and People.
 * "Approved key model" is shown only when the policy lists key models and the
 * credential's AAGUID is on that list.
 */
export function KeyType({ backupEligible, aaguid, approvedAaguids }: KeyTypeProps) {
  const approved =
    Boolean(aaguid) && Array.isArray(approvedAaguids) && approvedAaguids.length > 0 &&
    approvedAaguids!.includes(aaguid as string);
  return (
    <span className="key-type">
      {backupKind(backupEligible)}
      {approved ? <span className="key-type-approved"> · Approved key model</span> : null}
    </span>
  );
}
