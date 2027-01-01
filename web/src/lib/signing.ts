import type { ReloadResult, SigningFailureKind } from "../auth/flows";

/** The parts of a release request or proposal that decide what a key signs. */
export interface SignedRecord {
  digest: string;
  display: string;
  action: unknown;
}

/**
 * True only when a refetched record would sign exactly the same thing. A
 * signing page applies a refetch only then; otherwise it keeps the old view
 * and blocks Sign.
 */
export function sameSigning(current: SignedRecord, next: SignedRecord): boolean {
  return (
    next.digest === current.digest &&
    next.display === current.display &&
    JSON.stringify(next.action) === JSON.stringify(current.action)
  );
}

/** Why the last attempt failed, and what the newest read after it found. */
export interface SigningFailureLine {
  kind: SigningFailureKind;
  message: string;
  /** Missing when the failure needed no reload, or when a later read failed. */
  reloaded?: ReloadResult;
  /** It is about a reject of a change, and not about an approval. */
  reject?: true;
}

/** True for the lines that say nothing was signed or released. */
export function claimsNothing(kind: SigningFailureKind): boolean {
  return kind === "cancelled" || kind === "key_error" || kind === "refused";
}

/**
 * What an older failure may still say after another read of the record. The line
 * is about one attempt, so a newer fact beats it: "Nothing was signed" and
 * "Nothing was released" go once the record is `settled`, which means it was
 * released or applied, ran out, or got the reader's signature.
 */
export function failureAfterRead(
  failure: SigningFailureLine | null,
  found: ReloadResult,
  settled: boolean,
): SigningFailureLine | null {
  if (!failure) {
    return null;
  }
  const { reloaded, ...line } = failure;
  if (settled && claimsNothing(line.kind)) {
    return null;
  }
  if (!reloaded) {
    return failure;
  }
  if (found !== "failed") {
    return { ...line, reloaded: found };
  }
  // The state on screen may be old by now, so don't call it the latest.
  return reloaded === "shown" ? line : failure;
}
