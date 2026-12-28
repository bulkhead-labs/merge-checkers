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
