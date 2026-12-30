import { TEST_IDS } from "../testids";

export const STALE_MESSAGE = "Couldn't refresh. This may be out of date. Use Refresh.";

/** Shown while a screen keeps an old answer because reading it again failed. */
export function StaleNote({ stale }: { stale: boolean }) {
  return stale ? (
    <p className="warning-banner" role="status" data-testid={TEST_IDS.staleNote}>
      {STALE_MESSAGE}
    </p>
  ) : null;
}
