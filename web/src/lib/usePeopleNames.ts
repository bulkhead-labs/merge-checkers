import { useCallback, useRef, useState } from "react";
import type { ApiClient } from "../api/client";
import { loadPeopleNames } from "../auth/flows";

export interface PeopleNames {
  /** Person id to GitHub login; null until the first answer. */
  names: Record<string, string> | null;
  /** Rereads the names in the background; nothing should wait for it. */
  refreshNames: () => void;
}

/**
 * Names for people already on screen. They are a display hint only, so they
 * load beside the page: a slow, failed or hanging answer never holds back what
 * the page shows, and names appear when they arrive.
 */
export function usePeopleNames(client: ApiClient): PeopleNames {
  const [names, setNames] = useState<Record<string, string> | null>(null);
  const runningRef = useRef(false);
  const againRef = useRef(false);

  const refreshNames = useCallback(() => {
    // One request at a time, so a hanging one can't pile up on live events.
    if (runningRef.current) {
      againRef.current = true;
      return;
    }
    runningRef.current = true;
    void (async () => {
      do {
        againRef.current = false;
        try {
          setNames(await loadPeopleNames(client));
        } catch {
          // Keep the names already known.
        }
      } while (againRef.current);
      runningRef.current = false;
    })();
  }, [client]);

  return { names, refreshNames };
}
