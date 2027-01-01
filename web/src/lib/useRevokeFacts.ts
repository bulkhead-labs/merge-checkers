import { useCallback, useEffect, useRef, useState } from "react";
import type { ApiClient } from "../api/client";
import { loadKeys, loadPeople, loadPolicy } from "../auth/flows";
import type { RevokeFacts } from "./keystate";

/** The keys, rules and people behind a key.revoke change; hints only, never signed. */
export type KeyContext =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "error" }
  | { kind: "loaded"; facts: RevokeFacts };

async function readFacts(client: ApiClient): Promise<KeyContext> {
  const [keys, policy, people] = await Promise.allSettled([
    loadKeys(client),
    loadPolicy(client),
    loadPeople(client),
  ]);
  if (keys.status === "rejected") {
    return { kind: "error" };
  }
  return {
    kind: "loaded",
    facts: {
      keys: keys.value,
      policy: policy.status === "fulfilled" ? (policy.value?.policy ?? null) : null,
      people: people.status === "fulfilled" ? people.value : null,
    },
  };
}

/**
 * Whose key a key.revoke removes, and the facts behind the last-key warning, which
 * is said only while the change waits for approval. Another change can make this the
 * last key while the page is open, so every live refresh rereads them. The last answer
 * stays until the next one; a read that fails replaces it, because old facts could hide
 * the warning. Nothing on the page waits for this.
 */
export function useRevokeFacts(
  client: ApiClient,
  active: boolean,
): { keyContext: KeyContext; refreshKeyContext: () => void } {
  const [keyContext, setKeyContext] = useState<KeyContext>({ kind: "idle" });
  const readRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    if (!active) {
      return;
    }
    let stopped = false;
    let running = false;
    let again = false;
    const read = () => {
      // One read at a time; news during a read is covered by one more.
      if (running) {
        again = true;
        return;
      }
      running = true;
      void readFacts(client).then((next) => {
        running = false;
        if (stopped) {
          return;
        }
        setKeyContext(next);
        if (again) {
          again = false;
          read();
        }
      });
    };
    setKeyContext({ kind: "loading" });
    readRef.current = read;
    read();
    return () => {
      stopped = true;
      readRef.current = null;
      // So that the next change, or a Refresh, doesn't begin with this answer.
      setKeyContext({ kind: "idle" });
    };
  }, [client, active]);

  const refreshKeyContext = useCallback(() => readRef.current?.(), []);
  return { keyContext: active ? keyContext : { kind: "idle" }, refreshKeyContext };
}
