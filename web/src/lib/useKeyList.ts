import { useCallback, useMemo, useRef, useState } from "react";
import type { ApiClient, CredentialSummary } from "../api/client";
import { errorMessage, FlowError, gateErrorMessage, loadKeys } from "../auth/flows";
import { isChainInvalid, type KeyRead } from "./addkey";
import { LIVE_REQUEST_TIMEOUT_MS } from "./useEvents";

export type KeyList = ReturnType<typeof useKeyList>;

/**
 * Every key on the gate: whether others can help depends on theirs. Reads are
 * numbered as they start, and an answer older than the last one shown is dropped.
 */
export function useKeyList(client: ApiClient, onUnauthorized: () => void) {
  const [keys, setKeys] = useState<KeyRead>({ items: null, readAt: 0, failedAt: null, error: null });
  const [loading, setLoading] = useState(true);
  const keysRef = useRef(keys);
  const started = useRef(0);
  /** Reads up to this number are answered, or are older than something newer. */
  const settled = useRef(0);
  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);

  const show = useCallback((next: KeyRead) => {
    keysRef.current = next;
    setKeys(next);
  }, []);

  /** False when the person has to sign in again. */
  const readKeys = useCallback(async (): Promise<boolean> => {
    const read = ++started.current;
    setLoading(true);
    try {
      const items = await loadKeys(liveClient);
      if (read > settled.current) {
        settled.current = read;
        show({ items, readAt: read, failedAt: null, error: null });
      }
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        show({ ...keysRef.current, items: null });
        onUnauthorized();
        return false;
      }
      if (read > settled.current) {
        settled.current = read;
        const error = isChainInvalid(err) ? gateErrorMessage(err) : errorMessage(err);
        show({ ...keysRef.current, failedAt: read, error });
      }
    } finally {
      if (read === started.current) {
        setLoading(false);
      }
    }
    return true;
  }, [liveClient, onUnauthorized, show]);

  /** The gate said it added this key, so a read that started before can't miss it. */
  const onAdded = useCallback(
    (credential: CredentialSummary) => {
      const { items, error } = keysRef.current;
      const reading = started.current > settled.current;
      settled.current = started.current;
      if (items) {
        const others = items.filter((item) => item.credential_id !== credential.credential_id);
        show({ ...keysRef.current, items: [...others, credential] });
      }
      if (!items || error !== null || reading) {
        void readKeys();
      }
    },
    [readKeys, show],
  );

  const latestKeys = useCallback(() => keysRef.current, []);
  const lastRead = useCallback(() => started.current, []);
  return { keys, latestKeys, lastRead, loading, readKeys, onAdded };
}
