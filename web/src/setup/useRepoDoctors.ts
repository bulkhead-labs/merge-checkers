import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiClient } from "../api/client";
import { FlowError, runDoctorFlow } from "../auth/flows";
import { overviewErrorMessage, ROLE_CANNOT_SEE, type DoctorRead } from "../lib/overview";

/** The most repos Posture checks by itself; the rest wait for their button. */
export const AUTO_DOCTOR_REPO_LIMIT = 10;
/** At most this many doctor calls run at once. */
export const DOCTOR_CONCURRENCY = 2;
/** One doctor call is given up after this long. */
export const DOCTOR_TIMEOUT_MS = 60_000;

export interface UseRepoDoctorsOptions {
  client: ApiClient;
  onUnauthorized: () => void;
  now?: () => number;
}

export interface RepoDoctorsControls {
  /** Latest state per repo name: idle until started, then checking, done or error. */
  states: Record<string, DoctorRead>;
  /** Starts a new run for the repos: clears old answers, checks the first 10 two at a time, leaves the rest idle. */
  start: (repos: string[]) => void;
  /** Re-checks one repo, clearing its old answer first. */
  checkRepo: (repo: string) => Promise<void>;
}

function isUnauthorized(error: unknown): boolean {
  return error instanceof FlowError && error.status === 401;
}

/**
 * Runs doctor for each connected repo on the Posture screen. A newer start,
 * a Refresh and leaving the page all drop older answers; one repo failing
 * never affects another.
 */
export function useRepoDoctors({
  client,
  onUnauthorized,
  now,
}: UseRepoDoctorsOptions): RepoDoctorsControls {
  const [states, setStates] = useState<Record<string, DoctorRead>>({});
  const mountedRef = useRef(true);
  const generationRef = useRef(0);
  const repoSeqRef = useRef<Map<string, number>>(new Map());
  const clockRef = useRef(now ?? (() => Date.now()));
  clockRef.current = now ?? (() => Date.now());
  const timedClient = useMemo(() => client.withTimeout(DOCTOR_TIMEOUT_MS), [client]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      generationRef.current += 1;
    };
  }, []);

  const runOne = useCallback(
    async (repo: string, generation: number, repoSeq: number): Promise<void> => {
      const current = () =>
        mountedRef.current &&
        generation === generationRef.current &&
        repoSeq === (repoSeqRef.current.get(repo) ?? 0);
      try {
        const report = await runDoctorFlow(timedClient, repo);
        if (!current()) return;
        setStates((prev) => ({
          ...prev,
          [repo]: { kind: "done", report, checkedAt: clockRef.current() },
        }));
      } catch (error) {
        if (!current()) return;
        if (isUnauthorized(error)) {
          // The session gate takes over; drop the rest of this run.
          generationRef.current += 1;
          onUnauthorized();
          return;
        }
        const message = overviewErrorMessage(error);
        const next: DoctorRead = {
          kind: "error",
          message,
          forbidden: message === ROLE_CANNOT_SEE,
        };
        setStates((prev) => ({ ...prev, [repo]: next }));
      }
    },
    [onUnauthorized, timedClient],
  );

  const start = useCallback(
    (repos: string[]) => {
      generationRef.current += 1;
      const generation = generationRef.current;
      repoSeqRef.current = new Map();
      if (!mountedRef.current) return;
      const unique = [...new Set(repos)];
      const auto = unique.slice(0, AUTO_DOCTOR_REPO_LIMIT);
      const next: Record<string, DoctorRead> = {};
      for (const repo of unique) next[repo] = { kind: "idle" };
      for (const repo of auto) next[repo] = { kind: "checking" };
      setStates(next);
      let index = 0;
      const worker = async () => {
        for (;;) {
          if (!mountedRef.current || generation !== generationRef.current) return;
          const repo = auto[index];
          index += 1;
          if (repo === undefined) return;
          await runOne(repo, generation, repoSeqRef.current.get(repo) ?? 0);
        }
      };
      for (let i = 0; i < Math.min(DOCTOR_CONCURRENCY, auto.length); i += 1) {
        void worker();
      }
    },
    [runOne],
  );

  const checkRepo = useCallback(
    async (repo: string) => {
      const generation = generationRef.current;
      const seq = (repoSeqRef.current.get(repo) ?? 0) + 1;
      repoSeqRef.current.set(repo, seq);
      if (!mountedRef.current) return;
      setStates((prev) => ({ ...prev, [repo]: { kind: "checking" } }));
      await runOne(repo, generation, seq);
    },
    [runOne],
  );

  return { states, start, checkRepo };
}
