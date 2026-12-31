import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  ApiClient,
  Approval,
  CredentialSummary,
  ExplainHold,
  PersonEntry,
  PolicyView,
  ProposalSummary,
  PRSummary,
} from "../api/client";
import {
  FlowError,
  loadEventHead,
  loadEventsPage,
  loadExplain,
  loadHoldsPage,
  loadKeys,
  loadPeople,
  loadPolicy,
  loadPolicyProposals,
  loadProposal,
  runDoctorFlow,
} from "../auth/flows";
import { classifyRow } from "./prlist";
import { initialPageQuery, normalizeHead } from "../screens/Audit";
import { firstGatedRepo } from "../setup/steps";
import {
  overviewErrorMessage,
  pendingChanges,
  type DoctorRead,
  type EventLogPage,
  type OverviewSourceBundle,
  type PRPage,
  type ProposalPage,
  type Read,
} from "./overview";
import { LIVE_REQUEST_TIMEOUT_MS, useEvents, type LiveFeedStatus } from "./useEvents";

export type ChainSource =
  | "held"
  | "changes"
  | "policy"
  | "people"
  | "keys"
  | "events"
  | "doctor";

/** Which sources returned chain_invalid and have not answered successfully since. */
export type ChainInvalidBySource = Record<ChainSource, boolean>;

function noChainInvalid(): ChainInvalidBySource {
  return {
    held: false,
    changes: false,
    policy: false,
    people: false,
    keys: false,
    events: false,
    doctor: false,
  };
}

export interface OverviewReads extends OverviewSourceBundle {
  doctor: DoctorRead;
  hints: Record<string, ExplainHold>;
  approvals: Record<string, Approval[]>;
  chainInvalid: ChainInvalidBySource;
  /** Row-hint reads that returned chain_invalid and have not answered successfully since, keyed by row. */
  hintChainInvalid: Record<string, boolean>;
  refreshing: boolean;
}

function hintRowKey(kind: "decision" | "proposal", id: string): string {
  return `${kind}:${id}`;
}

export function pendingRead<T>(): Read<T> {
  return { data: undefined, error: null, settled: false };
}

export function initialOverviewReads(): OverviewReads {
  return {
    held: pendingRead(),
    changes: pendingRead(),
    policy: pendingRead(),
    people: pendingRead(),
    keys: pendingRead(),
    events: pendingRead(),
    doctor: { kind: "idle" },
    hints: {},
    approvals: {},
    chainInvalid: noChainInvalid(),
    hintChainInvalid: {},
    refreshing: false,
  };
}

export interface UseOverviewOptions {
  client: ApiClient;
  onUnauthorized: () => void;
  now?: () => number;
}

export interface OverviewControls {
  reads: OverviewReads;
  liveStatus: LiveFeedStatus;
  refresh: () => Promise<void>;
  checkDoctor: () => Promise<void>;
}

type SourceKey = "held" | "changes" | "policy" | "people" | "keys" | "events" | "doctor" | "hints";

const LIVE_EVENT_TYPES = [
  "decision.*",
  "release.recorded",
  "deny.recorded",
  "policy.version",
  "pr.input",
  "pr.snapshot",
  "run.recorded",
  "proposal.*",
  "person.*",
  "credential.enrolled",
  "credential.revoked",
];

function isUnauthorized(error: unknown): boolean {
  return error instanceof FlowError && error.status === 401;
}

function isChainInvalid(error: unknown): boolean {
  return error instanceof FlowError && error.code === "chain_invalid";
}

/**
 * The Overview reads: six sources that load, fail and refresh on their own,
 * separate doctor and row-hint loads, and one live feed that refetches the six
 * and the hints (never doctor). Every request takes a number and only the
 * newest answer for that source may change the page.
 */
export function useOverview({
  client,
  onUnauthorized,
  now,
}: UseOverviewOptions): OverviewControls {
  const [reads, setReads] = useState<OverviewReads>(initialOverviewReads);
  const [refreshCount, setRefreshCount] = useState(0);
  const readsRef = useRef(reads);
  readsRef.current = reads;
  const seqRef = useRef<Record<SourceKey, number>>({
    held: 0,
    changes: 0,
    policy: 0,
    people: 0,
    keys: 0,
    events: 0,
    doctor: 0,
    hints: 0,
  });
  const doctorKeyRef = useRef("");
  const clockRef = useRef(now ?? (() => Date.now()));
  clockRef.current = now ?? (() => Date.now());
  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);

  const readHeld = useCallback(
    async (quiet: boolean): Promise<PRPage | undefined> => {
      const seq = ++seqRef.current.held;
      try {
        const page = await loadHoldsPage(liveClient, undefined, 100);
        if (seq !== seqRef.current.held) {
          return undefined;
        }
        const value: PRPage = { items: page.items, nextCursor: page.nextCursor };
        setReads((prev) => ({
          ...prev,
          held: { data: value, error: null, settled: true },
          chainInvalid: { ...prev.chainInvalid, held: false },
        }));
        return value;
      } catch (error) {
        if (seq !== seqRef.current.held) {
          return undefined;
        }
        if (isUnauthorized(error)) {
          onUnauthorized();
          return undefined;
        }
        if (isChainInvalid(error)) {
          setReads((prev) => ({ ...prev, chainInvalid: { ...prev.chainInvalid, held: true } }));
        }
        setReads((prev) => {
          if (quiet && prev.held.settled) {
            return { ...prev, held: { ...prev.held, stale: true } };
          }
          return {
            ...prev,
            held: { ...prev.held, error: overviewErrorMessage(error), settled: true, stale: true },
          };
        });
        return undefined;
      }
    },
    [liveClient, onUnauthorized],
  );

  const readChanges = useCallback(
    async (quiet: boolean): Promise<ProposalPage | undefined> => {
      const seq = ++seqRef.current.changes;
      try {
        const page = await loadPolicyProposals(liveClient, undefined, {
          status: "pending",
          limit: 100,
        });
        if (seq !== seqRef.current.changes) {
          return undefined;
        }
        const value: ProposalPage = { items: page.items, nextCursor: page.nextCursor };
        setReads((prev) => ({
          ...prev,
          changes: { data: value, error: null, settled: true },
          chainInvalid: { ...prev.chainInvalid, changes: false },
        }));
        return value;
      } catch (error) {
        if (seq !== seqRef.current.changes) {
          return undefined;
        }
        if (isUnauthorized(error)) {
          onUnauthorized();
          return undefined;
        }
        if (isChainInvalid(error)) {
          setReads((prev) => ({ ...prev, chainInvalid: { ...prev.chainInvalid, changes: true } }));
        }
        setReads((prev) => {
          if (quiet && prev.changes.settled) {
            return { ...prev, changes: { ...prev.changes, stale: true } };
          }
          return {
            ...prev,
            changes: { ...prev.changes, error: overviewErrorMessage(error), settled: true, stale: true },
          };
        });
        return undefined;
      }
    },
    [liveClient, onUnauthorized],
  );

  const readPolicy = useCallback(
    async (quiet: boolean): Promise<(PolicyView | null) | undefined> => {
      const seq = ++seqRef.current.policy;
      try {
        const view = await loadPolicy(liveClient);
        if (seq !== seqRef.current.policy) {
          return undefined;
        }
        setReads((prev) => ({
          ...prev,
          policy: { data: view, error: null, settled: true },
          chainInvalid: { ...prev.chainInvalid, policy: false },
        }));
        return view;
      } catch (error) {
        if (seq !== seqRef.current.policy) {
          return undefined;
        }
        if (isUnauthorized(error)) {
          onUnauthorized();
          return undefined;
        }
        if (isChainInvalid(error)) {
          setReads((prev) => ({ ...prev, chainInvalid: { ...prev.chainInvalid, policy: true } }));
        }
        setReads((prev) => {
          if (quiet && prev.policy.settled) {
            return { ...prev, policy: { ...prev.policy, stale: true } };
          }
          return {
            ...prev,
            policy: { ...prev.policy, error: overviewErrorMessage(error), settled: true, stale: true },
          };
        });
        return undefined;
      }
    },
    [liveClient, onUnauthorized],
  );

  const readPeople = useCallback(
    async (quiet: boolean): Promise<PersonEntry[] | undefined> => {
      const seq = ++seqRef.current.people;
      try {
        const items = await loadPeople(liveClient);
        if (seq !== seqRef.current.people) {
          return undefined;
        }
        setReads((prev) => ({
          ...prev,
          people: { data: items, error: null, settled: true },
          chainInvalid: { ...prev.chainInvalid, people: false },
        }));
        return items;
      } catch (error) {
        if (seq !== seqRef.current.people) {
          return undefined;
        }
        if (isUnauthorized(error)) {
          onUnauthorized();
          return undefined;
        }
        if (isChainInvalid(error)) {
          setReads((prev) => ({ ...prev, chainInvalid: { ...prev.chainInvalid, people: true } }));
        }
        setReads((prev) => {
          if (quiet && prev.people.settled) {
            return { ...prev, people: { ...prev.people, stale: true } };
          }
          return {
            ...prev,
            people: { ...prev.people, error: overviewErrorMessage(error), settled: true, stale: true },
          };
        });
        return undefined;
      }
    },
    [liveClient, onUnauthorized],
  );

  const readKeys = useCallback(
    async (quiet: boolean): Promise<CredentialSummary[] | undefined> => {
      const seq = ++seqRef.current.keys;
      try {
        const items = await loadKeys(liveClient);
        if (seq !== seqRef.current.keys) {
          return undefined;
        }
        setReads((prev) => ({
          ...prev,
          keys: { data: items, error: null, settled: true },
          chainInvalid: { ...prev.chainInvalid, keys: false },
        }));
        return items;
      } catch (error) {
        if (seq !== seqRef.current.keys) {
          return undefined;
        }
        if (isUnauthorized(error)) {
          onUnauthorized();
          return undefined;
        }
        if (isChainInvalid(error)) {
          setReads((prev) => ({ ...prev, chainInvalid: { ...prev.chainInvalid, keys: true } }));
        }
        setReads((prev) => {
          if (quiet && prev.keys.settled) {
            return { ...prev, keys: { ...prev.keys, stale: true } };
          }
          return {
            ...prev,
            keys: { ...prev.keys, error: overviewErrorMessage(error), settled: true, stale: true },
          };
        });
        return undefined;
      }
    },
    [liveClient, onUnauthorized],
  );

  const readEvents = useCallback(
    async (quiet: boolean): Promise<EventLogPage | undefined> => {
      const seq = ++seqRef.current.events;
      try {
        const probe = await loadEventHead(liveClient);
        if (seq !== seqRef.current.events) {
          return undefined;
        }
        const query = initialPageQuery(probe);
        const page = await loadEventsPage(liveClient, query.after, query.limit);
        if (seq !== seqRef.current.events) {
          return undefined;
        }
        const value: EventLogPage = {
          events: page.events,
          head: Math.max(normalizeHead(probe), normalizeHead(page.head)),
        };
        setReads((prev) => ({
          ...prev,
          events: { data: value, error: null, settled: true },
          chainInvalid: { ...prev.chainInvalid, events: false },
        }));
        return value;
      } catch (error) {
        if (seq !== seqRef.current.events) {
          return undefined;
        }
        if (isUnauthorized(error)) {
          onUnauthorized();
          return undefined;
        }
        if (isChainInvalid(error)) {
          setReads((prev) => ({ ...prev, chainInvalid: { ...prev.chainInvalid, events: true } }));
        }
        setReads((prev) => {
          if (quiet && prev.events.settled) {
            return { ...prev, events: { ...prev.events, stale: true } };
          }
          return {
            ...prev,
            events: { ...prev.events, error: overviewErrorMessage(error), settled: true, stale: true },
          };
        });
        return undefined;
      }
    },
    [liveClient, onUnauthorized],
  );

  const readHints = useCallback(
    async (
      _quiet: boolean,
      held: PRPage | undefined,
      changes: ProposalPage | undefined,
    ): Promise<void> => {
      const seq = ++seqRef.current.hints;
      const heldRows = (held?.items ?? [])
        .filter((item) => classifyRow(item).part === "needs")
        .slice(0, 5);
      const wantExplains = heldRows
        .map((item) => ({
          item,
          decisionId: item?.decision?.decision_id,
        }))
        .filter((entry): entry is { item: PRSummary; decisionId: string } =>
          typeof entry.decisionId === "string" && entry.decisionId !== "",
        );
      const wantApprovals = pendingChanges(changes?.items ?? [])
        .slice(0, 5)
        .filter((item) => {
          const approved = item?.quorum?.approved_people;
          return typeof approved === "number" && approved > 0;
        });
      if (wantExplains.length === 0 && wantApprovals.length === 0) {
        setReads((prev) => ({ ...prev, hints: {}, approvals: {} }));
        return;
      }
      const explainResults = await Promise.allSettled(
        wantExplains.map(async ({ item, decisionId }) => ({
          decisionId,
          explain: await loadExplain(liveClient, {
            owner: item.owner,
            repo: item.repo,
            number: item.number,
          }),
        })),
      );
      const approvalResults = await Promise.allSettled(
        wantApprovals.map(async (item: ProposalSummary) => {
          const proposal = await loadProposal(item.proposal_id, { client: liveClient });
          return {
            proposalId: item.proposal_id,
            approvals: Array.isArray(proposal.approvals) ? proposal.approvals : [],
          };
        }),
      );
      if (seq !== seqRef.current.hints) {
        return;
      }
      for (const result of [...explainResults, ...approvalResults]) {
        if (result.status === "rejected" && isUnauthorized(result.reason)) {
          onUnauthorized();
          break;
        }
      }
      setReads((prev) => {
        const hints: Record<string, ExplainHold> = {};
        const approvals: Record<string, Approval[]> = {};
        const hintChainInvalid = { ...prev.hintChainInvalid };
        wantExplains.forEach(({ decisionId }, index) => {
          const result = explainResults[index];
          const key = hintRowKey("decision", decisionId);
          if (
            result &&
            result.status === "fulfilled" &&
            result.value.explain &&
            result.value.explain.decision_id === decisionId
          ) {
            hints[decisionId] = result.value.explain;
            delete hintChainInvalid[key];
            return;
          }
          // A failed or stale re-read drops the hint rather than showing old advice.
          // A plain failure leaves the chain warning alone; only a successful read clears it.
          if (result && result.status === "rejected" && isChainInvalid(result.reason)) {
            hintChainInvalid[key] = true;
          }
        });
        wantApprovals.forEach((item, index) => {
          const result = approvalResults[index];
          const key = hintRowKey("proposal", item.proposal_id);
          if (
            result &&
            result.status === "fulfilled" &&
            Array.isArray(result.value.approvals)
          ) {
            approvals[item.proposal_id] = result.value.approvals;
            delete hintChainInvalid[key];
            return;
          }
          if (result && result.status === "rejected" && isChainInvalid(result.reason)) {
            hintChainInvalid[key] = true;
          }
          const old = prev.approvals[item.proposal_id];
          if (old) {
            approvals[item.proposal_id] = old;
          }
        });
        return {
          ...prev,
          hints,
          approvals,
          hintChainInvalid,
        };
      });
    },
    [liveClient, onUnauthorized],
  );

  const loadAll = useCallback(
    async (quiet: boolean): Promise<void> => {
      if (!quiet) {
        setReads((prev) => ({ ...prev, refreshing: true }));
      }
      const [heldResult, changesResult] = await Promise.all([
        readHeld(quiet),
        readChanges(quiet),
        readPolicy(quiet),
        readPeople(quiet),
        readKeys(quiet),
        readEvents(quiet),
      ]);
      const heldData = heldResult ?? readsRef.current.held.data;
      const changesData = changesResult ?? readsRef.current.changes.data;
      await readHints(quiet, heldData, changesData);
      if (!quiet) {
        setReads((prev) => ({ ...prev, refreshing: false }));
      }
    },
    [readChanges, readEvents, readHeld, readHints, readKeys, readPeople, readPolicy],
  );

  useEffect(() => {
    void loadAll(false);
  }, [loadAll]);

  const runDoctor = useCallback(
    async (repo: string): Promise<void> => {
      const seq = ++seqRef.current.doctor;
      setReads((prev) => ({ ...prev, doctor: { kind: "checking" } }));
      try {
        const report = await runDoctorFlow(liveClient, repo);
        if (seq !== seqRef.current.doctor) {
          return;
        }
        setReads((prev) => ({
          ...prev,
          doctor: { kind: "done", report, checkedAt: clockRef.current() },
          chainInvalid: { ...prev.chainInvalid, doctor: false },
        }));
      } catch (error) {
        if (seq !== seqRef.current.doctor) {
          return;
        }
        if (isUnauthorized(error)) {
          onUnauthorized();
          return;
        }
        if (isChainInvalid(error)) {
          setReads((prev) => ({ ...prev, chainInvalid: { ...prev.chainInvalid, doctor: true } }));
        }
        const message = overviewErrorMessage(error);
        setReads((prev) => ({
          ...prev,
          doctor: {
            kind: "error",
            message,
            forbidden: message === "Your role can't see this.",
          },
        }));
      }
    },
    [liveClient, onUnauthorized],
  );

  const gatedRepo =
    reads.policy.data !== undefined ? firstGatedRepo(reads.policy.data?.policy) : null;

  useEffect(() => {
    if (gatedRepo === null) {
      return;
    }
    const key = `${refreshCount}:${gatedRepo}`;
    if (doctorKeyRef.current === key) {
      return;
    }
    doctorKeyRef.current = key;
    void runDoctor(gatedRepo);
  }, [gatedRepo, refreshCount, runDoctor]);

  const refresh = useCallback(async (): Promise<void> => {
    setRefreshCount((count) => count + 1);
    await loadAll(false);
  }, [loadAll]);

  const checkDoctor = useCallback(async (): Promise<void> => {
    const policy = readsRef.current.policy.data;
    const repo = policy !== undefined ? firstGatedRepo(policy?.policy) : null;
    if (repo === null) {
      return;
    }
    await runDoctor(repo);
  }, [runDoctor]);

  const liveStatus = useEvents({
    client,
    eventTypes: LIVE_EVENT_TYPES,
    onRefresh: () => loadAll(true),
  });

  return { reads, liveStatus, refresh, checkDoctor };
}
