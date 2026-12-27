import type { PolicyDocument } from "../api/client";
import firstPolicy from "./firstPolicy.json";
import { policyDocumentsEqual } from "./form";

/**
 * Pure helpers for the setup starter-rules change. The signed change touches
 * only `repos`, `governance.enrollment_delay_seconds` and
 * `release.allow_initiators`, so the approval page can recognise a starter
 * rules change and show the same plain summary as Setup.
 */

export const STARTER_WAIT_NONE = 0;
export const STARTER_WAIT_24H = 86400;
export type StarterWait = typeof STARTER_WAIT_NONE | typeof STARTER_WAIT_24H;

export interface StarterChoices {
  repo: string;
  wait: StarterWait;
  ownPRs: boolean;
}

function clonePolicy(policy: PolicyDocument): PolicyDocument {
  return JSON.parse(JSON.stringify(policy)) as PolicyDocument;
}

/** Applies the Setup choices to base. A policy that is not the starter one may keep another wait. */
export function buildStarterPolicy(
  base: PolicyDocument,
  choices: Omit<StarterChoices, "wait"> & { wait: number },
): PolicyDocument {
  const next = clonePolicy(base);
  const repo = choices.repo.trim();
  const repos = [...(next.repos ?? [])];
  if (repo !== "" && !repos.some((item) => item.toLowerCase() === repo.toLowerCase())) {
    repos.push(repo);
  }
  next.repos = repos;
  next.governance = {
    ...(next.governance ?? {}),
    enrollment_delay_seconds: choices.wait,
  };
  next.release = {
    ...next.release,
    allow_initiators: choices.ownPRs,
  };
  return next;
}

/** Stands for the person id of the first admin in firstPolicy.json. */
const FIRST_ADMIN = "$FIRST_ADMIN";

function withFirstAdmin(value: unknown, personId: string): unknown {
  if (value === FIRST_ADMIN) {
    return personId;
  }
  if (Array.isArray(value)) {
    return value.map((item) => withFirstAdmin(item, personId));
  }
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, withFirstAdmin(item, personId)]),
    );
  }
  return value;
}

/**
 * The exact policy the server seeds when personId creates the gate's first
 * key. firstPolicy.json is what `GET /v1/policy` returns then, with the person
 * id replaced; a Go test enrolls a first key and compares the two, so a change
 * to the seed fails there instead of leaving this copy behind.
 */
export function firstInstallPolicy(personId: string): PolicyDocument {
  return withFirstAdmin(firstPolicy, personId) as PolicyDocument;
}

/**
 * True only when base is exactly the policy a new install starts with and
 * readerPersonId is the one person it names. The starter wording is written
 * for that policy alone, so the whole document is compared rather than a list
 * of properties: any edited, added or unknown field means no starter wording.
 */
export function isStarterBasePolicy(
  base: PolicyDocument,
  readerPersonId: string | null | undefined,
): boolean {
  return Boolean(readerPersonId) && policyDocumentsEqual(base, firstInstallPolicy(readerPersonId!));
}

export function matchStarterChange(
  base: PolicyDocument,
  proposed: PolicyDocument,
  readerPersonId: string | null | undefined,
): StarterChoices | null {
  if (!isStarterBasePolicy(base, readerPersonId)) {
    return null;
  }
  const repo = proposed.repos?.[0];
  const wait = proposed.governance?.enrollment_delay_seconds;
  const ownPRs = proposed.release.allow_initiators;
  if (!repo || (wait !== STARTER_WAIT_NONE && wait !== STARTER_WAIT_24H)) {
    return null;
  }
  const choices: StarterChoices = { repo, wait, ownPRs };
  return policyDocumentsEqual(buildStarterPolicy(base, choices), proposed) ? choices : null;
}

/**
 * What Setup preselects. The starter policy gets the recommended choices; any
 * other policy keeps its current values, so connecting a repo never changes
 * them unnoticed.
 */
export function defaultSetupChoices(
  policy: PolicyDocument,
  starterBase: boolean,
): { wait: number; ownPRs: boolean } {
  if (starterBase) {
    return { wait: STARTER_WAIT_NONE, ownPRs: false };
  }
  return {
    // An omitted delay means the 24-hour default.
    wait: policy.governance?.enrollment_delay_seconds ?? STARTER_WAIT_24H,
    ownPRs: policy.release.allow_initiators,
  };
}

/** A wait in the largest unit that states it exactly. */
export function formatWait(seconds: number): string {
  const [count, unit] =
    seconds % 3600 === 0
      ? [seconds / 3600, "hour"]
      : seconds % 60 === 0
        ? [seconds / 60, "minute"]
        : [seconds, "second"];
  return `${count} ${unit}${count === 1 ? "" : "s"}`;
}

/** Plain words for a starter-rules choice, shared by Setup and the approval page. */
export function starterSummaryLines(choices: StarterChoices): string[] {
  const wait =
    choices.wait === STARTER_WAIT_24H
      ? "New keys wait 24 hours: you get a day to notice and revoke a key nobody expected. New teammates can sign in but can't release or approve until the next day."
      : "New keys wait: No wait. New keys work right away, so a teammate can start today. If someone gets a bad key approved, it also works right away.";
  const own = choices.ownPRs
    ? "I work alone: on. Your key alone can release your own pull requests."
    : "I work alone: off. Nobody can release a pull request they wrote.";
  return [
    `Repo: ${choices.repo}`,
    "Workflow edits need a person to release them.",
    "People needed to release a pull request: 1 (you).",
    wait,
    own,
  ];
}

/** Parses a repo typed with or without the fixed org prefix. */
export function normalizeRepoInput(org: string, raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || !org) {
    return null;
  }
  const parts = trimmed.split("/");
  let name = trimmed;
  if (parts.length === 2) {
    if ((parts[0] ?? "").toLowerCase() !== org.toLowerCase()) {
      return null;
    }
    name = parts[1] ?? "";
  } else if (parts.length > 2) {
    return null;
  }
  if (!/^[A-Za-z0-9._-]{1,100}$/.test(name) || name === "." || name === "..") {
    return null;
  }
  return `${org}/${name}`;
}
