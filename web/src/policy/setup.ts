import type { PolicyDocument } from "../api/client";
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

export function buildStarterPolicy(base: PolicyDocument, choices: StarterChoices): PolicyDocument {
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

export function matchStarterChange(
  base: PolicyDocument,
  proposed: PolicyDocument,
): StarterChoices | null {
  const baseRepos = base.repos ?? [];
  const proposedRepos = proposed.repos ?? [];
  if (proposedRepos.length !== baseRepos.length + 1) {
    return null;
  }
  for (let i = 0; i < baseRepos.length; i += 1) {
    if (proposedRepos[i] !== baseRepos[i]) {
      return null;
    }
  }
  const repo = proposedRepos[proposedRepos.length - 1];
  if (!repo || baseRepos.some((item) => item.toLowerCase() === repo.toLowerCase())) {
    return null;
  }
  const wait = proposed.governance?.enrollment_delay_seconds;
  if (wait !== STARTER_WAIT_NONE && wait !== STARTER_WAIT_24H) {
    return null;
  }
  const ownPRs = proposed.release.allow_initiators;
  if (typeof ownPRs !== "boolean") {
    return null;
  }
  const choices: StarterChoices = { repo, wait, ownPRs };
  return policyDocumentsEqual(buildStarterPolicy(base, choices), proposed) ? choices : null;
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
