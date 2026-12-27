import type { Session } from "../api/client";

/** The one setup step list shared by Create organization, Setup and Overview. */
export const SETUP_STEP_LABELS = [
  "Create your organization",
  "Sign in with GitHub",
  "Create your key",
  "Connect a repo and sign the starter rules",
  "Require the check on GitHub",
] as const;

export type SetupStepState = "done" | "current" | "upcoming";

export interface SetupStepSignals {
  signedIn: boolean;
  hasRepo: boolean;
  checkDone: boolean;
}

export interface SetupStepItem {
  label: string;
  state: SetupStepState;
}

/** Steps 1–3 are done once signed in; 4 once a repo is listed; 5 when required+pinned. */
export function setupStepStates(signals: SetupStepSignals): SetupStepState[] {
  if (!signals.signedIn) {
    return ["current", "upcoming", "upcoming", "upcoming", "upcoming"];
  }
  const states: SetupStepState[] = ["done", "done", "done", "upcoming", "upcoming"];
  if (!signals.hasRepo) {
    states[3] = "current";
    return states;
  }
  states[3] = "done";
  states[4] = signals.checkDone ? "done" : "current";
  return states;
}

export function setupSteps(signals: SetupStepSignals): SetupStepItem[] {
  const states = setupStepStates(signals);
  return SETUP_STEP_LABELS.map((label, index) => ({ label, state: states[index] ?? "upcoming" }));
}

/** Gated repos listed by the policy, trimmed and without blank entries. */
export function gatedRepoList(policy: { repos?: string[] } | null | undefined): string[] {
  const out: string[] = [];
  for (const repo of policy?.repos ?? []) {
    const trimmed = repo.trim();
    if (trimmed !== "") {
      out.push(trimmed);
    }
  }
  return out;
}

/** First gated repo listed by the policy, or null when the policy lists none. */
export function firstGatedRepo(policy: { repos?: string[] } | null | undefined): string | null {
  return gatedRepoList(policy)[0] ?? null;
}

export function isAdminSession(session: Session): boolean {
  return (session.person.roles as string[]).includes("admin");
}
