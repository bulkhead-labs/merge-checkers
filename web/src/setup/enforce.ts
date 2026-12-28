import type { ApiClient } from "../api/client";
import { errorMessage, FlowError, runDoctorFlow } from "../auth/flows";
import { evaluateEnforceDoctor, type EnforceDoctorState } from "./doctor";

/**
 * Shared setup and overview copy. Step 5 of Setup, the Overview checklist
 * and health block, and the Posture cards all use these strings so the
 * screens cannot disagree.
 */
export const SETUP_COPY = {
  repoNotReadable: "We can't find that repo, or the App isn't installed on it.",
  couldntCheck: "Couldn't check",
  githubDown: "GitHub didn't answer. Try again.",
  notEnforcing: "Not enforcing yet: holds warn but don't block",
  stale: "The rules changed while you were here. Check them again.",
  readOnly: "Only admins can connect a repo and sign the starter rules. Ask an admin to finish setup.",
  cannotEnforce: "This repository can't be enforced with this GitHub plan.",
  done: "The check is required on GitHub and pinned to this App.",
  notPinned:
    "Not enforcing yet: the check is required but not pinned to this App, so a pass from somewhere else can count",
  noSummary:
    "No plain summary is available for you here. The approval page shows the exact changes.",
} as const;

export type EnforceState =
  | { kind: "idle" }
  | { kind: "checking" }
  | { kind: "error"; message: string }
  | { kind: "done"; state: EnforceDoctorState };

export function isGithubDown(error: unknown): boolean {
  if (error instanceof FlowError) {
    return error.status === undefined || error.status === 0 || error.status >= 500;
  }
  return true;
}

/**
 * The one sentence each doctor answer shows on Setup and Overview. A
 * cannot-enforce answer also carries the finding's evidence and fix.
 */
export function enforceHeadline(state: EnforceDoctorState): string {
  switch (state.kind) {
    case "done":
      return SETUP_COPY.done;
    case "not-enforcing":
      return SETUP_COPY.notEnforcing;
    case "not-pinned":
      return SETUP_COPY.notPinned;
    case "couldnt-check":
      return SETUP_COPY.couldntCheck;
    case "cannot-enforce":
      return SETUP_COPY.cannotEnforce;
  }
}

/**
 * Runs doctor for one repo and turns the answer into step 5's state. Returns
 * null when the caller must sign in again (401).
 */
export async function checkEnforce(
  client: ApiClient,
  repo: string,
  options: { onUnauthorized: () => void },
): Promise<EnforceState | null> {
  try {
    const report = await runDoctorFlow(client, repo);
    return { kind: "done", state: evaluateEnforceDoctor(report, repo) };
  } catch (error) {
    if (error instanceof FlowError && error.status === 401) {
      options.onUnauthorized();
      return null;
    }
    return {
      kind: "error",
      message: isGithubDown(error) ? SETUP_COPY.githubDown : errorMessage(error),
    };
  }
}
