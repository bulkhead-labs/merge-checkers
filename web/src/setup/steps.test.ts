import { describe, expect, it } from "vitest";
import {
  SETUP_STEP_LABELS,
  firstGatedRepo,
  gatedRepoList,
  setupStepStates,
  setupSteps,
} from "./steps";

describe("setup steps", () => {
  it("uses the same five labels everywhere", () => {
    expect(SETUP_STEP_LABELS).toEqual([
      "Create your organization",
      "Sign in with GitHub",
      "Create your key",
      "Connect a repo and sign the starter rules",
      "Require the check on GitHub",
    ]);
  });

  it("marks steps 1-3 done once signed in, 4 with a repo, and 5 only when required and pinned", () => {
    expect(setupStepStates({ signedIn: false, hasRepo: false, checkDone: false })).toEqual([
      "current",
      "upcoming",
      "upcoming",
      "upcoming",
      "upcoming",
    ]);
    expect(setupStepStates({ signedIn: true, hasRepo: false, checkDone: false })).toEqual([
      "done",
      "done",
      "done",
      "current",
      "upcoming",
    ]);
    expect(setupStepStates({ signedIn: true, hasRepo: true, checkDone: false })).toEqual([
      "done",
      "done",
      "done",
      "done",
      "current",
    ]);
    expect(setupStepStates({ signedIn: true, hasRepo: true, checkDone: true })).toEqual([
      "done",
      "done",
      "done",
      "done",
      "done",
    ]);
  });

  it("returns the first gated repo and the full trimmed list", () => {
    expect(firstGatedRepo({ repos: ["local/Storefront", "local/app"] })).toBe("local/Storefront");
    expect(gatedRepoList({ repos: [" local/Storefront ", " ", "local/app"] })).toEqual([
      "local/Storefront",
      "local/app",
    ]);
    expect(firstGatedRepo({ repos: [] })).toBeNull();
    expect(firstGatedRepo({})).toBeNull();
    expect(setupSteps({ signedIn: true, hasRepo: true, checkDone: true })).toHaveLength(5);
  });
});
