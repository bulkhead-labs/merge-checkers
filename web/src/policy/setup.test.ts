import { describe, expect, it } from "vitest";
import type { PolicyDocument } from "../api/client";
import {
  STARTER_WAIT_24H,
  STARTER_WAIT_NONE,
  buildStarterPolicy,
  defaultSetupChoices,
  firstInstallPolicy,
  formatWait,
  isStarterBasePolicy,
  matchStarterChange,
  normalizeRepoInput,
  starterSummaryLines,
} from "./setup";
import notFirstPolicies from "./testdata/notFirstPolicies.json";

const PERSON_A = "per_" + "a".repeat(32);
const PERSON_B = "per_" + "b".repeat(32);

const basePolicy = () => firstInstallPolicy(PERSON_A);

/**
 * Policies the engine accepts that are not the first-install one. A Go test
 * runs the same file through the server's validation.
 */
const NOT_FIRST = notFirstPolicies.map(({ name, policy }) => ({
  name,
  policy: JSON.parse(
    JSON.stringify(policy).replaceAll("$FIRST_ADMIN", PERSON_A),
  ) as PolicyDocument,
}));

describe("S-259-6 starter policy builder", () => {
  it("writes 0 for No wait and 86400 for 24 hours, explicitly", () => {
    const base = basePolicy();
    const none = buildStarterPolicy(base, {
      repo: "acme/storefront",
      wait: STARTER_WAIT_NONE,
      ownPRs: false,
    });
    expect(none.governance?.enrollment_delay_seconds).toBe(0);
    expect(Object.prototype.hasOwnProperty.call(none.governance, "enrollment_delay_seconds")).toBe(
      true,
    );
    const day = buildStarterPolicy(base, {
      repo: "acme/storefront",
      wait: STARTER_WAIT_24H,
      ownPRs: true,
    });
    expect(day.governance?.enrollment_delay_seconds).toBe(86400);
    expect(day.release.allow_initiators).toBe(true);
  });

  it("changes only repos, enrollment_delay_seconds and allow_initiators", () => {
    const base = basePolicy();
    const snapshot = JSON.stringify(base);
    const next = buildStarterPolicy(base, {
      repo: "acme/storefront",
      wait: STARTER_WAIT_24H,
      ownPRs: false,
    });
    expect(JSON.stringify(base)).toBe(snapshot);
    expect(next.repos).toEqual(["acme/storefront"]);
    expect(next.checks).toEqual(base.checks);
    expect(next.thresholds).toEqual(base.thresholds);
    expect(next.class_paths).toEqual(base.class_paths);
    expect(next.governance?.admins).toEqual(base.governance?.admins);
    expect(next.governance?.admin_quorum).toBe(1);
    expect(next.release.approvers).toEqual(base.release.approvers);
    expect(next.release.allow_synced_passkeys).toBe(true);
    expect(next.release.required).toBe(1);
    expect(next.release.allow_initiators).toBe(false);
  });

  it("never adds the same repo twice ignoring case", () => {
    const base = basePolicy();
    base.repos = ["acme/Storefront"];
    const next = buildStarterPolicy(base, {
      repo: "acme/storefront",
      wait: STARTER_WAIT_NONE,
      ownPRs: false,
    });
    expect(next.repos).toEqual(["acme/Storefront"]);
  });

  it("matches only an exact rebuild of the starter change for the named reader", () => {
    const base = basePolicy();
    const choices = { repo: "acme/storefront", wait: STARTER_WAIT_24H, ownPRs: true } as const;
    const proposed = buildStarterPolicy(base, choices);
    expect(matchStarterChange(base, proposed, PERSON_A)).toEqual(choices);
    expect(isStarterBasePolicy(base, PERSON_A)).toBe(true);

    const extraField = buildStarterPolicy(base, { ...choices, wait: STARTER_WAIT_NONE });
    extraField.release.required = 2;
    expect(matchStarterChange(base, extraField, PERSON_A)).toBeNull();

    const extraCheck = buildStarterPolicy(base, choices);
    extraCheck.checks[0] = { ...extraCheck.checks[0]!, weight: 2 };
    expect(matchStarterChange(base, extraCheck, PERSON_A)).toBeNull();

    const missingDelay = buildStarterPolicy(base, choices);
    delete missingDelay.governance!.enrollment_delay_seconds;
    expect(matchStarterChange(base, missingDelay, PERSON_A)).toBeNull();

    const otherDelay = buildStarterPolicy(base, choices);
    otherDelay.governance!.enrollment_delay_seconds = 3600;
    expect(matchStarterChange(base, otherDelay, PERSON_A)).toBeNull();

    const noRepo = JSON.parse(JSON.stringify(base)) as PolicyDocument;
    noRepo.governance = { ...(noRepo.governance ?? {}), enrollment_delay_seconds: 0 };
    expect(matchStarterChange(base, noRepo, PERSON_A)).toBeNull();
  });

  it("names the reader everywhere the first policy names its admin", () => {
    const policy = basePolicy();
    expect(policy.release.approvers).toEqual([PERSON_A]);
    expect(policy.governance?.admins).toEqual([PERSON_A]);
    expect(JSON.stringify(policy)).not.toContain("$FIRST_ADMIN");
  });

  it.each(NOT_FIRST)("never matches another policy: $name", ({ policy }) => {
    const choices = { repo: "acme/storefront", wait: STARTER_WAIT_NONE, ownPRs: false } as const;
    expect(isStarterBasePolicy(policy, PERSON_A)).toBe(false);
    expect(matchStarterChange(policy, buildStarterPolicy(policy, choices), PERSON_A)).toBeNull();
  });

  it("never matches a base with a field this code doesn't know", () => {
    const choices = { repo: "acme/storefront", wait: STARTER_WAIT_NONE, ownPRs: false } as const;
    type Open = Record<string, unknown>;
    const adds: Array<[string, (base: PolicyDocument) => void]> = [
      ["policy", (base) => ((base as unknown as Open).new_field = false)],
      ["check", (base) => ((base.checks[0] as unknown as Open).new_field = 0)],
      ["thresholds", (base) => ((base.thresholds.privileged as unknown as Open).new_field = null)],
      ["release", (base) => ((base.release as unknown as Open).new_field = "")],
      ["governance", (base) => ((base.governance as unknown as Open).new_field = [])],
      ["empty models", (base) => ((base as unknown as Open).models = {})],
    ];
    for (const [name, add] of adds) {
      const base = basePolicy();
      add(base);
      expect(isStarterBasePolicy(base, PERSON_A), name).toBe(false);
      expect(matchStarterChange(base, buildStarterPolicy(base, choices), PERSON_A), name).toBeNull();
    }
  });

  it("never matches for anyone but the first admin", () => {
    const base = basePolicy();
    for (const reader of [PERSON_B, "", null, undefined]) {
      expect(isStarterBasePolicy(base, reader)).toBe(false);
    }
  });

  it("preselects the recommended choices for the starter policy and current values otherwise", () => {
    expect(defaultSetupChoices(basePolicy(), true)).toEqual({ wait: 0, ownPRs: false });
    // Omitted means the 24-hour default.
    expect(defaultSetupChoices(basePolicy(), false)).toEqual({ wait: 86400, ownPRs: false });
    const custom = basePolicy();
    custom.governance!.enrollment_delay_seconds = 259200;
    custom.release.allow_initiators = true;
    expect(defaultSetupChoices(custom, false)).toEqual({ wait: 259200, ownPRs: true });
    custom.governance!.enrollment_delay_seconds = 0;
    expect(defaultSetupChoices(custom, false).wait).toBe(0);

    expect(formatWait(259200)).toBe("72 hours");
    expect(formatWait(3600)).toBe("1 hour");
    expect(formatWait(5400)).toBe("90 minutes");
    expect(formatWait(61)).toBe("61 seconds");
  });

  it("describes wait choices in words and parses repo names", () => {
    const lines = starterSummaryLines({ repo: "acme/app", wait: 86400, ownPRs: false });
    expect(lines.join(" ")).toContain("24 hours");
    expect(lines.join(" ")).toContain("I work alone: off");
    expect(starterSummaryLines({ repo: "acme/app", wait: 0, ownPRs: true }).join(" ")).toContain(
      "No wait",
    );
    expect(normalizeRepoInput("local", "storefront")).toBe("local/storefront");
    expect(normalizeRepoInput("local", " local/Storefront ")).toBe("local/Storefront");
    expect(normalizeRepoInput("local", "other/storefront")).toBeNull();
    expect(normalizeRepoInput("local", "")).toBeNull();
    expect(normalizeRepoInput("local", "a/b/c")).toBeNull();
  });
});
