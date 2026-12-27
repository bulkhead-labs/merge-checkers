import { describe, expect, it } from "vitest";
import type { PolicyDocument } from "../api/client";
import {
  STARTER_WAIT_24H,
  STARTER_WAIT_NONE,
  buildStarterPolicy,
  matchStarterChange,
  normalizeRepoInput,
  starterSummaryLines,
} from "./setup";

function basePolicy(): PolicyDocument {
  return {
    checks: [
      {
        id: "ci-workflow-edits",
        mode: "required",
        weight: 1,
        class_weights: null,
        kind: "rule",
        rule: { type: "protected_paths", classes: ["privileged"] },
      },
    ],
    thresholds: {
      ordinary: { hold: 1, pass: 2 },
      sensitive: { hold: 1, pass: 2 },
      privileged: { hold: 1, pass: 3 },
    },
    release: {
      required: 1,
      approvers: ["per_" + "a".repeat(32)],
      allow_initiators: false,
      allow_synced_passkeys: true,
      aaguids: null,
    },
    class_paths: { privileged: [".github/workflows"] },
    repos: [],
    governance: {
      admins: ["per_" + "a".repeat(32)],
      admin_quorum: 1,
    },
  };
}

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

  it("matches only an exact rebuild of the starter change", () => {
    const base = basePolicy();
    const choices = { repo: "acme/storefront", wait: STARTER_WAIT_24H, ownPRs: true } as const;
    const proposed = buildStarterPolicy(base, choices);
    expect(matchStarterChange(base, proposed)).toEqual(choices);

    const extraField = buildStarterPolicy(base, { ...choices, wait: STARTER_WAIT_NONE });
    extraField.release.required = 2;
    expect(matchStarterChange(base, extraField)).toBeNull();

    const extraCheck = buildStarterPolicy(base, choices);
    extraCheck.checks[0] = { ...extraCheck.checks[0]!, weight: 2 };
    expect(matchStarterChange(base, extraCheck)).toBeNull();

    const missingDelay = buildStarterPolicy(base, choices);
    delete missingDelay.governance!.enrollment_delay_seconds;
    expect(matchStarterChange(base, missingDelay)).toBeNull();

    const otherDelay = buildStarterPolicy(base, choices);
    otherDelay.governance!.enrollment_delay_seconds = 3600;
    expect(matchStarterChange(base, otherDelay)).toBeNull();

    const noRepo = JSON.parse(JSON.stringify(base)) as PolicyDocument;
    noRepo.governance = { ...(noRepo.governance ?? {}), enrollment_delay_seconds: 0 };
    expect(matchStarterChange(base, noRepo)).toBeNull();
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
