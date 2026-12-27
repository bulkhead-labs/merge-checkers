import { describe, expect, it } from "vitest";
import type { PolicyDocument } from "../api/client";
import {
  STARTER_WAIT_24H,
  STARTER_WAIT_NONE,
  buildStarterPolicy,
  isStarterBasePolicy,
  matchStarterChange,
  normalizeRepoInput,
  starterSummaryLines,
} from "./setup";

const PERSON_A = "per_" + "a".repeat(32);
const PERSON_B = "per_" + "b".repeat(32);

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
      approvers: [PERSON_A],
      allow_initiators: false,
      allow_synced_passkeys: true,
      aaguids: null,
    },
    class_paths: { privileged: [".github/workflows"] },
    repos: [],
    governance: {
      admins: [PERSON_A],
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

    // The legacy ci-workflow-edits check without a rule is a real starter rule.
    const legacy = basePolicy();
    legacy.checks = [{ id: "ci-workflow-edits", mode: "required", weight: 1, class_weights: null }];
    expect(matchStarterChange(legacy, buildStarterPolicy(legacy, choices), PERSON_A)).toEqual(
      choices,
    );
  });

  it("never matches a base that is not the starter policy or a different reader", () => {
    const choices = { repo: "acme/storefront", wait: STARTER_WAIT_NONE, ownPRs: false } as const;
    const build = (base: PolicyDocument) => buildStarterPolicy(base, choices);

    const cases: Array<{ name: string; mutate: (base: PolicyDocument) => void; reader?: string }> = [
      {
        name: "required is 2",
        mutate: (base) => {
          base.release.required = 2;
          base.release.approvers = [PERSON_A, PERSON_B];
        },
      },
      {
        name: "the reader is not the approver",
        mutate: () => undefined,
        reader: PERSON_B,
      },
      {
        name: "the base already lists a repo",
        mutate: (base) => {
          base.repos = ["acme/existing"];
        },
      },
      {
        name: "no workflow check",
        mutate: (base) => {
          base.checks = [
            {
              id: "review",
              mode: "required",
              weight: 1,
              class_weights: null,
              kind: "rule",
              rule: { type: "protected_paths", classes: ["sensitive"] },
            },
          ];
          base.class_paths = { sensitive: ["docs"] };
        },
      },
      {
        name: "workflow check is advisory",
        mutate: (base) => {
          base.checks[0] = { ...base.checks[0]!, mode: "advisory" };
        },
      },
      {
        name: "workflow paths are not in the rule's classes",
        mutate: (base) => {
          base.checks[0] = {
            ...base.checks[0]!,
            rule: { type: "protected_paths", classes: ["sensitive"] },
          };
          base.class_paths = { sensitive: ["docs"], privileged: [".github/workflows"] };
        },
      },
      {
        name: "synced keys are refused",
        mutate: (base) => {
          base.release.allow_synced_passkeys = false;
        },
      },
      {
        name: "release has an AAGUID allowlist",
        mutate: (base) => {
          base.release.aaguids = ["01020304050607080102030405060708"];
        },
      },
      {
        name: "another admin can be required",
        mutate: (base) => {
          base.governance = {
            ...(base.governance ?? {}),
            admins: [PERSON_A, PERSON_B],
            admin_quorum: 2,
          };
        },
      },
      {
        name: "governance changes wait",
        mutate: (base) => {
          base.governance = { ...(base.governance ?? {}), change_delay_seconds: 3600 };
        },
      },
      {
        name: "adding someone takes two rounds",
        mutate: (base) => {
          base.governance = { ...(base.governance ?? {}), person_add_rounds: 2 };
        },
      },
      {
        name: "governance admins are omitted",
        mutate: (base) => {
          base.governance = { admin_quorum: 1 };
        },
      },
    ];
    for (const tc of cases) {
      const base = basePolicy();
      tc.mutate(base);
      const reader = tc.reader ?? PERSON_A;
      expect(matchStarterChange(base, build(base), reader), tc.name).toBeNull();
      expect(isStarterBasePolicy(base, reader), tc.name).toBe(false);
    }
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
