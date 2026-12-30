import { describe, expect, it } from "vitest";
import type { PolicyCheck, PolicyDocument, PolicyModelEndpoint } from "../api/client";
import { firstInstallPolicy } from "./setup";
import {
  POLICY_SUMMARY_WARNING,
  policySummary,
  type PolicyClassName,
  type PolicySummaryResult,
  type SummarySegment,
} from "./summary";

const PERSON_ALICE = "per_" + "1".repeat(32);
const PERSON_BOB = "per_" + "2".repeat(32);
const PERSON_CAROL = "per_" + "3".repeat(32);

function segmentText(segment: SummarySegment): string {
  if ("code" in segment) {
    return segment.code;
  }
  if ("link" in segment) {
    return segment.link.label;
  }
  return segment.text;
}

function lineTexts(result: PolicySummaryResult): string[] {
  if (result.kind !== "lines") {
    throw new Error(`expected lines, got warning ${result.message}`);
  }
  return result.lines.map((line) => line.segments.map(segmentText).join(""));
}

function lines(result: PolicySummaryResult) {
  if (result.kind !== "lines") {
    throw new Error(`expected lines, got warning ${result.message}`);
  }
  return result.lines;
}

function endpoint(): PolicyModelEndpoint {
  return {
    provider: "anthropic",
    model: "claude-example",
    base_url: "https://api.example.com/v1",
    key_name: "worker_key",
    price: { input_micros_per_mtok: 3, output_micros_per_mtok: 15 },
    limits: { context_tokens: 200000, max_output_tokens: 8192 },
    capability: {
      v: 1,
      structured_output_tier: 2,
      reasoning_output: { think_tags: true, reasoning_content: false },
      refusals: "error",
    },
  };
}

function aiCheck(overrides: Partial<PolicyCheck> = {}): PolicyCheck {
  return {
    id: "ai-review",
    mode: "required",
    weight: 1,
    class_weights: null,
    kind: "llm",
    llm: {
      prompt: "Review this diff.",
      model: "m1",
      max_input_bytes: 4096,
      max_output_tokens: 512,
      max_cost_micros: 5000,
      timeout_seconds: 30,
      rate_limit: { runs: 2, window_seconds: 60 },
      spend_cap: { micros: 100000, window_seconds: 3600 },
      fallback: true,
    },
    ...overrides,
  };
}

function basePolicy(overrides: Partial<PolicyDocument> = {}): PolicyDocument {
  return {
    checks: [{ id: "ci-workflow-edits", mode: "required", weight: 1, class_weights: null }],
    thresholds: {
      ordinary: { hold: 1, pass: 1 },
      sensitive: { hold: 1, pass: 1 },
      privileged: { hold: 1, pass: 1 },
    },
    release: {
      required: 1,
      approvers: [PERSON_ALICE],
      allow_initiators: false,
      allow_synced_passkeys: false,
      aaguids: null,
    },
    class_paths: { privileged: [".github/workflows"] },
    repos: ["acme/app"],
    models: { m1: endpoint() },
    ...overrides,
  };
}

type DecideOutcome = "held" | "approved" | "needs-person";

function weightFor(check: PolicyCheck, cls: PolicyClassName): number {
  return check.class_weights?.[cls] ?? check.weight;
}

/**
 * A small mirror of internal/engine/decide.go: complete verdicts, the given
 * check objects (deny) and every other check passes. Advisory denials never
 * count toward the hold weight.
 */
function decideOnlyObjecting(
  policy: PolicyDocument,
  cls: PolicyClassName,
  checkId: string,
): DecideOutcome {
  const thresholds = policy.thresholds[cls]!;
  let denyWeight = 0;
  let passWeight = 0;
  for (const check of policy.checks) {
    if (check.mode === "advisory") {
      continue;
    }
    const weight = weightFor(check, cls);
    if (check.id === checkId) {
      denyWeight += weight;
    } else {
      passWeight += weight;
    }
  }
  if (denyWeight >= thresholds.hold) {
    return "held";
  }
  if (passWeight >= thresholds.pass) {
    return "approved";
  }
  return "needs-person";
}

function protectedRuleCheck(
  id: string,
  classes: ("sensitive" | "privileged")[],
  overrides: Partial<PolicyCheck> = {},
): PolicyCheck {
  return {
    id,
    mode: "required",
    weight: 1,
    class_weights: null,
    rule: { type: "protected_paths", classes },
    ...overrides,
  };
}

describe("S-261-1 starter policy summary", () => {
  it("gives the exact sentences for the starter policy", () => {
    const policy: PolicyDocument = {
      ...firstInstallPolicy(PERSON_ALICE),
      repos: ["acme/storefront"],
    };
    const result = policySummary(policy, { [PERSON_ALICE]: "alice" });
    expect(result.kind).toBe("lines");
    expect(lineTexts(result)).toEqual([
      "Workflow edits are held.",
      "Releasing a pull request takes 1 person.",
      "1 person is on the release list: alice.",
      "Each of them needs a working key. People shows who can release now.",
      "Nobody can release a pull request they opened, have commits in or approved on GitHub.",
      "With only one person on the list, nobody can release a pull request that person opened, has commits in or approved.",
      "When every check passes, no release is needed, unless someone denied the pull request. If a check can't finish, the pull request is held.",
      "These rules apply to acme/storefront.",
      "This is what the gate decides. Status shows whether GitHub enforces it.",
    ]);
    const peopleLine = lines(result)[3]!;
    expect(peopleLine.segments).toContainEqual({ link: { to: "/people", label: "People" } });
    const repoLine = lines(result)[7]!;
    expect(repoLine.segments).toContainEqual({ code: "acme/storefront" });
    const postureLine = lines(result)[8]!;
    expect(postureLine.segments).toContainEqual({ link: { to: "/posture", label: "Status" } });
  });
});

describe("S-261-2 check lines match decide.go", () => {
  it("writes held for a rule that holds alone, and decide holds it", () => {
    for (const classes of [["privileged"], ["privileged", "sensitive"]] as const) {
      const policy = basePolicy({
        checks: [protectedRuleCheck("paths", [...classes], { weight: 2 })],
        thresholds: {
          ordinary: { hold: 2, pass: 2 },
          sensitive: { hold: 2, pass: 2 },
          privileged: { hold: 2, pass: 2 },
        },
      });
      const texts = lineTexts(policySummary(policy, null));
      expect(texts[0]).toContain("are held.");
      expect(decideOnlyObjecting(policy, "privileged", "paths")).toBe("held");
      if ((classes as readonly string[]).includes("sensitive")) {
        expect(decideOnlyObjecting(policy, "sensitive", "paths")).toBe("held");
      }
    }
  });

  it("writes needs a person only when an objection never lets the PR pass", () => {
    // A weight below hold that still blocks pass: pass is the whole weight.
    const policy = basePolicy({
      checks: [
        protectedRuleCheck("paths", ["privileged"]),
        {
          id: "other",
          mode: "required",
          weight: 1,
          class_weights: null,
          rule: { type: "protected_paths", classes: ["privileged"] },
        },
      ],
      thresholds: {
        ordinary: { hold: 2, pass: 2 },
        sensitive: { hold: 2, pass: 2 },
        privileged: { hold: 2, pass: 2 },
      },
    });
    const texts = lineTexts(policySummary(policy, null));
    expect(texts[0]).toContain("need a person to release them.");
    expect(decideOnlyObjecting(policy, "privileged", "paths")).toBe("needs-person");
    expect(decideOnlyObjecting(policy, "privileged", "paths")).not.toBe("approved");
  });

  it("writes counts when the other checks can still pass the PR", () => {
    const policy = basePolicy({
      checks: [
        protectedRuleCheck("paths", ["privileged"]),
        {
          id: "other",
          mode: "required",
          weight: 1,
          class_weights: null,
          rule: { type: "protected_paths", classes: ["privileged"] },
        },
      ],
      thresholds: {
        ordinary: { hold: 2, pass: 1 },
        sensitive: { hold: 2, pass: 1 },
        privileged: { hold: 2, pass: 1 },
      },
    });
    const texts = lineTexts(policySummary(policy, null));
    expect(texts[0]).toBe(
      "Workflow edits count toward a hold. The weights and thresholds below decide if that is enough.",
    );
    expect(decideOnlyObjecting(policy, "privileged", "paths")).toBe("approved");
  });

  it("uses a class weight that changes the result in one class", () => {
    const other: PolicyCheck = {
      id: "other",
      mode: "required",
      weight: 1,
      class_weights: null,
      rule: { type: "protected_paths", classes: ["privileged"] },
    };
    const weighted = basePolicy({
      checks: [
        protectedRuleCheck("paths", ["privileged"], { class_weights: { privileged: 2 } }),
        other,
      ],
      thresholds: {
        ordinary: { hold: 1, pass: 1 },
        sensitive: { hold: 1, pass: 1 },
        privileged: { hold: 2, pass: 2 },
      },
    });
    expect(lineTexts(policySummary(weighted, null))[0]).toBe("Workflow edits are held.");
    expect(decideOnlyObjecting(weighted, "privileged", "paths")).toBe("held");

    // Without the class weight the same check only counts toward a hold.
    const unweighted = basePolicy({
      checks: [protectedRuleCheck("paths", ["privileged"]), other],
      thresholds: {
        ordinary: { hold: 2, pass: 1 },
        sensitive: { hold: 2, pass: 1 },
        privileged: { hold: 2, pass: 1 },
      },
    });
    expect(lineTexts(policySummary(unweighted, null))[0]).toContain("count toward a hold.");
    expect(decideOnlyObjecting(unweighted, "privileged", "paths")).toBe("approved");
  });

  it("treats [privileged] and [privileged, sensitive] differently", () => {
    const make = (classes: ("sensitive" | "privileged")[]) =>
      basePolicy({
        checks: [
          protectedRuleCheck("paths", classes),
          {
            id: "other",
            mode: "required",
            weight: 1,
            class_weights: null,
            rule: { type: "protected_paths", classes: ["privileged"] },
          },
        ],
        thresholds: {
          ordinary: { hold: 2, pass: 2 },
          sensitive: { hold: 2, pass: 1 },
          privileged: { hold: 2, pass: 2 },
        },
        class_paths: { privileged: [".github/workflows"], sensitive: ["payments/x"] },
      });

    const privilegedOnly = make(["privileged"]);
    const both = make(["privileged", "sensitive"]);

    expect(lineTexts(policySummary(privilegedOnly, null))[0]).toBe(
      "Workflow edits need a person to release them.",
    );
    expect(decideOnlyObjecting(privilegedOnly, "privileged", "paths")).toBe("needs-person");

    expect(lineTexts(policySummary(both, null))[0]).toBe(
      "Changes to .github/workflows and payments/x protected paths count toward a hold. The weights and thresholds below decide if that is enough.",
    );
    // In the sensitive class the other check can still pass the PR.
    expect(decideOnlyObjecting(both, "sensitive", "paths")).toBe("approved");
    expect(decideOnlyObjecting(both, "privileged", "paths")).toBe("needs-person");
  });

  it("names three paths and counts the rest, and shows Workflow edits for exactly .github/workflows", () => {
    const many = basePolicy({
      checks: [protectedRuleCheck("paths", ["privileged"], { weight: 2 })],
      thresholds: {
        ordinary: { hold: 2, pass: 2 },
        sensitive: { hold: 2, pass: 2 },
        privileged: { hold: 2, pass: 2 },
      },
      class_paths: {
        privileged: ["a/one", "b/two", "c/three", "d/four", "e/five"],
      },
    });
    expect(lineTexts(policySummary(many, null))[0]).toBe(
      "Changes to a/one, b/two, c/three and 2 more protected paths are held.",
    );
    const workflows = basePolicy({
      checks: [protectedRuleCheck("paths", ["privileged"], { weight: 2 })],
      thresholds: {
        ordinary: { hold: 2, pass: 2 },
        sensitive: { hold: 2, pass: 2 },
        privileged: { hold: 2, pass: 2 },
      },
      class_paths: { privileged: [".github/workflows"] },
    });
    expect(lineTexts(policySummary(workflows, null))[0]).toBe("Workflow edits are held.");
  });

  it("uses all three classes for the legacy ci-workflow-edits check and for AI checks", () => {
    const legacy = basePolicy({
      checks: [{ id: "ci-workflow-edits", mode: "required", weight: 1, class_weights: null }],
      thresholds: {
        ordinary: { hold: 1, pass: 1 },
        sensitive: { hold: 1, pass: 1 },
        privileged: { hold: 1, pass: 1 },
      },
      class_paths: { privileged: ["other/x"] },
    });
    // With class_paths not mapping workflows, a workflow PR can be ordinary.
    expect(lineTexts(policySummary(legacy, null))[0]).toBe("Workflow edits are held.");
    for (const cls of ["ordinary", "sensitive", "privileged"] as const) {
      expect(decideOnlyObjecting(legacy, cls, "ci-workflow-edits")).toBe("held");
    }

    const aiPolicy = basePolicy({
      checks: [aiCheck({ id: "ai-check", weight: 2 })],
      thresholds: {
        ordinary: { hold: 2, pass: 2 },
        sensitive: { hold: 2, pass: 2 },
        privileged: { hold: 2, pass: 2 },
      },
    });
    expect(lineTexts(policySummary(aiPolicy, null))[0]).toBe(
      "A pull request is held if AI check ai-check objects. It sends code from the pull request to api.example.com (model claude-example).",
    );
    for (const cls of ["ordinary", "sensitive", "privileged"] as const) {
      expect(decideOnlyObjecting(aiPolicy, cls, "ai-check")).toBe("held");
    }
  });

  it("writes needs a person and counts for AI checks and matches decide", () => {
    const needsPerson = basePolicy({
      checks: [
        aiCheck({ id: "ai-check" }),
        {
          id: "other",
          mode: "required",
          weight: 1,
          class_weights: null,
          rule: { type: "protected_paths", classes: ["privileged"] },
        },
      ],
      thresholds: {
        ordinary: { hold: 2, pass: 2 },
        sensitive: { hold: 2, pass: 2 },
        privileged: { hold: 2, pass: 2 },
      },
    });
    expect(lineTexts(policySummary(needsPerson, null))[1]).toContain(
      "A pull request needs a person to release it if AI check ai-check objects.",
    );
    expect(decideOnlyObjecting(needsPerson, "ordinary", "ai-check")).toBe("needs-person");
    expect(decideOnlyObjecting(needsPerson, "privileged", "ai-check")).toBe("needs-person");

    const counts = basePolicy({
      checks: [
        aiCheck({ id: "ai-check" }),
        {
          id: "other",
          mode: "required",
          weight: 1,
          class_weights: null,
          rule: { type: "protected_paths", classes: ["privileged"] },
        },
      ],
      thresholds: {
        ordinary: { hold: 2, pass: 1 },
        sensitive: { hold: 2, pass: 1 },
        privileged: { hold: 2, pass: 1 },
      },
    });
    expect(lineTexts(policySummary(counts, null))[1]).toBe(
      "An objection from AI check ai-check counts toward a hold. The weights and thresholds below decide if that is enough. It sends code from the pull request to api.example.com (model claude-example).",
    );
    expect(decideOnlyObjecting(counts, "ordinary", "ai-check")).toBe("approved");
  });

  it("describes advisory checks without holding the PR and matches decide", () => {
    const ruleAdvisory = basePolicy({
      checks: [
        protectedRuleCheck("paths", ["privileged"], { id: "advisory-paths", mode: "advisory" }),
        {
          id: "other",
          mode: "required",
          weight: 1,
          class_weights: null,
          rule: { type: "protected_paths", classes: ["privileged"] },
        },
      ],
      thresholds: {
        ordinary: { hold: 1, pass: 1 },
        sensitive: { hold: 1, pass: 1 },
        privileged: { hold: 1, pass: 1 },
      },
    });
    expect(lineTexts(policySummary(ruleAdvisory, null))[1]).toBe(
      "Workflow edits are reported by advisory-paths, which is advisory: what it finds doesn't hold a pull request.",
    );
    expect(decideOnlyObjecting(ruleAdvisory, "privileged", "advisory-paths")).toBe("approved");

    const aiAdvisory = basePolicy({
      checks: [
        aiCheck({ id: "advisory-ai", mode: "advisory" }),
        {
          id: "other",
          mode: "required",
          weight: 1,
          class_weights: null,
          rule: { type: "protected_paths", classes: ["privileged"] },
        },
      ],
      thresholds: {
        ordinary: { hold: 1, pass: 1 },
        sensitive: { hold: 1, pass: 1 },
        privileged: { hold: 1, pass: 1 },
      },
    });
    expect(lineTexts(policySummary(aiAdvisory, null))[1]).toBe(
      "AI check advisory-ai is advisory: its objections are reported but don't hold a pull request. It sends code from the pull request to api.example.com (model claude-example).",
    );
    expect(decideOnlyObjecting(aiAdvisory, "ordinary", "advisory-ai")).toBe("approved");
  });

  it("orders required rules, required AI checks, then advisory, and shows six then the rest", () => {
    const checks: PolicyCheck[] = [
      protectedRuleCheck("advisory-one", ["privileged"], { mode: "advisory" }),
      aiCheck({ id: "ai-one" }),
      protectedRuleCheck("rule-two", ["privileged"]),
      protectedRuleCheck("rule-one", ["privileged"]),
      aiCheck({ id: "ai-two" }),
      protectedRuleCheck("advisory-two", ["privileged"], { mode: "advisory" }),
      protectedRuleCheck("rule-three", ["privileged"]),
      aiCheck({ id: "ai-three" }),
      protectedRuleCheck("rule-four", ["privileged"]),
    ];
    const policy = basePolicy({
      checks,
      thresholds: {
        ordinary: { hold: 1, pass: 7 },
        sensitive: { hold: 1, pass: 7 },
        privileged: { hold: 1, pass: 7 },
      },
    });
    const texts = lineTexts(policySummary(policy, null));
    expect(texts.slice(0, 7)).toEqual([
      "Workflow edits are held.",
      "Workflow edits are held.",
      "Workflow edits are held.",
      "Workflow edits are held.",
      "A pull request is held if AI check ai-one objects. It sends code from the pull request to api.example.com (model claude-example).",
      "A pull request is held if AI check ai-two objects. It sends code from the pull request to api.example.com (model claude-example).",
      "3 more checks are listed under Checks.",
    ]);
    expect(texts.some((line) => line.includes("ai-three"))).toBe(false);
    // Advisory checks come after every required check, outside the six shown.
    expect(texts.some((line) => line.includes("advisory-one"))).toBe(false);
    expect(texts.some((line) => line.includes("advisory-two"))).toBe(false);
  });

  it("uses singular wording for one path, one more path and one more check", () => {
    const one = basePolicy({
      checks: [protectedRuleCheck("paths", ["privileged"], { weight: 2 })],
      thresholds: {
        ordinary: { hold: 2, pass: 2 },
        sensitive: { hold: 2, pass: 2 },
        privileged: { hold: 2, pass: 2 },
      },
      class_paths: { privileged: ["deploy"] },
    });
    const oneResult = lines(policySummary(one, null));
    expect(lineTexts(policySummary(one, null))[0]).toBe(
      "Changes to the protected path deploy are held.",
    );
    expect(oneResult[0]!.segments).toContainEqual({ code: "deploy" });

    const four = basePolicy({
      checks: [protectedRuleCheck("paths", ["privileged"], { weight: 2 })],
      thresholds: {
        ordinary: { hold: 2, pass: 2 },
        sensitive: { hold: 2, pass: 2 },
        privileged: { hold: 2, pass: 2 },
      },
      class_paths: { privileged: ["a/one", "b/two", "c/three", "d/four"] },
    });
    expect(lineTexts(policySummary(four, null))[0]).toBe(
      "Changes to a/one, b/two, c/three and 1 more protected path are held.",
    );

    const seven = basePolicy({
      checks: [
        protectedRuleCheck("one", ["privileged"]),
        protectedRuleCheck("two", ["privileged"]),
        protectedRuleCheck("three", ["privileged"]),
        protectedRuleCheck("four", ["privileged"]),
        protectedRuleCheck("five", ["privileged"]),
        protectedRuleCheck("six", ["privileged"]),
        protectedRuleCheck("seven", ["privileged"]),
      ],
      thresholds: {
        ordinary: { hold: 1, pass: 1 },
        sensitive: { hold: 1, pass: 1 },
        privileged: { hold: 1, pass: 1 },
      },
    });
    expect(lineTexts(policySummary(seven, null))[6]).toBe(
      "1 more check is listed under Checks.",
    );
  });
});

describe("S-261-3 release lines", () => {
  it("writes singular and plural required counts", () => {
    const one = basePolicy();
    expect(lineTexts(policySummary(one, null))).toContain(
      "Releasing a pull request takes 1 person.",
    );
    const two = basePolicy({
      release: {
        ...basePolicy().release,
        required: 2,
        approvers: [PERSON_ALICE, PERSON_BOB],
      },
    });
    expect(lineTexts(policySummary(two, null))).toContain(
      "Releasing a pull request takes 2 different people.",
    );
  });

  it("writes the list with names loaded, without names, and with unknown ids", () => {
    const three = basePolicy({
      release: {
        ...basePolicy().release,
        required: 1,
        approvers: [PERSON_ALICE, PERSON_BOB, PERSON_CAROL],
      },
    });
    expect(
      lineTexts(policySummary(three, { [PERSON_ALICE]: "alice", [PERSON_BOB]: "bob", [PERSON_CAROL]: "carol" })),
    ).toContain("3 people are on the release list: alice, bob and carol.");
    expect(lineTexts(policySummary(three, null))).toContain(
      "3 people are on the release list.",
    );
    const unknown = basePolicy();
    const unknownText = lineTexts(policySummary(unknown, {}));
    expect(unknownText.some((line) => line.startsWith("1 person is on the release list: Unknown person ("))).toBe(true);
    expect(unknownText.some((line) => line.includes(PERSON_ALICE.slice(0, 8)))).toBe(true);

    const sixPeople = Array.from({ length: 6 }, (_, index) => "per_" + String(index + 1).repeat(32));
    const names = Object.fromEntries(
      ["alice", "bob", "carol", "dave", "erin", "frank"].map((name, index) => [sixPeople[index]!, name]),
    );
    const many = basePolicy({
      release: { ...basePolicy().release, required: 1, approvers: sixPeople },
    });
    expect(lineTexts(policySummary(many, names))).toContain(
      "6 people are on the release list: alice, bob, carol, dave, erin and 1 more.",
    );
  });

  it("writes the initiator rule and the nobody-can-release cases", () => {
    const owned = basePolicy({
      release: { ...basePolicy().release, required: 1, allow_initiators: true },
    });
    const ownedTexts = lineTexts(policySummary(owned, null));
    expect(ownedTexts).toContain("People on the list can release their own pull requests.");
    expect(ownedTexts.some((line) => line.includes("Nobody can release"))).toBe(false);

    const closed = basePolicy({
      release: { ...basePolicy().release, required: 1, allow_initiators: false },
    });
    const closedTexts = lineTexts(policySummary(closed, null));
    expect(closedTexts).toContain(
      "Nobody can release a pull request they opened, have commits in or approved on GitHub.",
    );
    expect(closedTexts).toContain(
      "With only one person on the list, nobody can release a pull request that person opened, has commits in or approved.",
    );

    const twoAll = basePolicy({
      release: {
        ...basePolicy().release,
        required: 2,
        approvers: [PERSON_ALICE, PERSON_BOB],
        allow_initiators: false,
      },
    });
    const twoAllTexts = lineTexts(policySummary(twoAll, null));
    expect(twoAllTexts).toContain(
      "Everyone on the list has to sign, so nobody can release a pull request that any of them opened, has commits in or approved.",
    );
    expect(twoAllTexts.some((line) => line.includes("With only one person"))).toBe(false);

    // Required smaller than the list: no extra nobody-can-release line.
    const longer = basePolicy({
      release: {
        ...basePolicy().release,
        required: 1,
        approvers: [PERSON_ALICE, PERSON_BOB],
        allow_initiators: false,
      },
    });
    const longerTexts = lineTexts(policySummary(longer, null));
    expect(longerTexts.some((line) => line.includes("With only one person"))).toBe(false);
    expect(longerTexts.some((line) => line.includes("Everyone on the list"))).toBe(false);
  });
});

describe("S-261-4 repos lines", () => {
  it("warns first when no repos are connected", () => {
    const result = policySummary(basePolicy({ repos: [] }), null);
    const texts = lineTexts(result);
    expect(texts[0]).toBe(
      "No repos are connected, so these rules don't apply to any pull request. Open Setup",
    );
    expect(lines(result)[0]!.tone).toBe("warning");
    expect(lines(result)[0]!.segments).toContainEqual({ link: { to: "/setup", label: "Open Setup" } });
    expect(texts.some((line) => line.startsWith("These rules apply"))).toBe(false);
    expect(texts.some((line) => line.startsWith("The same rules apply"))).toBe(false);
  });

  it("names one repo and lists the first five of several", () => {
    expect(lineTexts(policySummary(basePolicy({ repos: ["acme/one"] }), null))).toContain(
      "These rules apply to acme/one.",
    );
    const several = basePolicy({
      repos: ["acme/a", "acme/b", "acme/c", "acme/d", "acme/e", "acme/f", "acme/g"],
    });
    const checkTexts = lineTexts(policySummary(several, null));
    expect(checkTexts).toContain(
      "The same rules apply to all 7 connected repos: acme/a, acme/b, acme/c, acme/d, acme/e and 2 more.",
    );
    const two = basePolicy({ repos: ["acme/a", "acme/b"] });
    expect(lineTexts(policySummary(two, null))).toContain(
      "The same rules apply to all 2 connected repos: acme/a and acme/b.",
    );
  });
});

describe("S-261-5 guard and unknown legacy rule", () => {
  function expectWarning(policy: unknown) {
    const result = policySummary(policy as PolicyDocument, null);
    expect(result).toEqual({ kind: "warning", message: POLICY_SUMMARY_WARNING });
  }

  it("shows only the warning for an invalid mode, kind, rule type, threshold, no checks or a throw", () => {
    const invalidMode = basePolicy();
    invalidMode.checks[0] = { ...invalidMode.checks[0]!, mode: "sometimes" as never };
    expectWarning(invalidMode);

    const invalidKind = basePolicy();
    invalidKind.checks[0] = { ...invalidKind.checks[0]!, kind: "magic" as never };
    expectWarning(invalidKind);

    const invalidRule = basePolicy();
    invalidRule.checks[0] = {
      ...invalidRule.checks[0]!,
      rule: { type: "something_else", classes: ["privileged"] } as never,
    };
    expectWarning(invalidRule);

    const missingThreshold = basePolicy();
    delete (missingThreshold.thresholds as Partial<PolicyDocument["thresholds"]>).ordinary;
    expectWarning(missingThreshold);

    expectWarning(basePolicy({ checks: [] }));
    expectWarning(null);
    expectWarning({ ...basePolicy(), checks: undefined });
  });

  it("gives an old rule check without a rule its own line", () => {
    const policy = basePolicy({
      checks: [{ id: "old-rule", mode: "required", weight: 1, class_weights: null }],
    });
    const result = policySummary(policy, null);
    expect(lineTexts(result)[0]).toBe(
      "This page doesn't know what rule check old-rule does. Its settings are below.",
    );
    expect(lineTexts(result)).toContain("Releasing a pull request takes 1 person.");
  });
});
