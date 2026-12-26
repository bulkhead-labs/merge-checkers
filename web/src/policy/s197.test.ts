import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { PolicyDocument } from "../api/client";
import { policyToForm, validatePolicyForm, withCheck } from "./form";
import { validateNewPolicyDocument } from "./validate";

const PERSON_A = "per_" + "a".repeat(32);

interface SharedRuleCase {
  name: string;
  id: string;
  rule: { type: string; classes: string[] } | null;
  class_paths: Record<string, string[]>;
  valid: boolean;
}

function loadSharedRuleCases(): SharedRuleCase[] {
  const raw = readFileSync(
    new URL("../../../internal/checks/testdata/rule_validation_cases.json", import.meta.url),
    "utf8",
  );
  const table = JSON.parse(raw) as { v: number; cases: SharedRuleCase[] };
  expect(table.v).toBe(1);
  expect(table.cases.length).toBeGreaterThanOrEqual(10);
  return table.cases;
}

function policyFromCase(tc: SharedRuleCase): PolicyDocument {
  const check = {
    id: tc.id,
    mode: "required" as const,
    weight: 1,
    class_weights: null,
  } as PolicyDocument["checks"][number];
  if (tc.rule) {
    check.rule = {
      type: tc.rule.type as "protected_paths",
      classes: tc.rule.classes as Array<"sensitive" | "privileged">,
    };
  }
  return {
    checks: [check],
    thresholds: {
      ordinary: { hold: 1, pass: 1 },
      sensitive: { hold: 1, pass: 1 },
      privileged: { hold: 1, pass: 1 },
    },
    release: {
      required: 1,
      approvers: [PERSON_A],
      allow_initiators: false,
      allow_synced_passkeys: false,
      aaguids: null,
    },
    class_paths: tc.class_paths,
  };
}

describe("S-197-4 rule validation parity and editor preservation", () => {
  it("client and server agree on the shared rule validation table", () => {
    for (const tc of loadSharedRuleCases()) {
      const issues = validateNewPolicyDocument(policyFromCase(tc));
      if (tc.valid) {
        expect(issues, tc.name).toEqual([]);
      } else {
        expect(issues.length, tc.name).toBeGreaterThan(0);
      }
    }
  });

  it("rejects rule on an LLM check and class paths the matcher refuses", () => {
    const policy = policyFromCase({
      name: "valid",
      id: "deploy-paths",
      rule: { type: "protected_paths", classes: ["privileged"] },
      class_paths: { privileged: ["deploy"] },
      valid: true,
    });
    policy.checks.push({
      id: "first-check",
      mode: "required",
      weight: 1,
      class_weights: null,
      kind: "llm",
      rule: { type: "protected_paths", classes: ["privileged"] },
      llm: {
        prompt: "x",
        model: "m",
        max_input_bytes: 1,
        max_output_tokens: 1,
        max_cost_micros: 1,
        timeout_seconds: 1,
        rate_limit: { runs: 1, window_seconds: 1 },
        spend_cap: { micros: 1, window_seconds: 1 },
      },
    });
    const issues = validateNewPolicyDocument(policy);
    expect(issues.some((issue) => issue.path === "checks[1].rule")).toBe(true);
    expect(issues.some((issue) => issue.message.includes("must not have rule config"))).toBe(true);
  });

  it("keeps rule on unrelated editor edits and round-trips it", () => {
    const policy = policyFromCase({
      name: "valid",
      id: "deploy-paths",
      rule: { type: "protected_paths", classes: ["privileged"] },
      class_paths: { privileged: ["deploy"], sensitive: ["auth"] },
      valid: true,
    });
    const form = policyToForm(policy);
    expect(form.checks[0]!.rule).toEqual({
      type: "protected_paths",
      classes: { sensitive: false, privileged: true },
    });
    const roundTrip = validatePolicyForm(form);
    expect(roundTrip.issues).toEqual([]);
    expect(roundTrip.policy).toEqual(policy);

    const edited = validatePolicyForm(
      withCheck(
        {
          ...form,
          class_paths: { sensitive: "auth\npayments", privileged: "deploy" },
          repos: "acme/app",
        },
        0,
        { weight: "3", id: "deploy-paths-v2" },
      ),
    );
    expect(edited.issues).toEqual([]);
    expect(edited.policy!.checks[0]!.id).toBe("deploy-paths-v2");
    expect(edited.policy!.checks[0]!.weight).toBe(3);
    expect(edited.policy!.checks[0]!.rule).toEqual({
      type: "protected_paths",
      classes: ["privileged"],
    });
    expect(edited.policy!.class_paths).toEqual({ sensitive: ["auth", "payments"], privileged: ["deploy"] });
  });
});
