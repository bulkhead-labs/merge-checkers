import { describe, expect, it } from "vitest";
import type { PolicyView, PRSummary } from "../api/client";
import { plain } from "./decisionbox";
import { classifyRow } from "./prlist";
import {
  policyKinds,
  rowHasAIObjection,
  rowReason,
  rowTitle,
} from "./prwords";
import { prSummary } from "../testing/prSummary";

const PERSON = "per_" + "a".repeat(32);

function policy(overrides: Partial<PolicyView> = {}): PolicyView {
  return {
    policy_hash: "p".repeat(64),
    policy_seq: 1,
    policy: {
      checks: [
        { id: "first-check", mode: "required", weight: 1, class_weights: null, kind: "llm" },
        { id: "ci-workflow-edits", mode: "required", weight: 1, class_weights: null },
        { id: "extra-rule", mode: "required", weight: 1, class_weights: null },
        { id: "another", mode: "required", weight: 1, class_weights: null },
      ],
      thresholds: {
        ordinary: { hold: 1, pass: 2 },
        sensitive: { hold: 1, pass: 2 },
        privileged: { hold: 1, pass: 4 },
      },
      class_paths: {},
      repos: [],
      governance: { admins: [PERSON], admin_quorum: 1 },
      release: { required: 1, approvers: [PERSON], allow_initiators: true, allow_synced_passkeys: true, aaguids: null },
    },
    ...overrides,
  };
}

function item(overrides: Parameters<typeof prSummary>[0] = {}): PRSummary {
  return prSummary({
    number: 2,
    title: "Edit workflow",
    passes: false,
    decision: {
      policy_hash: "p".repeat(64),
      verdicts: [
        { check: "cu-workflow-edits", kind: "pass" },
        { check: "ci-workflow-edits", kind: "deny" },
        { check: "first-check", kind: "deny" },
      ],
    },
    ...overrides,
  });
}

const reason = (row: PRSummary, kinds = policyKinds(policy()), names: Record<string, string> | null = null) => plain(rowReason(row, kinds, names));

describe("S-258-1 list row words", () => {
  it("orders AI findings before rules when the policy hash matches", () => {
    const kinds = policyKinds(policy());
    const row = item();
    expect(reason(row, kinds)).toBe(
      "AI check `first-check` found a problem. Rule `ci-workflow-edits` found a problem.",
    );
    expect(rowHasAIObjection(row, kinds)).toBe(true);
  });

  it("uses plain Check when the policy hash differs, and Rule only on a match", () => {
    const kinds = policyKinds(policy());
    const row = item();
    const other = item({ decision: { ...row.decision, policy_hash: "q".repeat(64) } });
    expect(reason(other, kinds)).toBe(
      "Check `ci-workflow-edits` found a problem. Check `first-check` found a problem.",
    );
    expect(rowHasAIObjection(other, kinds)).toBe(false);
    expect(plain(rowReason(row, null))).toBe(
      "Check `ci-workflow-edits` found a problem. Check `first-check` found a problem.",
    );
    expect(rowHasAIObjection(row, null)).toBe(false);
  });

  it("words grey and error checks and caps the list at three with a count", () => {
    const kinds = policyKinds(policy());
    const four = item({
      decision: {
        ...item().decision,
        verdicts: [
          { check: "first-check", kind: "deny" },
          { check: "ci-workflow-edits", kind: "grey" },
          { check: "extra-rule", kind: "error" },
          { check: "another", kind: "deny" },
        ],
      },
    });
    expect(reason(four, kinds)).toBe(
      "AI check `first-check` found a problem. Rule `ci-workflow-edits` wasn't sure. Rule `extra-rule` couldn't finish. and 1 more.",
    );
  });

  it("explains passed, deciding, released and unknown rows", () => {
    const row = item();
    expect(
      reason(
        item({
          passes: true,
          decision: { ...row.decision, status: "approved", verdicts: [] },
        }),
      ),
    ).toBe("Passed.");
    expect(
      reason(item({ passes: true, decision: { ...row.decision, status: "approved", verdicts: [{ check: "a", kind: "pass" }] } })),
    ).toBe("Every check passed.");
    expect(
      reason(item({ passes: true, decision: { ...row.decision, status: "approved" } })),
    ).toBe("Passed, but not every check did. AI check `first-check` found a problem. Rule `ci-workflow-edits` found a problem.");
    expect(
      reason(
        item({
          passes: null,
          decision: { ...row.decision, status: "deciding", recorded_seq: null, verdicts: [] },
        }),
      ),
    ).toBe("Checks are still running.");
    expect(
      reason(
        item({ passes: true, decision: { ...row.decision, status: "held" }, released_by: [PERSON] }),
        policyKinds(policy()),
        {},
      ),
    ).toBe("Released by Unknown person (per_aaaa…).");
    expect(classifyRow(item({ passes: true, decision: { ...row.decision, status: "held" } })).badge).toBe("released");
  });

  it("places rows by the state table", () => {
    const held = item();
    expect(classifyRow(held)).toMatchObject({ part: "needs", badge: "held", incomplete: false });
    const released = item({ passes: true });
    expect(classifyRow(released)).toMatchObject({ part: "decided", badge: "released" });
    const deciding = item({
      passes: null,
      decision: { ...held.decision, status: "deciding", recorded_seq: null },
    });
    expect(classifyRow(deciding)).toMatchObject({ part: "waiting", badge: "checking" });
    const approved = item({
      passes: true,
      decision: { ...held.decision, status: "approved" },
    });
    expect(classifyRow(approved)).toMatchObject({ part: "decided", badge: "approved" });
    const outdated = item({ outdated_by: "rules" });
    expect(classifyRow(outdated)).toMatchObject({ part: "waiting", badge: "held" });
  });

  it("falls back to a plain title only for a null or empty title", () => {
    expect(rowTitle(item())).toBe("Edit workflow");
    expect(rowTitle(item({ title: null }))).toBe("Pull request #2");
    expect(rowTitle(item({ title: "" }))).toBe("Pull request #2");
    expect(rowTitle(item({ title: "   " }))).toBe("   ");
  });
});
