import { describe, expect, it } from "vitest";
import type { PRSummary, PolicyView } from "../api/client";
import {
  policyKinds,
  rowBadgeStatus,
  rowHasAIObjection,
  rowNeedsRelease,
  rowReason,
  rowTitle,
} from "./prwords";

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

function item(overrides: Partial<PRSummary> = {}): PRSummary {
  return {
    owner: "acme",
    repo: "app",
    number: 2,
    title: "Edit workflow",
    passes: false,
    decision: {
      deny_state: "none",
      decision_id: "d".repeat(64),
      head_sha: "1".repeat(40),
      base_sha: "2".repeat(40),
      base_ref: "main",
      policy_hash: "p".repeat(64),
      class: "privileged",
      status: "held",
      complete: true,
      valid: true,
      opened_seq: 1,
      recorded_seq: 2,
      verdicts: [
        { check: "cu-workflow-edits", kind: "pass" },
        { check: "ci-workflow-edits", kind: "deny" },
        { check: "first-check", kind: "deny" },
      ],
    },
    ...overrides,
  };
}

describe("S-258-1 list row words", () => {
  it("orders AI objections before rules when the policy hash matches", () => {
    const kinds = policyKinds(policy());
    const row = item();
    expect(rowReason(row, kinds)).toBe(
      "AI check `first-check` objected. Rule `ci-workflow-edits` objected.",
    );
    expect(rowHasAIObjection(row, kinds)).toBe(true);
  });

  it("uses plain Check when the policy hash differs, and Rule only on a match", () => {
    const kinds = policyKinds(policy());
    const row = item();
    const other = { ...row, decision: { ...row.decision, policy_hash: "q".repeat(64) } };
    expect(rowReason(other, kinds)).toBe(
      "Check `ci-workflow-edits` objected. Check `first-check` objected.",
    );
    expect(rowHasAIObjection(other, kinds)).toBe(false);
    expect(rowReason(row, null)).toBe(
      "Check `ci-workflow-edits` objected. Check `first-check` objected.",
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
    expect(rowReason(four, kinds)).toBe(
      "AI check `first-check` objected. Rule `ci-workflow-edits` wasn't sure. Rule `extra-rule` couldn't finish. and 1 more.",
    );
  });

  it("explains pending, approved, deciding and released rows without objection", () => {
    const row = item();
    expect(
      rowReason({
        ...row,
        decision: { ...row.decision, verdicts: [{ check: "first-check", kind: "pass" }] },
      }),
    ).toBe("Not enough checks approved it.");
    expect(
      rowReason({
        ...row,
        passes: true,
        decision: { ...row.decision, status: "approved", verdicts: [] },
      }),
    ).toBe("Passed its checks.");
    expect(
      rowReason({
        ...row,
        passes: null,
        decision: { ...row.decision, status: "deciding", recorded_seq: null, verdicts: [] },
      }),
    ).toBe("Checks are still running.");
    expect(rowReason({ ...row, passes: true, decision: { ...row.decision, status: "held" } })).toBe(
      "Released with a key.",
    );
  });

  it("marks releases: needs release, released badge, no release when approved or deciding", () => {
    const held = item();
    expect(rowNeedsRelease(held)).toBe(true);
    expect(rowBadgeStatus(held)).toBe("held");
    const released = item({ passes: true });
    expect(rowNeedsRelease(released)).toBe(false);
    expect(rowBadgeStatus(released)).toBe("released");
    const deciding = item({
      passes: null,
      decision: { ...held.decision, status: "deciding", recorded_seq: null },
    });
    expect(rowNeedsRelease(deciding)).toBe(false);
    expect(rowBadgeStatus(deciding)).toBe("deciding");
    const approved = item({
      passes: true,
      decision: { ...held.decision, status: "approved" },
    });
    expect(rowNeedsRelease(approved)).toBe(false);
    expect(rowBadgeStatus(approved)).toBe("approved");
  });

  it("falls back to a plain title only for a null or empty title", () => {
    expect(rowTitle(item())).toBe("Edit workflow");
    expect(rowTitle(item({ title: null }))).toBe("Pull request #2");
    expect(rowTitle(item({ title: "" }))).toBe("Pull request #2");
    expect(rowTitle(item({ title: "   " }))).toBe("   ");
  });
});
