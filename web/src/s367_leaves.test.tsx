/**
 * S-367-2: no part of a rule change is left out without a word. ruleChanges.json has
 * every field of the rules changed, added and removed in turn, with the gate's real
 * records; internal/policydiff/s367_test.go writes it, and fails for a field it lacks.
 * What must be on the page is worked out here, without the page's own code.
 */
import { miniDocument, byTestId, visibleText } from "./testing/miniDom";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { describe, expect, it } from "vitest";
import type { PolicyDiffChange, PolicyDocument, Proposal } from "./api/client";
import { unlistedChanges } from "./lib/policyleaves";
import { ProposalScreen } from "./screens/Proposal";
import { SESSION } from "./testing/gate";
import ruleChanges from "./testing/ruleChanges.json";
import { TEST_IDS } from "./testids";

type Json = Record<string, unknown>;
interface RuleChange {
  name: string;
  set: Json;
  changes: PolicyDiffChange[];
}

const BASE = ruleChanges.base as Json;
const CASES = ruleChanges.cases as unknown as RuleChange[];

function changed(set: Json): Json {
  const next: Json = { ...BASE, ...set };
  for (const [key, value] of Object.entries(set)) {
    if (value === null) {
      delete next[key];
    }
  }
  return next;
}

function proposal(changes: PolicyDiffChange[]): Proposal {
  return {
    proposal_id: "prp_" + "a".repeat(32),
    action: {
      action: "policy.change",
      org: "acme",
      base_policy_hash: "b".repeat(64),
      policy_hash: "c".repeat(64),
      applies_at: 1800000000,
      nonce: "n".repeat(43),
      expires: 1900000000,
    },
    digest: "d".repeat(43),
    display: "signed text",
    base_policy_hash: "b".repeat(64),
    applies_at: "2027-01-15T08:00:00Z",
    expires_at: "2030-01-01T00:00:00Z",
    created_at: "2026-12-26T12:00:00Z",
    status: "pending",
    approvals: [],
    quorum: { required_people: 1, approved_people: 0, satisfied: false },
    approve_url: "",
    effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
    policy_diff: {
      base_policy_hash: "b".repeat(64),
      policy_hash: "c".repeat(64),
      changes,
      total_changes: changes.length,
      omitted: { loosening: 0, tightening: 0, neutral: 0 },
    },
  };
}

/** What a person can read under "What changes", with every closed section closed. */
async function shown(proposed: Json, changes: PolicyDiffChange[]): Promise<string> {
  const container = miniDocument.createElement("div");
  miniDocument.body.appendChild(container);
  const root = createRoot(container as unknown as Element);
  await act(async () =>
    root.render(
      <ProposalScreen
        view={{ kind: "loaded", proposal: proposal(changes) }}
        session={SESSION}
        policyState={{
          kind: "loaded",
          policy: {
            base_policy_hash: "b".repeat(64),
            policy_hash: "c".repeat(64),
            base: BASE as unknown as PolicyDocument,
            proposed: proposed as unknown as PolicyDocument,
          },
        }}
      />,
    ),
  );
  const text = visibleText(byTestId(container, TEST_IDS.proposalDiff)!);
  await act(async () => root.unmount());
  miniDocument.body.removeChild(container);
  return text;
}

/** Every single value of a document, under names that don't depend on its place in a list. */
function values(value: unknown, path: string[] = []): Map<string, { field: string; value: string }> {
  const found = new Map<string, { field: string; value: string }>();
  const entries: Array<[string, unknown]> = Array.isArray(value)
    ? value.map((item) => [typeof item === "object" ? String((item as Json).id) : String(item), item])
    : typeof value === "object" && value !== null
      ? Object.entries(value)
      : [];
  if (entries.length === 0) {
    found.set(path.join("/"), { field: path.filter((name) => !/\W/.test(name)).at(-1) ?? "", value: String(value ?? "") });
  }
  for (const [name, item] of entries) {
    for (const [key, one] of values(item, [...path, name])) {
      found.set(key, one);
    }
  }
  return found;
}

/** Values that differ and that the text doesn't have, each with the path it is at. */
function missing(proposed: Json, text: string): string[] {
  const [before, after] = [values(BASE), values(proposed)];
  return [...new Set([...before.keys(), ...after.keys()])]
    .filter((key) => before.get(key)?.value !== after.get(key)?.value)
    .filter((key) =>
      [before.get(key), after.get(key)].some((one) => one !== undefined && !text.includes(one.value)),
    );
}

describe("S-367-2 every part of a rule change is on the page", () => {
  it("has a change for every field, entry and list", () => {
    expect(CASES.length).toBeGreaterThan(100);
    expect(new Set(CASES.map(({ name }) => name)).size).toBe(CASES.length);
  });

  it("shows every value that differs, before and after, whatever the records leave out", async () => {
    const problems: string[] = [];
    for (const { name, set, changes } of CASES) {
      const proposed = changed(set);
      const text = await shown(proposed, changes);
      problems.push(...missing(proposed, text).map((key) => `${name}: doesn't show ${key}`));
      if (!name.startsWith("add ") && !name.startsWith("remove ") && !name.startsWith("reorder ")) {
        const field = name.split(" ")[1]!.split(".").filter((part) => !/^\d+$/.test(part)).at(-1)!;
        // A check with another id is one check removed and one added.
        if (field !== "id" && !text.includes(field)) {
          problems.push(`${name}: doesn't name ${field}`);
        }
      }
      if (name.startsWith("reorder ") && !text.includes("order")) {
        problems.push(`${name}: doesn't show the order`);
      }
    }
    expect(problems).toEqual([]);
  });

  it("needs its own list for some of them, so the test above can fail", () => {
    const alone = CASES.filter(({ set, changes }) =>
      unlistedChanges(BASE as never, changed(set) as never, changes).length > 0,
    ).map(({ name }) => name);
    // The gate's records leave these out of an added or removed service (#254).
    expect(alone).toContain("add models.added");
    expect(alone).toContain("remove models.spare");
    // It lists nothing twice that a record of its own already shows.
    expect(alone).not.toContain("change release.required");
    expect(alone).not.toContain("change checks.1.llm.max_cost_micros");
  });

  it("shows a field that no version of this page knows, alone and beside a known one", async () => {
    const future = { ...BASE, future: { switch: "NEVER-SEEN" } };
    expect(missing(future, await shown(future, []))).toEqual([]);
    const known = CASES.find(({ name }) => name === "change release.required")!;
    const both = { ...changed(known.set), future: { switch: "NEVER-SEEN" } };
    const text = await shown(both, known.changes);
    expect(missing(both, text)).toEqual([]);
    expect(text).toContain("future.switch");
    const model = { ...BASE, models: { ...(BASE.models as Json), main: { ...((BASE.models as Json).main as Json), region: "NEVER-SEEN" } } };
    expect(await shown(model, [])).toContain("models.main.region");
  });
});
