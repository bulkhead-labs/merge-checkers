/**
 * S-364, first part: release signing moved into useReleaseSigning with no
 * visible change. s258_pages.test.tsx covers the refresh gate; these cover the
 * moved behaviour that no page test held before.
 */
import { byTestId, click } from "./testing/miniDom";
import { FakeGate } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ReleaseRequest } from "./api/client";
import { TEST_IDS } from "./testids";

const NOW = Date.UTC(2026, 11, 27);
const DECISION = "d".repeat(64);
const PATH = `/release-requests/rrq_${"a".repeat(32)}`;
const OPEN: ReleaseRequest = {
  release_request_id: PATH.split("/").pop()!,
  action: {
    action: "release",
    org: "acme",
    repo: "app",
    pr: 7,
    head: "1".repeat(40),
    base: "2".repeat(40),
    base_ref: "main",
    decision: DECISION,
    policy_hash: "b".repeat(64),
    nonce: "n".repeat(43),
    expires: NOW / 1000 + 600,
  },
  digest: "A".repeat(43),
  display: "signed text",
  approve_url: PATH,
  created_at: "2026-12-26T12:00:00Z",
  expires_at: new Date(NOW + 600_000).toISOString(),
  status: "open",
  approvals: [],
  quorum: { required_people: 1, approved_people: 0, satisfied: false },
};

let gate: FakeGate;

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
  gate = new FakeGate();
  await gate.open(PATH);
  await gate.request(PATH).json(OPEN);
});

afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const signButton = () => byTestId(gate.page, TEST_IDS.releaseApproveButton);
const advance = (ms: number) => gate.act(() => void vi.advanceTimersByTime(ms));
const signAndRefuse = async () => {
  await gate.act(() => click(signButton()));
  await gate.prompts[0]!.touchKey();
  await gate.request(`${PATH}/approve`, "POST").problem(403, "forbidden");
};
const refusal = () => byTestId(gate.page, TEST_IDS.errorBanner)?.textContent;

describe("S-364 the release page keeps its behaviour on the shared signing hook", () => {
  it("rereads the request once, just after it expires, and takes the button away", async () => {
    await advance(600_000);
    expect(gate.waiting(PATH)).toHaveLength(0);
    await advance(1_000);
    expect(gate.waiting(PATH)).toHaveLength(1);
    await gate.request(PATH).json({ ...OPEN, status: "expired" });
    expect(gate.text).toContain("This request expired. Nothing was released.");
    expect(signButton()).toBeNull();
    await advance(3_600_000);
    expect(gate.waiting(PATH)).toHaveLength(0);
  });

  it("gives the reason for a refused release only when it is about the signed decision", async () => {
    const base = "Nothing was released. You're not allowed to release this.";
    await signAndRefuse();
    const explain = { decision_id: DECISION, viewer: "worked_on_pr" };
    await gate.request("/prs/acme/app/7/explain").json(explain);
    expect(refusal()).toBe(
      `${base} You worked on this pull request, so someone else has to release it.`,
    );
    await gate.request(PATH).json(OPEN);

    gate.prompts = [];
    await signAndRefuse();
    await gate.request("/prs/acme/app/7/explain").json({ ...explain, decision_id: "e".repeat(64) });
    expect(refusal()).toBe(base);
  });

  it("asks for sign-in and shows no result when the approval answers 401", async () => {
    await gate.act(() => click(signButton()));
    await gate.prompts[0]!.touchKey();
    await gate.request(`${PATH}/approve`, "POST").problem(401, "unauthenticated");
    expect(byTestId(gate.page, TEST_IDS.signInButton)).not.toBeNull();
    expect(signButton()).toBeNull();
    expect(gate.text).not.toContain("recorded");
  });
});
