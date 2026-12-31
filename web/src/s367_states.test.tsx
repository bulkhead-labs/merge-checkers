/**
 * S-367-2 and 3: the approval page when an answer is missing, failed, late or old, one test
 * for each cell of the table in the #367 plan, and every way that signing can end.
 */
import { byTestId, buttonNamed, click, findAll, miniWindow, visibleText } from "./testing/miniDom";
import { FakeGate, PERSON_ID } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Proposal } from "./api/client";
import { approvalBy, BOB, CHANGE, changeOf, DIGEST, FULL, keyOf, type Kind, NOW, PEOPLE, TODAY } from "./testing/changeModel";
import { TEST_IDS } from "./testids";

let gate: FakeGate;
beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
  gate = new FakeGate();
});
afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const el = (id: string) => byTestId(gate.page, id);
const text = (id: string) => (el(id) ? visibleText(el(id)!) : null);
const shown = () => visibleText(gate.page);
const press = (id: string) => gate.act(() => click(el(id)));
const refresh = () => gate.act(() => click(buttonNamed(gate.page, "Refresh")));
const event = () => gate.event("proposal.approved", (ms) => vi.advanceTimersByTimeAsync(ms));
const answer = (change: Proposal) => gate.request(CHANGE).json(change);
const STALE = "Couldn't refresh. This may be out of date. Use Refresh.";
const FULL_TEXT = `${CHANGE}/policy`;
const APPROVE = `${CHANGE}/approve`;
const canApprove = () => el(TEST_IDS.proposalApproveButton)?.hasAttribute("disabled") === false;
const title = () => findAll(gate.page, (one) => one.getAttribute("id") === "proposal-title")[0]!.textContent;

const MINE = approvalBy(PERSON_ID);
const BOBS = approvalBy(BOB);
const REJECTION = { person_id: BOB, credential_id: "c", signed_at: "2026-12-27T00:01:00Z", seq: 9 };
const one = { required_people: 2, approved_people: 1, satisfied: false };
const both = { required_people: 2, approved_people: 2, satisfied: true };
/** Each way a pending change can move on, and what the box then says. */
const MOVES: Array<[status: string, next: Partial<Proposal>, box: string]> = [
  ["pending, the reader has approved", { approvals: [MINE], quorum: one }, "You approved this"],
  ["approved", { status: "approved", approvals: [BOBS, MINE], quorum: both, applies_at: "2026-12-28T00:00:00Z" }, "Approved, not in effect yet"],
  ["applied", { status: "applied", approvals: [BOBS, MINE], quorum: both }, "Applied"],
  ["expired", { status: "expired" }, "This ran out"],
  ["superseded", { status: "superseded" }, "Out of date"],
  ["rejected", { status: "rejected", rejection: REJECTION }, "Rejected"],
];

/** Opens the page with every read answered. */
async function open(kind: Kind = "person.add", change: Partial<Proposal> = {}): Promise<Proposal> {
  const proposal = changeOf(kind, change);
  gate.holdPeople = true;
  await gate.open(CHANGE);
  await answer(proposal);
  if (kind === "policy.change") await gate.request(FULL_TEXT).json(FULL);
  for (const people of gate.waiting("/people")) await people.json(PEOPLE);
  if (kind === "key.revoke") {
    await gate.request("/policy").json(TODAY);
    await gate.request("/keys").json({ items: [keyOf("K1")] });
    for (const people of gate.waiting("/people")) await people.json(PEOPLE);
  }
  gate.holdPeople = false;
  return proposal;
}

describe("S-367-5 the change itself", () => {
  it("S-367-5a names no change while it loads", async () => {
    await gate.open(CHANGE);
    expect(title()).toBe("Approve a change");
    expect(shown()).toContain("Loading proposal…");
    expect(el(TEST_IDS.proposalState)).toBeNull();
    expect(el(TEST_IDS.proposalApproveButton)).toBeNull();
  });

  it("S-367-5b shows only the error when the first load fails", async () => {
    await gate.open(CHANGE);
    await gate.request(CHANGE).problem(500, "internal");
    expect(title()).toBe("Approve a change");
    expect(text(TEST_IDS.errorBanner)).toBe("The gate had an error.");
    expect(el(TEST_IDS.proposalState)).toBeNull();
  });

  it("S-367-5c keeps nothing old when Refresh fails", async () => {
    await open();
    await refresh();
    expect(shown()).not.toContain("carol");
    await gate.request(CHANGE).drop();
    expect(el(TEST_IDS.errorBanner)).not.toBeNull();
    expect(shown()).not.toContain("carol");
    expect(el(TEST_IDS.proposalState)).toBeNull();
  });

  it("S-367-5d keeps the old view after a failed live read, and says so on the page and in the dialog", async () => {
    const change = await open();
    await press(TEST_IDS.proposalApproveButton);
    await event();
    await gate.request(CHANGE).problem(500, "internal");
    expect(text(TEST_IDS.staleNote)).toBe(STALE);
    expect(text(TEST_IDS.keyConfirmation)).toContain("Couldn't check for changes. The gate checks again when you sign.");
    expect(title()).toBe("Add carol as a member");
    await event();
    await answer(change);
    expect(el(TEST_IDS.staleNote)).toBeNull();
    expect(text(TEST_IDS.keyConfirmation)).not.toContain("Couldn't check");
  });

  it.each(MOVES)("S-367-5e turns the box, the button and an open dialog together: %s", async (_, next, box) => {
    const change = await open();
    await press(TEST_IDS.proposalApproveButton);
    expect(el(TEST_IDS.keyConfirmationConfirm)).not.toBeNull();
    await event();
    await answer({ ...change, ...next });
    expect(text(TEST_IDS.proposalState)!.split("\n")[0]).toBe(box);
    expect(el(TEST_IDS.proposalApproveButton)).toBeNull();
    expect(el(TEST_IDS.keyConfirmationConfirm)).toBeNull();
    expect(text(TEST_IDS.keyConfirmation)).toContain(`${box}. `);
    expect(text(TEST_IDS.keyConfirmation)).not.toContain("it is recorded as");
    expect(text(TEST_IDS.keyConfirmation)).not.toContain("can also approve it");
  });

  it("S-367-5f reads the change again when the gate comes back", async () => {
    const change = await open("person.add", { expires_at: "2026-12-29T00:00:00Z" });
    await gate.feedOpen();
    expect(gate.waiting(CHANGE)).toHaveLength(0);
    await gate.feedError("internal");
    await gate.act(() => void vi.advanceTimersByTime(60_000));
    await gate.feedOpen();
    await gate.act(() => void vi.advanceTimersByTime(1_000));
    await answer({ ...change, approvals: [BOBS], quorum: one });
    expect(text(TEST_IDS.proposalQuorum)).toBe("1 of 2 approvals so far:");
  });

  it("S-367-5e reads it again just after it is due or runs out, without an event", async () => {
    const change = await open("person.add", { applies_at: "2026-12-27T00:10:00Z", expires_at: "2026-12-27T01:00:00Z", effect: { kind: "loosening", egress: false, waits: true, delay_seconds: 600 } });
    expect(text(TEST_IDS.proposalState)).toContain("It can't start before 2026-12-27 00:10 UTC.");
    await gate.act(() => void vi.advanceTimersByTime(601_000));
    expect(text(TEST_IDS.proposalState)).toContain("It starts once enough admins approve.");
    await answer({ ...change, approvals: [BOBS, MINE], quorum: both, status: "approved" });
    expect(text(TEST_IDS.proposalState)).toContain("It was due 2026-12-27 00:10 UTC. The gate hasn't applied it yet.");
    // A gate that hasn't got to it yet is asked again.
    await gate.act(() => void vi.advanceTimersByTime(31_000));
    await answer({ ...change, approvals: [BOBS, MINE], quorum: both, status: "applied" });
    expect(text(TEST_IDS.proposalState)).toContain("Applied");
    await gate.act(() => void vi.advanceTimersByTime(7_200_000));
    expect(gate.waiting(CHANGE)).toHaveLength(0);
  });
});

describe("S-367-5e a gate whose clock is behind", () => {
  it("is asked again every 30 seconds, also when the change is due later", async () => {
    const change = await open("person.add", { applies_at: "2026-12-27T01:00:00Z", expires_at: "2026-12-27T00:01:00Z", effect: { kind: "loosening", egress: false, waits: true, delay_seconds: 3600 } });
    await gate.act(() => void vi.advanceTimersByTime(61_000));
    await answer(change);
    for (let count = 0; count < 2; count++) {
      expect(gate.waiting(CHANGE)).toHaveLength(0);
      await gate.act(() => void vi.advanceTimersByTime(30_000));
      await answer(change);
    }
    await gate.act(() => void vi.advanceTimersByTime(30_000));
    await answer({ ...change, status: "expired" });
    expect(text(TEST_IDS.proposalState)).toContain("This ran out");
  });
});

describe("S-367-6 the full rules", () => {
  const load = async () => {
    await gate.open(CHANGE);
    await answer(changeOf("policy.change"));
  };
  const blocked = (reason: string) => {
    expect(text(TEST_IDS.proposalApproveBlocked)).toBe(reason);
    expect(canApprove()).toBe(false);
    expect(shown()).not.toContain("Old value (full)");
  };

  it("S-367-6a says that they are loading, and Approve waits", async () => {
    await load();
    blocked("Loading the full change… Approve stays off until all of it has loaded.");
  });

  it("S-367-6b shows the error with Retry, and Approve comes with the text", async () => {
    await load();
    await gate.request(FULL_TEXT).problem(500, "internal", "no rules today");
    blocked("The full change didn't load. Approve stays off until all of it has loaded.");
    expect(text(TEST_IDS.proposalFullText)).toContain("no rules today");
    await press(TEST_IDS.proposalRetryButton);
    blocked("Loading the full change… Approve stays off until all of it has loaded.");
    await gate.request(FULL_TEXT).json(FULL);
    expect(canApprove()).toBe(true);
    expect(shown()).toContain("Old value (full)");
    expect(el(TEST_IDS.proposalRetryButton)).toBeNull();
  });

  it("S-367-6c reads them again with Refresh", async () => {
    await open("policy.change");
    await refresh();
    await answer(changeOf("policy.change"));
    blocked("Loading the full change… Approve stays off until all of it has loaded.");
    await gate.request(FULL_TEXT).drop();
    blocked("The full change didn't load. Approve stays off until all of it has loaded.");
  });

  it("S-367-6d keeps them during live reads: they can't change", async () => {
    const change = await open("policy.change");
    await event();
    await answer(change);
    expect(gate.waiting(FULL_TEXT)).toHaveLength(0);
    expect(canApprove()).toBe(true);
  });

  it.each(["base_policy_hash", "policy_hash"])("S-367-6e shows nothing of rules with another %s", async (hash) => {
    await load();
    await gate.request(FULL_TEXT).json({ ...FULL, [hash]: "f".repeat(64) });
    blocked("The full text doesn't match this change, so it can't be approved.");
    expect(shown()).not.toContain("Pass everything.\n");
    expect(gate.text).not.toContain("input_micros_per_mtok");
  });
});

describe("S-367-7 whose key it is", () => {
  const LAST = "This is bob's last usable key.";
  const CANT_TELL = "The keys didn't load, so this page can't tell whether this is somebody's last usable key.";

  it("S-367-7a names nobody while the keys load", async () => {
    await gate.open(CHANGE);
    await answer(changeOf("key.revoke"));
    expect(title()).toBe("Remove a key");
    expect(shown()).toContain("Checking whether this is somebody's last usable key…");
    // Advice only: nothing waits for it.
    expect(canApprove()).toBe(true);
  });

  it("S-367-7b says that it can't tell when they don't load", async () => {
    await gate.open(CHANGE);
    await answer(changeOf("key.revoke"));
    await gate.request("/policy").json(TODAY);
    await gate.request("/keys").problem(500, "internal");
    expect(title()).toBe("Remove a key");
    expect(text(TEST_IDS.proposalLastKeyWarning)).toContain(CANT_TELL);
  });

  it("S-367-7c starts over with Refresh", async () => {
    await open("key.revoke");
    expect(title()).toBe("Remove bob's last key");
    expect(text(TEST_IDS.proposalLastKeyWarning)).toContain(LAST);
    await refresh();
    await answer(changeOf("key.revoke"));
    expect(title()).toBe("Remove a key");
    expect(shown()).toContain("Checking whether");
    expect(shown()).not.toContain(LAST);
  });

  it("S-367-7d drops the title and the warning together when a live read of the keys fails", async () => {
    const change = await open("key.revoke");
    await press(TEST_IDS.proposalApproveButton);
    expect(text(TEST_IDS.keyConfirmation)).toContain("Remove bob's last key?");
    await event();
    await answer(change);
    await gate.request("/policy").json(TODAY);
    await gate.request("/keys").drop();
    expect(title()).toBe("Remove a key");
    expect(shown()).not.toContain(LAST);
    expect(text(TEST_IDS.keyConfirmation)).toContain("Remove a key?");
    expect(text(TEST_IDS.keyConfirmation)).toContain(CANT_TELL);
  });

  it.each(MOVES.slice(1))("S-367-7e stops warning once the change is closed, and still says whose key: %s", async (_, next) => {
    const change = await open("key.revoke");
    await event();
    await answer({ ...change, ...next });
    expect(title()).toBe("Remove a key of bob");
    expect(el(TEST_IDS.proposalLastKeyWarning)).toBeNull();
  });
});

describe("S-367-8 names", () => {
  const change = changeOf("key.enroll", { approvals: [BOBS], quorum: one });
  const SHORT = "Unknown person (per_bbbb…)";

  it("S-367-8a shows short ids until they load", async () => {
    gate.holdPeople = true;
    await gate.open(CHANGE);
    await answer(change);
    expect(title()).toBe(`Let ${SHORT} add a key`);
    await gate.request("/people").json(PEOPLE);
    expect(title()).toBe("Let bob add a key");
    expect(text(TEST_IDS.proposalState)).toContain("bob, 2026-12-27 00:01 UTC");
  });

  it("S-367-8b shows short ids and no error when they fail", async () => {
    gate.holdPeople = true;
    await gate.open(CHANGE);
    await answer(change);
    await gate.request("/people").problem(500, "internal");
    expect(title()).toBe(`Let ${SHORT} add a key`);
    expect(el(TEST_IDS.errorBanner)).toBeNull();
    expect(canApprove()).toBe(true);
  });

  it("S-367-8c keeps them when a later read fails", async () => {
    await open("key.enroll");
    gate.holdPeople = true;
    await event();
    await answer(change);
    await gate.request("/people").drop();
    expect(title()).toBe("Let bob add a key");
    await refresh();
    await answer(change);
    await gate.request("/people").problem(500, "internal");
    expect(title()).toBe("Let bob add a key");
  });
});

describe("S-367-9 every way that signing ends", () => {
  const dialog = () => text(TEST_IDS.keyConfirmation);
  const sign = async () => {
    await press(TEST_IDS.proposalApproveButton);
    await press(TEST_IDS.keyConfirmationConfirm);
    expect(gate.prompts.at(-1)!.digest).toBe(DIGEST);
  };
  const send = async () => {
    await sign();
    await gate.prompts.at(-1)!.touchKey();
    expect(gate.request(APPROVE, "POST").body).toEqual({ assertion: { signed: DIGEST } });
    return gate.request(APPROVE, "POST");
  };
  const signedChange = (change: Proposal) => ({ ...change, approvals: [MINE], quorum: one });

  it("is recorded, and the page says so from that answer", async () => {
    const change = await open();
    await (await send()).json(signedChange(change));
    expect(dialog()).toBeNull();
    expect(text(TEST_IDS.proposalState)).toContain("You approved this");
    expect(text(TEST_IDS.proposalState)).toContain("alice (You), 2026-12-27 00:01 UTC");
    expect(el(TEST_IDS.proposalApproveButton)).toBeNull();
  });

  const START = "Close this and use Refresh before you try again.";
  it.each<[string, (change: Proposal) => Promise<void>, string, boolean]>([
    ["cancelled", async () => { await sign(); await gate.prompts[0]!.cancel(); }, "Nothing was signed. The key prompt was cancelled or timed out.", true],
    ["a key error", async () => { await sign(); await gate.prompts[0]!.fail("failed", "The key failed."); }, "Nothing was signed. The key failed.", true],
    ["403", async () => { await (await send()).problem(403, "forbidden"); }, "Your account or key is not allowed to approve this proposal.", true],
    ["409 conflict", async (change) => { await (await send()).problem(409, "conflict"); await answer(change); }, "This approval was already submitted (replay refused).", true],
    ["409 invalid_state", async (change) => { await (await send()).problem(409, "invalid_state"); await answer(change); }, "This proposal changed or is no longer open.", true],
    ["a lost answer", async (change) => { await (await send()).drop(); await answer(change); }, "We couldn't confirm that your signature arrived. The latest state is shown.", true],
    ["a lost answer and a failed reload", async () => { await (await send()).drop(); await gate.request(CHANGE).drop(); }, START, false],
  ])("says what happened and whether to try again: %s", async (_, end, says, again) => {
    const change = await open();
    await end(change);
    expect(dialog()).toContain(says);
    expect(el(TEST_IDS.keyConfirmationConfirm) !== null).toBe(again);
    // Beside the button too, once the dialog is closed.
    await press(TEST_IDS.keyConfirmationClose);
    expect(dialog()).toBeNull();
    expect(text(TEST_IDS.errorBanner)).toContain(says.replace(START, "Use Refresh before you try again."));
    expect(canApprove()).toBe(again);
  });

  it("finds a signature whose answer was lost in a restart", async () => {
    const change = await open();
    await (await send()).drop();
    await answer(signedChange(change));
    expect(dialog()).toContain("You approved this. 1 more admin needs to approve this.");
    expect(el(TEST_IDS.keyConfirmationConfirm)).toBeNull();
    expect(gate.text).not.toContain("Nothing was signed");
  });

  it("ends the prompt when it is closed, and a key touched after that sends nothing", async () => {
    gate.ignoreAbort = true;
    await open();
    await sign();
    await press(TEST_IDS.keyConfirmationClose);
    expect(gate.prompts[0]!.aborted).toBe(true);
    expect(canApprove()).toBe(true);
    await gate.prompts[0]!.touchKey();
    expect(gate.waiting(APPROVE, "POST")).toHaveLength(0);
  });

  it("takes the answer after the dialog was closed while sending", async () => {
    const change = await open();
    const sent = await send();
    await press(TEST_IDS.keyConfirmationClose);
    expect(dialog()).toBeNull();
    expect(text(TEST_IDS.proposalApproveButton)).toBe("Sending your signature…");
    expect(canApprove()).toBe(false);
    await sent.json(signedChange(change));
    expect(text(TEST_IDS.proposalState)).toContain("You approved this");
  });

  it("stops when somebody else gives the last approval while the dialog is open", async () => {
    const change = await open("person.add", { quorum: { required_people: 1, approved_people: 0, satisfied: false } });
    await press(TEST_IDS.proposalApproveButton);
    await event();
    await answer({ ...change, status: "applied", approvals: [BOBS], quorum: { required_people: 1, approved_people: 1, satisfied: true } });
    expect(dialog()).toContain("Applied. This change was applied.");
    expect(el(TEST_IDS.keyConfirmationConfirm)).toBeNull();
    expect(gate.prompts).toHaveLength(0);
  });

  it("sends nothing after the page was left with the prompt open", async () => {
    gate.ignoreAbort = true;
    await open();
    await sign();
    await gate.act(() => {
      miniWindow.history.pushState({}, "", "/keys");
      miniWindow.history.go(0);
    });
    expect(gate.prompts[0]!.aborted).toBe(true);
    await gate.prompts[0]!.touchKey();
    expect(gate.waiting(APPROVE, "POST")).toHaveLength(0);
  });

  it("asks for no key when what would be signed has changed", async () => {
    const change = await open();
    await press(TEST_IDS.proposalApproveButton);
    await event();
    await answer({ ...change, digest: "z".repeat(43) });
    expect(dialog()).toContain("What your key would sign has changed. Close this and start again.");
    expect(el(TEST_IDS.keyConfirmationConfirm)).toBeNull();
    expect(text(TEST_IDS.proposalChanged)).toBe("This request changed. Reload the page before signing.");
    expect(canApprove()).toBe(false);
  });

  it("offers no approval of an action that this page doesn't fully know", async () => {
    const known = changeOf("person.add");
    for (const action of [
      { ...known.action, action: "org.delete" },
      { ...known.action, extra: "field" },
      { ...known.action, roles: ["owner"] },
      { ...known.action, roles: [] },
      { ...changeOf("key.enroll").action, extra: "field" },
    ]) {
      await gate.close();
      gate = new FakeGate();
      await gate.open(CHANGE);
      await answer({ ...known, action: action as unknown as Proposal["action"], display: "all of the signed text" });
      expect(title()).toBe("We can't put this change in plain words");
      expect(shown()).toContain("all of the signed text");
      expect(shown()).toContain("All that a key would sign is below.");
      expect(shown()).not.toContain("under Technical details");
      expect(shown()).toContain(JSON.stringify(Object.keys(action).at(-1)));
      expect(canApprove()).toBe(false);
      expect(text(TEST_IDS.proposalApproveBlocked)).toContain("it can't be approved here");
    }
  });
});
