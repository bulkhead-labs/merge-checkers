/**
 * What the screens say about a rejected change (#377): the real App against a
 * hand-played gate. Nobody can reject from a page yet, so there is no button to
 * test, only words, and what each page says while its answer is missing or old.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { EventRecord, Proposal, ProposalSummary } from "./api/client";
import { auditRows } from "./lib/auditwords";
import { pendingChanges } from "./lib/overview";
import { changeState } from "./lib/changestate";
import { FakeGate, PERSON_ID } from "./testing/gate";
import { byTestId, click } from "./testing/miniDom";
import { TEST_IDS } from "./testids";

const REJECTER = "per_" + "b".repeat(32);
const ID = "prp_" + "a".repeat(32);
const PATH = `/proposals/${ID}`;
const PEOPLE = {
  items: [
    { person_id: PERSON_ID, github_login: "alice", roles: ["admin"] },
    { person_id: REJECTER, github_login: "bob", roles: ["admin"] },
  ],
};
const BY_BOB = "bob rejected this change on 2026-12-26T12:05:00Z. It was not applied and the rules stay the same.";
const BY_AN_ADMIN =
  "An admin rejected this change on 2026-12-26T12:05:00Z. It was not applied and the rules stay the same.";

function change(overrides: object = {}): Proposal {
  return {
    proposal_id: ID,
    action: {
      action: "key.enroll",
      org: "acme",
      base_policy_hash: "b".repeat(64),
      applies_at: 1800000000,
      nonce: "a".repeat(43),
      expires: 1900000000,
      person_id: PERSON_ID,
    },
    digest: "a".repeat(43),
    display: "signed text",
    base_policy_hash: "b".repeat(64),
    applies_at: "2027-01-15T08:00:00Z",
    expires_at: "2030-01-01T00:00:00Z",
    created_at: "2026-12-26T12:00:00Z",
    status: "pending",
    approvals: [],
    quorum: { required_people: 2, approved_people: 0, satisfied: false },
    approve_url: PATH,
    effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
    ...overrides,
  } as Proposal;
}

const REJECTED = change({
  status: "rejected",
  rejection: {
    person_id: REJECTER,
    credential_id: "cred",
    signed_at: "2026-12-26T12:05:00Z",
    seq: 9,
  },
});

let gate: FakeGate;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: Date.UTC(2026, 11, 27) });
  gate = new FakeGate();
  gate.holdPeople = true;
});

afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const event = (type: string) => gate.event(type, (ms) => vi.advanceTimersByTimeAsync(ms));
const shown = (id: string) => byTestId(gate.page, id) !== null;
const answerPeople = async () => {
  for (const request of gate.waiting("/people")) {
    await request.json(PEOPLE);
  }
};

function showsRejected(sentence: string): void {
  expect(gate.text).toContain(sentence);
  expect(shown(TEST_IDS.proposalApproveButton)).toBe(false);
  expect(shown(TEST_IDS.proposalInviteCreateButton)).toBe(false);
  expect(byTestId(gate.page, TEST_IDS.proposalState)!.getAttribute("data-state")).toBe("rejected");
  expect(gate.text).not.toMatch(/more admins? needs? to approve/);
  expect(gate.text).not.toContain("Planned for");
  expect(gate.text).not.toContain("It starts once");
}

describe("S-377-1 the proposal page of a rejected change", () => {
  it("says who rejected it and when, with nothing left to do", async () => {
    await gate.open(PATH);
    // Loading: no claim about the change.
    expect(gate.text).toContain("Loading proposal");
    expect(gate.text).not.toContain("rejected");
    // Until the names load, no name is guessed.
    await gate.request(PATH).json(REJECTED);
    showsRejected(BY_AN_ADMIN);
    await answerPeople();
    showsRejected(BY_BOB);
    expect(gate.text).not.toContain(BY_AN_ADMIN);
  });

  it("says so for an approved change that was still waiting", async () => {
    await gate.open(PATH);
    await answerPeople();
    await gate.request(PATH).json({
      ...REJECTED,
      quorum: { required_people: 1, approved_people: 1, satisfied: true },
    });
    showsRejected(BY_BOB);
    expect(gate.text).not.toContain("not in effect yet");
  });

  it("shows only the error when the first read fails", async () => {
    await gate.open(PATH);
    await gate.request(PATH).problem(500, "chain_invalid");
    expect(shown(TEST_IDS.errorBanner)).toBe(true);
    expect(gate.text).not.toContain("rejected");
    expect(shown(TEST_IDS.proposalApproveButton)).toBe(false);
  });

  it("follows the reject live, and says when it couldn't", async () => {
    await gate.open(PATH);
    await answerPeople();
    await gate.request(PATH).json(change());
    expect(shown(TEST_IDS.proposalApproveButton)).toBe(true);
    expect(shown(TEST_IDS.staleNote)).toBe(false);

    await event("proposal.rejected");
    await gate.request(PATH).drop();
    // The old state stays, but not as the current one.
    expect(gate.text).toContain("2 more admins need to approve this.");
    expect(shown(TEST_IDS.staleNote)).toBe(true);

    await event("proposal.rejected");
    await gate.request(PATH).json(REJECTED);
    showsRejected(BY_BOB);
    expect(shown(TEST_IDS.staleNote)).toBe(false);
  });

  it("shows who rejected it when an approval comes too late", async () => {
    await gate.open(PATH);
    await answerPeople();
    await gate.request(PATH).json(change());
    await gate.act(() => click(byTestId(gate.page, TEST_IDS.proposalApproveButton)));
    await gate.act(() => click(byTestId(gate.page, TEST_IDS.keyConfirmationConfirm)));
    await gate.prompts[0]!.touchKey();
    await gate.request(`${PATH}/approve`, "POST").problem(409, "invalid_state");
    await gate.request(PATH).json(REJECTED);
    showsRejected(BY_BOB);
    expect(gate.text).not.toContain("You approved this");
    // The dialog is still open, says why, and has nothing left to press.
    expect(byTestId(gate.page, TEST_IDS.keyConfirmation)!.textContent).toContain(`Rejected. ${BY_BOB}`);
    expect(shown(TEST_IDS.keyConfirmationConfirm)).toBe(false);
  });

  it("never calls it approved", () => {
    const mine = { ...REJECTED, approvals: [{ person_id: PERSON_ID, credential_id: "c", signed_at: "2026-12-26T12:01:00Z", seq: 2 }] };
    expect(changeState(mine, PERSON_ID, null, Date.now())).toMatchObject({ title: "Rejected", text: [BY_AN_ADMIN], open: false });
  });
});

describe("S-377-1 the other screens", () => {
  it("Home lists it no longer", () => {
    const rows = [change(), REJECTED] as unknown as ProposalSummary[];
    expect(pendingChanges(rows).map((row) => row.status)).toEqual(["pending"]);
  });

  const rejected = (payload: object = {}): EventRecord =>
    ({
      seq: 2,
      at: "2026-12-26T12:05:00Z",
      type: "proposal.rejected",
      subject: ID,
      payload: { person_id: REJECTER, ...payload },
    }) as unknown as EventRecord;
  const created = {
    seq: 1,
    at: "2026-12-26T12:00:00Z",
    type: "proposal.created",
    subject: ID,
    payload: { action: { action: "policy.change" } },
  } as unknown as EventRecord;
  const names = { [REJECTER]: "bob" };

  it("the activity log names the person and the change only when it knows them", () => {
    const text = (events: EventRecord[], context = {}) => auditRows(events, context)[0]!.text;
    expect(text([created, rejected()], { names })).toBe("bob rejected a rules change");
    expect(text([rejected()], { names })).toBe("bob rejected a suggested change");
    expect(text([created, rejected()])).toBe("A suggested change was rejected: a rules change");
    expect(text([rejected()])).toBe("A suggested change was rejected");
    expect(auditRows([rejected()])[0]!.unknown).toBe(false);
  });

  it("the activity log says a key was used to reject", () => {
    const used = {
      ...rejected({ purpose: "reject", action: ID }),
      type: "credential.asserted",
    } as EventRecord;
    expect(auditRows([used], { names })[0]!.text).toBe("bob used a key to reject a suggested change");
    expect(auditRows([used])[0]!.text).toBe("A key was used to reject a suggested change");
  });
});
