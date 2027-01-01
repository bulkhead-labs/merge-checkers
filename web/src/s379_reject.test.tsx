/**
 * S-379: rejecting a suggested change on its page. The real App against a hand-played gate:
 * who has the button, what the key signs, every way a try can end, and what the page may
 * still say once it has read the change again. Each scenario of the issue has its own group.
 */
import { byTestId, buttonNamed, click, visibleText } from "./testing/miniDom";
import { FakeGate, PERSON_ID, SESSION } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Proposal, ProposalPolicy, RejectBeginResponse } from "./api/client";
import { leavesOffAdmins, rejectRefusalLine, rejectStartLine } from "./lib/rejectwords";
import {
  approvalBy, BOB, CAROL, CHANGE, ChangeModel, changeOf, DIGEST, falseLine, FULL, keyOf, type Kind, type Known, NOW, OFF_THE_LIST, PEOPLE, REJECT_CHALLENGE,
  rejectionBy, rejectOf, TODAY, valuesOf,
} from "./testing/changeModel";
import { GENERAL_TEXTS, KEY_WAITING, OWN_REMOVAL, REJECT_TEXTS, RESTART } from "./testing/gateTexts";
import { CHANGE_READERS, LOSING, type ReaderName } from "./testing/readers";
import { TEST_IDS } from "./testids";

let gate: FakeGate;
beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
  gate = new FakeGate();
  gate.holdPeople = true;
});
afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const BEGIN = `${CHANGE}/reject/begin`;
const FINISH = `${CHANGE}/reject/finish`;
const RULES = `${CHANGE}/policy`;
const el = (id: string) => byTestId(gate.page, id);
const text = (id: string) => (el(id) ? visibleText(el(id)!) : null);
const press = (id: string) => gate.act(() => click(el(id)));
const wait = (ms: number) => gate.act(() => void vi.advanceTimersByTime(ms));
const event = (type = "proposal.approved") => gate.event(type, (ms) => vi.advanceTimersByTimeAsync(ms));
const error = () => text(TEST_IDS.errorBanner);
const dialog = () => text(TEST_IDS.keyConfirmation);
const box = () => text(TEST_IDS.proposalState)!;
const isOn = (id: string) => el(id)?.hasAttribute("disabled") === false;
const canReject = () => isOn(TEST_IDS.proposalRejectButton);
const canApprove = () => isOn(TEST_IDS.proposalApproveButton);
const names = async () => {
  for (const people of gate.waiting("/people")) await people.json(PEOPLE);
};

const both = { required_people: 2, approved_people: 2, satisfied: true };
const WAITING: Partial<Proposal> = {
  status: "approved", quorum: both, approvals: [approvalBy(BOB), approvalBy(CAROL)], applies_at: "2026-12-28T00:00:00Z",
};
const REJECTED = (person: string): Partial<Proposal> => ({ status: "rejected", rejection: rejectionBy(person) });

const KEY_GOES = "This removes your own key, and nobody can reject the removal of their own key.";
const PLACE_GOES = "This change leaves you off the admin list, and nobody can reject a change that takes them off it.";
const UNUSABLE = "The gate gave no usable answer, so nothing was signed. Try again.";
const NOT_OPEN = "The change was no longer open.";
const LATEST = " The latest state is shown.";
const LOST = "We couldn't confirm that your signature arrived.";

/** Opens the page with the change and the names answered, and nothing else. */
async function open(kind: Kind = "person.add", change: Partial<Proposal> = {}): Promise<Proposal> {
  const proposal = changeOf(kind, change);
  await gate.open(CHANGE);
  await gate.request(CHANGE).json(proposal);
  await names();
  return proposal;
}
/** Opens the dialog, by way of the gate. */
async function begin(change: Proposal, answer: RejectBeginResponse = rejectOf(change)): Promise<void> {
  await press(TEST_IDS.proposalRejectButton);
  expect(gate.request(BEGIN, "POST").body).toBeUndefined();
  await gate.request(BEGIN, "POST").json(answer);
}
/** Signs the reject; the request that carries it is waiting. */
async function send(change: Proposal) {
  await begin(change);
  await press(TEST_IDS.keyConfirmationConfirm);
  await gate.prompts.at(-1)!.touchKey();
  return gate.request(FINISH, "POST");
}

describe("S-379-1 an open change is rejected from its page", () => {
  it.each([
    ["pending", {}, true],
    ["approved by the reader", { approvals: [approvalBy(PERSON_ID)] }, false],
  ] as Array<[string, Partial<Proposal>, boolean]>)("an admin, while it is %s", async (_, change, approve) => {
    await open("person.add", change);
    expect(canReject()).toBe(true);
    expect(el(TEST_IDS.proposalApproveButton) !== null).toBe(approve);
    expect(gate.text).toContain(
      approve
        ? "Only admins can approve or reject. The gate checks when you sign. To approve, it must be the key you signed in with."
        : "Only admins can reject. The gate checks that first.",
    );
  });

  it.each(["applied", "expired", "superseded", "rejected", "paused"])("nobody, once it is %s", async (status) => {
    await open("person.add", { status: status as Proposal["status"] });
    expect(el(TEST_IDS.proposalRejectButton)).toBeNull();
    expect(gate.text).not.toMatch(/Only admins can/);
  });

  it("not a member", async () => {
    await gate.open(CHANGE, { session: { ...SESSION, person: { ...SESSION.person, roles: ["member"] } } });
    await gate.request(CHANGE).json(changeOf("person.add"));
    expect(el(TEST_IDS.proposalRejectButton)).toBeNull();
    expect(el(TEST_IDS.proposalApproveButton)).not.toBeNull();
  });

  it("a change that the page can't put in words, which nobody can approve here", async () => {
    const action = { ...changeOf("person.add").action, action: "person.merge" } as unknown as Proposal["action"];
    const change = await open("person.add", { action });
    expect(canApprove()).toBe(false);
    await begin(change);
    expect(dialog()).toContain("Reject this change?");
  });

  it("a rule change whose text didn't load, by leaving it to the gate", async () => {
    await open("policy.change");
    // The gate may refuse it, and the text that says so is still on its way.
    expect(canReject()).toBe(false);
    await gate.request(RULES).problem(500, "internal");
    expect(canReject()).toBe(true);
    expect(canApprove()).toBe(false);
    expect(el(TEST_IDS.proposalRejectBlocked)).toBeNull();
  });

  it("offers it for a rule change that leaves the reader where they are", async () => {
    await open("policy.change");
    await gate.request(RULES).json(FULL);
    expect(canReject()).toBe(true);
    expect(el(TEST_IDS.proposalRejectBlocked)).toBeNull();
  });

  it("offers it for somebody else's key, and when it can't tell whose key it is", async () => {
    await open("key.revoke");
    await gate.request("/policy").json(TODAY);
    await gate.request("/keys").problem(500, "internal");
    await names();
    expect(canReject()).toBe(true);
    expect(gate.text).not.toContain(KEY_GOES);
  });

  it("asks the gate first, and then signs the gate's own digest with a key that it named", async () => {
    const change = await open();
    await press(TEST_IDS.proposalRejectButton);
    // No key prompt and no dialog before the answer.
    expect(gate.prompts).toHaveLength(0);
    expect(dialog()).toBeNull();
    expect(text(TEST_IDS.proposalRejectButton)).toBe("Starting…");
    expect(canApprove()).toBe(false);
    await gate.request(BEGIN, "POST").json(rejectOf(change));
    expect(dialog()).toContain("Reject “Add dave as a member”?");
    expect(gate.prompts).toHaveLength(0);
    expect(el(TEST_IDS.keyConfirmationDigest)!.textContent).toBe(REJECT_CHALLENGE);
    expect(el(TEST_IDS.keyConfirmationText)!.textContent).toBe("signed text of a reject");

    await press(TEST_IDS.keyConfirmationConfirm);
    await press(TEST_IDS.keyConfirmationConfirm);
    expect(gate.prompts).toHaveLength(1);
    expect(gate.prompts[0]!.digest).toBe(REJECT_CHALLENGE);
    expect(gate.prompts[0]!.credentialIds).toEqual(["cred-alice", "cred-alice-2"]);
    await gate.prompts[0]!.touchKey();
    const sent = gate.request(FINISH, "POST");
    expect(sent.body).toEqual({ assertion: { signed: REJECT_CHALLENGE } });
    await sent.json({ ...change, ...REJECTED(PERSON_ID) });
    expect(dialog()).toBeNull();
    expect(box()).toContain("alice rejected this change on");
    expect(el(TEST_IDS.proposalRejectButton)).toBeNull();
    expect(el(TEST_IDS.proposalApproveButton)).toBeNull();
    expect(error()).toBeNull();
  });

  const WRONG: Record<string, (answer: RejectBeginResponse) => unknown> = {
    "another change": (a) => ({ ...a, action: { ...a.action, proposal_id: "prp_" + "f".repeat(32) } }),
    "another version of it": (a) => ({ ...a, action: { ...a.action, proposal_digest: "e".repeat(43) } }),
    "another gate": (a) => ({ ...a, action: { ...a.action, org: "other" } }),
    "an approval": (a) => ({ ...a, action: { ...a.action, action: "person.add" } }),
    "no text": (a) => ({ ...a, display: undefined }),
    "a short digest": (a) => ({ ...a, options: { ...a.options, challenge: "AAAA" } }),
    "no keys": (a) => ({ ...a, options: { ...a.options, allow_credential_ids: [] } }),
    nothing: () => ({}),
  };
  it.each(Object.keys(WRONG))("opens no key prompt for an answer about %s", async (name) => {
    const change = await open();
    await begin(change, WRONG[name]!(rejectOf(change)) as RejectBeginResponse);
    expect(dialog()).toBeNull();
    expect(gate.prompts).toHaveLength(0);
    expect(error()).toBe("The gate's answer isn't for what you asked, so nothing was signed.");
    expect(canReject()).toBe(true);
  });

  it("opens no key prompt for the change's own digest, which would approve it", async () => {
    // A digest as the gate writes it, so that nothing else is wrong with the answer.
    const change = await open("person.add", { digest: REJECT_CHALLENGE });
    await begin(change);
    expect(dialog()).toBeNull();
    expect(gate.prompts).toHaveLength(0);
    expect(error()).toBe("The gate's answer isn't for what you asked, so nothing was signed.");
  });

  it("never lets an approval and a reject run at once", async () => {
    const change = await open();
    await press(TEST_IDS.proposalApproveButton);
    await press(TEST_IDS.keyConfirmationConfirm);
    expect(gate.prompts[0]!.digest).toBe(DIGEST);
    expect(canReject()).toBe(false);
    await press(TEST_IDS.keyConfirmationClose);
    await gate.request(CHANGE).json(change);
    await begin(change);
    // A browser keeps the page behind the dialog out of reach; the page doesn't count on it.
    await press(TEST_IDS.proposalApproveButton);
    expect(buttonNamed(gate.page, "Approve with your key")).toBeNull();
    await press(TEST_IDS.keyConfirmationConfirm);
    expect(gate.prompts.at(-1)!.digest).toBe(REJECT_CHALLENGE);
    expect(canApprove()).toBe(false);
  });

  it("says on the Rules page who rejected a change and when, by name only once the names are there", async () => {
    await gate.open("/policy");
    await gate.request("/policy").json(TODAY);
    const list = gate.pending.find(({ path }) => path.startsWith("/proposals"))!;
    await list.json({ items: [changeOf("person.add", REJECTED(BOB)), changeOf("key.enroll")], next_cursor: null });
    expect(text(TEST_IDS.policyProposalRejectedBy)).toBe("by an admin, 2026-12-27 00:00 UTC");
    await names();
    expect(text(TEST_IDS.policyProposalRejectedBy)).toBe("by bob, 2026-12-27 00:00 UTC");
    expect(text(TEST_IDS.policyProposalsTable)!.match(/\bby /g)).toHaveLength(1);
  });
});

describe("S-379-2 an approved change that isn't in effect yet", () => {
  it("can still be rejected, and then it is closed", async () => {
    const change = await open("person.add", WAITING);
    expect(box()).toContain("Approved, not in effect yet");
    expect(el(TEST_IDS.proposalApproveButton)).toBeNull();
    expect(gate.text).toContain("Only admins can reject. The gate checks that first.");
    expect(canReject()).toBe(true);
    await (await send(change)).json({ ...change, ...REJECTED(PERSON_ID) });
    expect(gate.prompts.map(({ digest }) => digest)).toEqual([REJECT_CHALLENGE]);
    expect(box()).toContain("alice rejected this change on");
    expect(box()).toContain("It was not applied.");
    expect(el(TEST_IDS.proposalRejectButton)).toBeNull();
    expect(el(TEST_IDS.proposalApproveButton)).toBeNull();
  });

  it("lets the reject go on when others approve it, also when that was enough", async () => {
    const change = await open();
    await begin(change);
    await event();
    await gate.request(CHANGE).json({ ...change, ...WAITING });
    expect(dialog()).toContain("One admin's reject is enough.");
    await press(TEST_IDS.keyConfirmationConfirm);
    expect(gate.prompts).toHaveLength(1);
  });
});

describe("S-379-3 a reject that the page or the gate refuses", () => {
  it("says why an admin can't reject their own removal from the admin list", async () => {
    await open("policy.change");
    await gate.request(RULES).json(OFF_THE_LIST.full);
    expect(text(TEST_IDS.proposalRejectBlocked)).toBe(PLACE_GOES);
    expect(el(TEST_IDS.proposalRejectButton)).toBeNull();
    expect(canApprove()).toBe(true);
  });

  it("says why an admin can't reject the removal of their own key, also when the keys fail later", async () => {
    const change = await open("key.revoke");
    expect(canReject()).toBe(false);
    await gate.request("/policy").json(TODAY);
    await gate.request("/keys").json({ items: [keyOf("K1", true, PERSON_ID)] });
    await names();
    expect(text(TEST_IDS.proposalRejectBlocked)).toBe(KEY_GOES);
    expect(el(TEST_IDS.proposalRejectButton)).toBeNull();
    await event();
    await gate.request(CHANGE).json(change);
    await gate.request("/policy").json(TODAY);
    await gate.request("/keys").problem(500, "internal");
    expect(text(TEST_IDS.proposalRejectBlocked)).toBe(KEY_GOES);
  });

  it.each([
    ["leaves them out", [PERSON_ID, BOB], [BOB], true],
    ["had every admin", [], [BOB], true],
    ["has every admin from now on", [PERSON_ID, BOB], [], false],
    ["keeps them", [PERSON_ID, BOB], [PERSON_ID], false],
    ["never had them", [BOB], [CAROL, BOB], false],
  ])("counts the admins as the gate does: the list %s", (_, before, after, want) => {
    const list = (policy: ProposalPolicy["base"], admins: string[]) =>
      ({ ...policy, governance: admins.length > 0 ? { ...policy.governance, admins } : null }) as ProposalPolicy["base"];
    expect(leavesOffAdmins({ ...FULL, base: list(FULL.base, before), proposed: list(FULL.proposed, after) }, PERSON_ID)).toBe(want);
  });

  const REFUSED_AT_BEGIN: Array<[string, number, string, string | undefined, string]> = [
    ["an Admin the rules don't list", 403, "forbidden", "caller is not allowed to perform this operation",
      "The gate didn't let you reject this change. Only admins can, with a key that the rules accept."],
    ["a wrong address", 403, "forbidden", "origin does not match",
      "The gate didn't let you reject this change. Only admins can, with a key that the rules accept."],
    ["the gate's own sentence", 403, "forbidden", OWN_REMOVAL,
      OWN_REMOVAL],
    ["waiting keys", 409, "invalid_state", KEY_WAITING,
      KEY_WAITING],
    ["a change that is closed", 409, "invalid_state", "resource state does not allow this operation", NOT_OPEN],
    ["a change that isn't there", 404, "not_found", "not found", "The gate didn't start the reject."],
    ["a log that fails its check", 500, "chain_invalid", undefined, "The gate's event log failed its check, so it couldn't start the reject."],
    ["an error", 500, "internal", "secret detail", UNUSABLE],
  ];
  it.each(REFUSED_AT_BEGIN)("can't start: %s", async (_, status, code, detail, line) => {
    const change = await open();
    await press(TEST_IDS.proposalRejectButton);
    await gate.request(BEGIN, "POST").problem(status, code, detail);
    expect(error()).toBe(line);
    expect(dialog()).toBeNull();
    expect(gate.prompts).toHaveLength(0);
    // The page thought that it could be rejected, so it reads again.
    await gate.request(CHANGE).json(change);
    expect(error()).toBe(line);
    expect(canReject()).toBe(true);
  });

  const REFUSED_AT_FINISH: Array<[string, number, string, string, string]> = [
    ["a restart of the gate", 409, "invalid_state",
      RESTART,
      RESTART],
    ["a closed change", 409, "invalid_state", "resource state does not allow this operation", NOT_OPEN],
    ["a wrong key", 403, "forbidden", "caller is not allowed to perform this operation", "The gate refused your signature. Start again."],
  ];
  it.each(REFUSED_AT_FINISH)("is refused after the signature: %s", async (_, status, code, detail, line) => {
    const change = await open();
    await (await send(change)).problem(status, code, detail);
    expect(text(TEST_IDS.keyConfirmationConfirm)).toBe("Checking the latest state…");
    await gate.request(CHANGE).json(change);
    // The gate takes each started reject once, so the next try starts over.
    expect(dialog()).toBeNull();
    expect(error()).toBe(line + LATEST);
    expect(gate.text).not.toMatch(/nothing was (signed|recorded|rejected)/i);
    await gate.request(CHANGE).json(change);
    await begin(change);
    expect(dialog()).not.toBeNull();
    expect(error()).toBeNull();
  });

  const READERS = [...CHANGE_READERS, ...Object.values(LOSING)];
  /** What the walk's guard says about a line, for an open change that this reader tried to reject. */
  const guard = (text: string, reader: ReaderName, attempt: Known["attempt"] = "own removal") => {
    const model = new ChangeModel("key.revoke", 1, false, false);
    model.reader = reader === "member" || reader === "unlisted admin" ? reader : "listed admin";
    model.takes = reader === LOSING.key ? "key" : reader === LOSING.place ? "place" : "nothing";
    const known: Known = {
      reader: model.reader, gate: model, invite: "none", change: model.change, keys: { other: true, rules: true }, full: "loaded",
      now: NOW, attempt, trying: "reject", read: "ok", details: "",
    };
    return falseLine([text], known, valuesOf(model), new Set());
  };

  it("has a true sentence of the gate's for each reader that it is for", () => {
    for (const reader of Object.values(LOSING)) expect(guard(OWN_REMOVAL, reader)).toBeNull();
    for (const reader of CHANGE_READERS) expect(guard(OWN_REMOVAL, reader)).not.toBeNull();
    for (const reader of READERS) {
      expect(guard(KEY_WAITING, reader, "key waiting")).toBeNull();
      expect(guard(RESTART, reader, "restarted")).toBeNull();
    }
    expect(Object.values(REJECT_TEXTS).sort()).toEqual([KEY_WAITING, OWN_REMOVAL, RESTART].sort());
  });

  it.each([
    "This change removes your own key or your place on the admin list, so another admin has to reject it.",
    "An admin can reject it.",
    "Any other admin may still reject this change.",
    "Somebody else must reject it.",
    "The other admins need to approve or reject it.",
    "Ask another admin to reject it.",
    "It takes another admin to reject it.",
    "It can only end when bob can reject it.",
    "It has to be rejected by someone else.",
  ])("is checked for words that send the reader to somebody else: %s", (text) => {
    for (const reader of READERS) expect(guard(text, reader)).toMatch(/isn't so on the gate/);
  });

  it("is checked for words that say that the reader can reject it", () => {
    for (const reader of READERS) {
      const wrong = guard("You can still reject it.", reader);
      expect(wrong).toMatch(reader === "listed admin" ? /has no row/ : /isn't true for/);
    }
  });

  it("never shows a general text of the gate's as it is", () => {
    expect(GENERAL_TEXTS).toContain("origin does not match");
    for (const message of GENERAL_TEXTS) {
      for (const [status, code] of [[403, "forbidden"], [409, "invalid_state"]] as const) {
        for (const line of [rejectStartLine, rejectRefusalLine]) {
          expect(line({ status, code, message }).message).not.toContain(message);
        }
      }
    }
  });
});

describe("S-379 how else a try ends", () => {
  it("can't start without the gate", async () => {
    await open();
    await press(TEST_IDS.proposalRejectButton);
    await gate.request(BEGIN, "POST").drop();
    expect(error()).toBe(UNUSABLE);
  });

  it("is cancelled: the dialog stays, with the same signature to give", async () => {
    const change = await open();
    await begin(change);
    await press(TEST_IDS.keyConfirmationConfirm);
    await gate.prompts[0]!.cancel();
    expect(dialog()).toContain("Nothing was signed. The key prompt was cancelled or timed out.");
    await press(TEST_IDS.keyConfirmationConfirm);
    expect(gate.prompts).toHaveLength(2);
    expect(gate.waiting(BEGIN, "POST")).toHaveLength(0);
  });

  it.each([
    ["no answer", (sent: Awaited<ReturnType<typeof send>>) => sent.drop()],
    ["a 500", (sent: Awaited<ReturnType<typeof send>>) => sent.problem(500, "internal")],
    ["an answer about another change", (sent: Awaited<ReturnType<typeof send>>) => sent.json(changeOf("person.add", { proposal_id: "prp_" + "f".repeat(32), ...REJECTED(PERSON_ID) }))],
    ["an answer that it is still open", (sent: Awaited<ReturnType<typeof send>>) => sent.json(changeOf("person.add"))],
  ])("is lost after the signature: %s, and nobody signs until the change was read", async (_, lose) => {
    const change = await open();
    await lose(await send(change));
    expect(gate.prompts).toHaveLength(1);
    await gate.request(CHANGE).drop();
    expect(error()).toContain(LOST);
    expect(error()).toContain("We couldn't load the latest state.");
    expect(canReject()).toBe(false);
    expect(canApprove()).toBe(false);
    await gate.request(CHANGE).json(change);
    expect(error()).toContain(LOST);
    expect(canReject()).toBe(true);
    expect(canApprove()).toBe(true);
  });

  it("was recorded although the answer was lost, and then only the state says so", async () => {
    const change = await open();
    await (await send(change)).drop();
    await gate.request(CHANGE).json({ ...change, ...REJECTED(PERSON_ID) });
    expect(box()).toContain("alice rejected this change on");
    expect(error()).toBeNull();
  });

  it("runs out five minutes after the gate's answer, by elapsed time", async () => {
    const change = await open("person.add", { expires_at: "2026-12-30T00:00:00Z" });
    await begin(change);
    await wait(299_000);
    expect(dialog()).toContain("Your key rejects this change.");
    await wait(1_000);
    expect(dialog()).toBeNull();
    expect(error()).toBe("This took longer than 5 minutes. Start again.");
    expect(canReject()).toBe(true);
  });

  it("runs out under an open key prompt, and a key touched after that sends nothing", async () => {
    gate.ignoreAbort = true;
    const change = await open("person.add", { expires_at: "2026-12-30T00:00:00Z" });
    await begin(change);
    await press(TEST_IDS.keyConfirmationConfirm);
    await wait(300_000);
    expect(gate.prompts[0]!.aborted).toBe(true);
    await gate.prompts[0]!.touchKey();
    expect(gate.waiting(FINISH, "POST")).toHaveLength(0);
    expect(error()).toBe("This took longer than 5 minutes. Start again.");
  });

  it("asks to sign in again when the session has ended", async () => {
    await open();
    await press(TEST_IDS.proposalRejectButton);
    await gate.request(BEGIN, "POST").problem(401, "unauthenticated");
    expect(el(TEST_IDS.proposalState)).toBeNull();
  });
});

describe("S-379-4 news while the reader is deciding", () => {
  const CLOSED: Array<[string, Partial<Proposal>, string]> = [
    ["applied", { status: "applied", quorum: both }, "Applied. This change was applied."],
    ["superseded", { status: "superseded" }, "Out of date. "],
    ["expired", { status: "expired" }, "This ran out. "],
    ["rejected by bob", REJECTED(BOB), "Rejected. bob rejected this change on"],
  ];
  it.each(CLOSED)("stops the dialog, and keeps it open to say why: %s", async (_, next, words) => {
    const change = await open();
    await begin(change);
    await event();
    await gate.request(CHANGE).json({ ...change, ...next });
    expect(dialog()).toContain(words);
    expect(dialog()).not.toContain("is enough");
    expect(el(TEST_IDS.keyConfirmationConfirm)).toBeNull();
    expect(gate.prompts).toHaveLength(0);
    await press(TEST_IDS.keyConfirmationClose);
    expect(el(TEST_IDS.proposalRejectButton)).toBeNull();
  });

  it.each(CLOSED)("opens no dialog when the gate's answer comes after it: %s", async (_, next) => {
    const change = await open();
    await press(TEST_IDS.proposalRejectButton);
    await event();
    await gate.request(CHANGE).json({ ...change, ...next });
    await gate.request(BEGIN, "POST").json(rejectOf(change));
    expect(dialog()).toBeNull();
    expect(error()).toBeNull();
  });

  it.each(CLOSED)("says so after a 409 to the signature, without a second line: %s", async (_, next, words) => {
    const change = await open();
    await (await send(change)).problem(409, "invalid_state", "resource state does not allow this operation");
    await gate.request(CHANGE).json({ ...change, ...next });
    expect(box()).toContain(words.split(". ")[0]);
    expect(error()).toBe(NOT_OPEN + LATEST);
    expect(el(TEST_IDS.proposalRejectButton)).toBeNull();
  });

  it("signs nothing once a read would sign another change", async () => {
    const change = await open();
    await begin(change);
    await event();
    await gate.request(CHANGE).json({ ...change, digest: "e".repeat(43) });
    expect(dialog()).toContain("What this page shows has changed. Close this and reload the page.");
    expect(el(TEST_IDS.keyConfirmationConfirm)).toBeNull();
    await press(TEST_IDS.keyConfirmationClose);
    expect(canReject()).toBe(false);
  });

  it("reads nothing while the key prompt is open", async () => {
    const change = await open();
    await begin(change);
    await press(TEST_IDS.keyConfirmationConfirm);
    await event("proposal.rejected");
    expect(gate.waiting(CHANGE)).toHaveLength(0);
    await press(TEST_IDS.keyConfirmationClose);
    await gate.request(CHANGE).json({ ...change, ...REJECTED(BOB) });
    expect(box()).toContain("bob rejected this change on");
  });

  it("says that it may be old in the dialog too", async () => {
    const change = await open();
    await begin(change);
    await event();
    await gate.request(CHANGE).problem(500, "internal");
    expect(dialog()).toContain("Couldn't check for changes. The gate checks again when you sign.");
  });

  it("keeps Refresh off until the gate has answered, and forgets the start with Refresh after that", async () => {
    const change = await open();
    await press(TEST_IDS.proposalRejectButton);
    expect(buttonNamed(gate.page, "Refresh")!.hasAttribute("disabled")).toBe(true);
    await gate.request(BEGIN, "POST").json(rejectOf(change));
    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    expect(dialog()).toBeNull();
    await gate.request(CHANGE).json(change);
    expect(dialog()).toBeNull();
    expect(canReject()).toBe(true);
  });

  it("finishes a signature that was sent before the dialog was closed", async () => {
    const change = await open();
    const sent = await send(change);
    await press(TEST_IDS.keyConfirmationClose);
    expect(dialog()).toBeNull();
    expect(text(TEST_IDS.proposalRejectButton)).toBe("Sending your signature…");
    expect(canReject()).toBe(false);
    await sent.json({ ...change, ...REJECTED(PERSON_ID) });
    expect(box()).toContain("alice rejected this change on");
  });
});

describe("S-379-5 the plain words before signing", () => {
  it("says that the key rejects it and doesn't approve it, before any key prompt", async () => {
    const change = await open();
    await begin(change);
    for (const sentence of [
      "Your key rejects this change. It doesn't approve it.",
      "One admin's reject is enough. After it, the change can't be approved or applied.",
      "Rejecting changes no rules, people or keys.",
      "Rejecting doesn't stop anyone from suggesting it again.",
      "If the gate accepts your signature, it is recorded as alice.",
    ]) {
      expect(dialog()).toContain(sentence);
    }
    expect(text(TEST_IDS.keyConfirmationConfirm)).toBe("Reject with your key");
    expect(gate.prompts).toHaveLength(0);
  });
});
