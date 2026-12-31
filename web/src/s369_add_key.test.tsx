/** S-369-1 to S-369-4: adding another key on My keys, through the real App. */
import { byTestId, click, findAll, miniWindow, visibleText } from "./testing/miniDom";
import { FakeGate, PERSON_ID } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AddKeyBeginResponse, PolicyView, Proposal, ProposalSummary } from "./api/client";
import { TEST_IDS } from "./testids";
import {
  at,
  beginAnswer,
  finished,
  fullRequest,
  KEY,
  KEY_WAITS,
  NEW_KEY,
  NOW,
  PENDING,
  REJECTION,
  request,
  REQUEST_ID,
  RESTART,
  rules,
  SYNCED_REFUSED,
  WINDOW,
} from "./testing/addKeyFacts";
import { BOB } from "./testing/readFactRows";

const BEGIN = "/keys/add/begin";
const CONFIRM = "/keys/add/confirm";
const FINISH = "/keys/add/finish";
const REQUEST = `/proposals/${REQUEST_ID}`;
const START_AGAIN = "Choose Add another key to start again.";
const GO_ON = "Choose Add another key to go on.";
const CHECKING = "Checking whether your new key was added…";
const WAIT = "With the current rules, a new key can't release or approve until 24 hours after you add it.";
const PEOPLE = {
  items: [
    { person_id: PERSON_ID, github_login: "alice", roles: ["admin"] },
    { person_id: BOB, github_login: "ben", roles: ["admin"] },
  ],
};

let gate: FakeGate;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
  gate = new FakeGate();
});
afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const byId = (id: string) => byTestId(gate.page, id);
const press = (id: string) => gate.act(() => click(byId(id)));
const wait = (ms: number) => gate.act(() => vi.advanceTimersByTime(ms));
const text = (id: string) => (byId(id) ? visibleText(byId(id)!) : null);
/** What a screen reader is told about adding a key, on the page. */
const status = () => text(TEST_IDS.addKeyStatus);
const alerts = () =>
  findAll(gate.page, (el) => el.getAttribute("role") === "alert").map((el) => visibleText(el));
const step1 = () => text(TEST_IDS.keyConfirmation);
const step2 = () => text(TEST_IDS.addKeyDialog);
const panel = () => text(TEST_IDS.addKeyRequest);
const posts = (path: string) => gate.waiting(path, "POST");
const addIsOff = () => byId(TEST_IDS.keysAddButton)!.getAttribute("aria-disabled") === "true";
const CLAIM = /Your new key was added|This key is already on your account/;

async function open(policy: PolicyView = rules({ enrollment_delay_seconds: 0 })): Promise<void> {
  await gate.open("/keys");
  await gate.request("/keys").json({ items: [KEY] });
  await gate.request("/policy").json(policy);
}
async function add(answer: AddKeyBeginResponse = beginAnswer(), policy?: PolicyView): Promise<void> {
  await press(TEST_IDS.keysAddButton);
  for (const read of gate.waiting("/policy")) {
    await read.json(policy ?? rules({ enrollment_delay_seconds: 0 }));
  }
  await gate.request(BEGIN, "POST").json(answer);
}
/** begin's answer when someone else, or time, is still needed. */
const waiting = (change: Partial<ProposalSummary> = {}): AddKeyBeginResponse => ({
  proposal: request({ ...PENDING, ...change }),
});
async function toStep2(policy?: PolicyView): Promise<void> {
  await add(beginAnswer(), policy);
  await press(TEST_IDS.keyConfirmationConfirm);
  await gate.prompts.at(-1)!.touchKey();
  await gate.request(CONFIRM, "POST").json(WINDOW);
}
/** The new key is made and its POST waits for an answer. */
async function toFinish(policy?: PolicyView, newId?: string): Promise<void> {
  await toStep2(policy);
  await press(TEST_IDS.addKeyCreate);
  await gate.newKeyPrompts.at(-1)!.touchKey(newId);
}

describe("adding another key", () => {
  it("S-369-1 confirms with the session's key, then adds one key on the same page", async () => {
    const pendingRules = rules({}, { allow_synced_passkeys: false });
    await open(pendingRules);
    expect(gate.text).toContain(`If your rules need someone else to approve, that comes first. ${WAIT}`);
    await add(beginAnswer(PENDING), pendingRules);
    expect(step1()).toContain("First, confirm it's you");
    expect(step1()).toContain("Confirm with the key you signed in with. This lets you add one new key to your own account.");
    expect(step1()).toContain("Step 1 of 2. This step is open until 12:05 UTC.");
    expect(step1()).toContain("Your signature also approves this request. Yours is the only approval still missing.");
    // What the key signs is what the dialog shows.
    expect(byId(TEST_IDS.keyConfirmationSigns)!.textContent).toContain("RequestDigest");
    expect(byId(TEST_IDS.keyConfirmationSigns)!.textContent).toContain("key.enroll alice");
    expect(byId(TEST_IDS.keyConfirmationSigns)!.textContent).toContain(PERSON_ID);
    expect(gate.prompts).toHaveLength(0);
    await press(TEST_IDS.keyConfirmationConfirm);
    expect(step1()).toContain("Waiting for your key…");
    expect(gate.prompts).toMatchObject([{ digest: "RequestDigest", credentialId: "SessionKey" }]);
    await gate.prompts[0]!.touchKey();
    expect(step1()).toContain("Sending your signature…");
    expect(posts(CONFIRM)[0]!.body).toEqual({ assertion: { signed: "RequestDigest" } });
    await posts(CONFIRM)[0]!.json(WINDOW);

    expect(step1()).toBeNull();
    expect(step2()).toContain("Now add your new key");
    expect(step2()).toContain("Step 2 of 2. This step is open until 12:10 UTC. Use a key that isn't on your account yet.");
    expect(step2()).toContain("Your rules don't accept synced passkeys.");
    expect(step2()).toContain(WAIT);
    // The browser wants a click of its own for the second prompt.
    expect(gate.newKeyPrompts).toHaveLength(0);
    await press(TEST_IDS.addKeyCreate);
    expect(step2()).toContain("Waiting for your new key…");
    expect(gate.newKeyPrompts).toMatchObject([{ digest: "NewKeyChallenge", exclude: ["KeyOne"] }]);
    await gate.newKeyPrompts[0]!.touchKey();
    expect(step2()).toContain("Adding your new key…");
    expect(posts(FINISH)[0]!.body).toEqual({ attestation: { credential_id: "NewKey", made: "NewKeyChallenge" } });
    await posts(FINISH)[0]!.json(finished(NEW_KEY), 201);

    expect(step2()).toBeNull();
    expect(status()).toBe("Your new key was added.");
    // The gate's answer is enough: the table has the key without another read.
    expect(byId(TEST_IDS.keysTable)!.textContent).toContain("2026-12-28T12:00:00Z");
    expect((miniWindow.location as unknown as { pathname: string }).pathname).toBe("/keys");
    expect(gate.pending).toHaveLength(0);
    expect(addIsOff()).toBe(false);

    // When the request was approved before, the step signs only key.add, without a table of fields.
    await add();
    expect(status()).toBe("");
    expect(step1()).not.toContain("also approves this request");
    expect(byId(TEST_IDS.keyConfirmationSigns)!.textContent).toContain("AddDigest");
    expect(findAll(byId(TEST_IDS.keyConfirmationSigns)!, (el) => el.tagName === "TABLE").map((el) => el.textContent)).toEqual([]);
  });

  it("S-369-1 double clicks and reopening never send twice", async () => {
    await open();
    await gate.act(() => {
      click(byId(TEST_IDS.keysAddButton));
      click(byId(TEST_IDS.keysAddButton));
    });
    expect(posts(BEGIN)).toHaveLength(1);
    expect(byId(TEST_IDS.keysAddButton)!.textContent).toBe("Opening…");
    expect(addIsOff()).toBe(true);
    await press(TEST_IDS.keysAddButton);
    expect(posts(BEGIN)).toHaveLength(1);
    await posts(BEGIN)[0]!.json(beginAnswer());
    await press(TEST_IDS.keysAddButton);
    expect(posts(BEGIN)).toHaveLength(0);
    const twice = (id: string) =>
      gate.act(() => {
        const button = byId(id);
        click(button);
        click(button);
      });
    await twice(TEST_IDS.keyConfirmationConfirm);
    expect(gate.prompts).toHaveLength(1);
    await gate.prompts[0]!.touchKey();
    await press(TEST_IDS.keyConfirmationConfirm);
    expect(posts(CONFIRM)).toHaveLength(1);
    await posts(CONFIRM)[0]!.json(WINDOW);
    await twice(TEST_IDS.addKeyCreate);
    expect(gate.newKeyPrompts).toHaveLength(1);
    await gate.newKeyPrompts[0]!.touchKey();
    await press(TEST_IDS.addKeyCreate);
    expect(posts(FINISH)).toHaveLength(1);
    // Closed while the key is on its way: no other can be started.
    await press(TEST_IDS.addKeyClose);
    await press(TEST_IDS.keysAddButton);
    expect(posts(BEGIN)).toHaveLength(0);
    expect(posts(FINISH)).toHaveLength(1);
    expect(gate.newKeyPrompts).toHaveLength(1);
  });

  it.each([
    ["confirm", 403, "forbidden", "caller is not allowed", `No key was added this time. The gate refused this signature. ${START_AGAIN}`],
    ["confirm", 409, "invalid_state", RESTART, `No key was added this time. ${RESTART}`],
    ["finish", 409, "invalid_state", RESTART, `No key was added this time. ${RESTART}`],
  ] as const)(
    "S-369-2 a used, run out or replaced step adds nothing and says to start again: %s %i",
    async (step, code, name, detail, said) => {
      await open();
      if (step === "confirm") {
        await add();
        await press(TEST_IDS.keyConfirmationConfirm);
        await gate.prompts[0]!.touchKey();
        await gate.request(CONFIRM, "POST").problem(code, name, detail);
        expect(alerts()).toEqual([said]);
      } else {
        await toFinish();
        await gate.request(FINISH, "POST").problem(code, name, detail);
        await gate.request("/keys").json({ items: [KEY] });
        expect(status()).toBe(said);
      }
      expect(step1()).toBeNull();
      expect(step2()).toBeNull();
      // Nothing is retried; the button starts from the beginning.
      expect(gate.pending).toHaveLength(0);
      expect(addIsOff()).toBe(false);
      await add();
      expect(step1()).toContain("Step 1 of 2.");
      expect(gate.text).not.toContain("No key was added");
    },
  );

  it("S-369-2 closing aborts the prompt, and a key touched late sends nothing", async () => {
    gate.ignoreAbort = true;
    await open();
    await add();
    await press(TEST_IDS.keyConfirmationConfirm);
    await press(TEST_IDS.keyConfirmationClose);
    expect(gate.prompts[0]!.aborted).toBe(true);
    expect(status()).toBe(`No key was added this time. ${GO_ON}`);
    await gate.prompts[0]!.touchKey();
    expect(gate.pending).toHaveLength(0);
    expect(status()).toBe(`No key was added this time. ${GO_ON}`);

    await toStep2();
    expect(status()).toBe("");
    await press(TEST_IDS.addKeyCreate);
    await press(TEST_IDS.addKeyClose);
    expect(gate.newKeyPrompts[0]!.aborted).toBe(true);
    await gate.newKeyPrompts[0]!.touchKey();
    expect(gate.pending).toHaveLength(0);
    expect(status()).toBe(`No key was added this time. ${GO_ON}`);

    // A confirmation that was sent before closing opens nothing when it is answered late.
    await add();
    await press(TEST_IDS.keyConfirmationConfirm);
    await gate.prompts.at(-1)!.touchKey();
    const late = gate.request(CONFIRM, "POST");
    await press(TEST_IDS.keyConfirmationClose);
    await late.json(WINDOW);
    expect(step2()).toBeNull();
    expect(status()).toBe(`No key was added this time. ${GO_ON}`);

    // Leaving the page does the same.
    await toStep2();
    await press(TEST_IDS.addKeyCreate);
    await gate.act(() => miniWindow.open("/status"));
    await gate.act(() => miniWindow.dispatchEvent(new Event("popstate") as never));
    expect(gate.newKeyPrompts.at(-1)!.aborted).toBe(true);
    await gate.newKeyPrompts.at(-1)!.touchKey();
    expect(posts(FINISH)).toHaveLength(0);
  });

  it("S-369-2 a cancelled prompt keeps the step open", async () => {
    await open();
    await add();
    await press(TEST_IDS.keyConfirmationConfirm);
    await gate.prompts[0]!.cancel();
    expect(step1()).toContain("Nothing was signed. The key prompt was cancelled or timed out.");
    await press(TEST_IDS.keyConfirmationConfirm);
    await gate.prompts[1]!.touchKey();
    await gate.request(CONFIRM, "POST").json(WINDOW);
    await press(TEST_IDS.addKeyCreate);
    await gate.newKeyPrompts[0]!.cancel();
    expect(step2()).toContain("No key was added this time. The prompt was cancelled or timed out. Try again when you're ready.");
    await press(TEST_IDS.addKeyCreate);
    expect(step2()).not.toContain("No key was added");
    await gate.newKeyPrompts[1]!.fail("already_registered", "x");
    expect(step2()).toContain("No key was added this time. This key is already on your account. Use a different one.");
    await press(TEST_IDS.addKeyCreate);
    await gate.newKeyPrompts[2]!.fail("unavailable", "This browser can't use passkeys here.");
    expect(step2()).toContain("No key was added this time. This browser can't use passkeys here.");
    expect(gate.pending).toHaveLength(0);
  });

  const enroll = request().action as Record<string, unknown>;
  const OTHER = "This browser is now signed in as someone else. Reload this page.";
  const MISMATCH = "The gate's answer doesn't match your request, so your key wasn't asked to sign it.";
  const options = beginAnswer(PENDING).confirm!.options;
  it.each([
    ["another person", beginAnswer({ action: { ...enroll, person_id: BOB } as never }), OTHER],
    ["another person, no dialog to show", waiting({ action: { ...enroll, person_id: BOB } as never }), OTHER],
    ["another org", beginAnswer({ action: { ...enroll, org: "other" } as never }), OTHER],
    ["another action", beginAnswer({ action: { ...enroll, action: "person.add" } as never }), MISMATCH],
    ["another digest", beginAnswer(PENDING, { options: { ...options, challenge: "Other" } }), MISMATCH],
    ["another text", beginAnswer(PENDING, { display: "release" }), MISMATCH],
    ["a request that is over", beginAnswer({ status: "rejected" }), MISMATCH],
    ["no key named", beginAnswer({}, { options: { ...options, allow_credential_ids: [] } }), MISMATCH],
  ])("S-369-2 an answer for another person or another digest opens no dialog: %s", async (_name, answer, said) => {
    await open();
    await add(answer);
    expect(step1()).toBeNull();
    expect(panel()).toBeNull();
    expect(alerts()).toEqual([said]);
    expect(gate.prompts).toHaveLength(0);
    expect(gate.pending).toHaveLength(0);
  });

  it("S-369-2 a step past its time opens no prompt", async () => {
    await open();
    await add();
    // The clock jumps, as after sleep: the click comes before the timer.
    vi.setSystemTime(NOW + 5 * 60_000);
    await press(TEST_IDS.keyConfirmationConfirm);
    expect(gate.prompts).toHaveLength(0);
    expect(step1()).toBeNull();
    expect(status()).toBe(`This step was open until 12:05 UTC. ${START_AGAIN}`);

    vi.setSystemTime(NOW);
    await toStep2();
    await wait(10 * 60_000 - 1);
    expect(step2()).not.toBeNull();
    await wait(1);
    expect(step2()).toBeNull();
    expect(status()).toBe(`This step was open until 12:10 UTC. ${START_AGAIN}`);
    expect(gate.newKeyPrompts).toHaveLength(0);

    // An open prompt isn't cut off: the gate decides about what it gives.
    vi.setSystemTime(NOW);
    await add();
    await press(TEST_IDS.keyConfirmationConfirm);
    await wait(6 * 60_000);
    expect(step1()).not.toBeNull();
    expect(gate.prompts[1]!.aborted).toBe(false);
  });

  it("S-369-2 a lost confirm answer says so and starts again with begin", async () => {
    await open();
    for (const lose of ["drop", "500", "late"] as const) {
      await add();
      await press(TEST_IDS.keyConfirmationConfirm);
      await gate.prompts.at(-1)!.touchKey();
      const sent = gate.request(CONFIRM, "POST");
      await (lose === "drop" ? sent.drop() : lose === "500" ? sent.problem(500, "internal") : wait(60_000));
      expect(alerts()).toEqual([
        `No key was added this time, but we couldn't confirm that your signature arrived. ${GO_ON}`,
      ]);
      expect(step1()).toBeNull();
      expect(gate.pending).toHaveLength(0);
    }
    // The gate had it: the approval stands, and only key.add is signed now.
    await add();
    expect(alerts()).toEqual([]);
    expect(step1()).not.toContain("also approves this request");
  });

  it.each(["begin", "confirm", "finish", "the list after finish", "the request"])(
    "S-369-2 a session that ended asks for sign-in and claims nothing: %s",
    async (call) => {
      await open();
      const end = (path: string, method = "GET") => gate.request(path, method).problem(401, "unauthenticated");
      if (call === "begin") {
        await press(TEST_IDS.keysAddButton);
        await end(BEGIN, "POST");
      } else if (call === "confirm") {
        await add();
        await press(TEST_IDS.keyConfirmationConfirm);
        await gate.prompts[0]!.touchKey();
        await end(CONFIRM, "POST");
      } else if (call === "the request") {
        await add(waiting());
        await press(TEST_IDS.keysRefreshButton);
        await gate.request("/keys").json({ items: [KEY] });
        await end(REQUEST);
      } else {
        await toFinish();
        if (call === "finish") {
          await end(FINISH, "POST");
        } else {
          await gate.request(FINISH, "POST").drop();
          await end("/keys");
        }
      }
      expect(byId(TEST_IDS.keys)).toBeNull();
      expect(gate.text).toContain("Sign in");
      expect(gate.text).not.toMatch(CLAIM);
      expect(gate.text).not.toMatch(/No key was added|couldn't/);
      expect(step1() ?? step2() ?? panel()).toBeNull();
      expect(gate.waiting("/keys")).toHaveLength(0);
    },
  );

  it("S-369-3 waits for approval and time, then goes on; the new key's wait is shown", async () => {
    await open();
    await add(waiting({ applies_at: at(60) }));
    expect(step1()).toBeNull();
    expect(panel()).toContain("Your request needs approval first.");
    expect(panel()).toContain("0 of 1 admins have approved it. It runs out 2026-12-29 12:00 UTC.");
    expect(panel()).toContain("If your rules let you approve changes and you haven't signed it yet, you can sign it there too.");
    expect(byId(TEST_IDS.addKeyRequestLink)!.getAttribute("href")).toBe(REQUEST);

    const refresh = async (proposal: Proposal) => {
      await press(TEST_IDS.keysRefreshButton);
      await gate.request("/keys").json({ items: [KEY] });
      await gate.request("/policy").json(rules());
      await gate.request(REQUEST).json(proposal);
    };
    await refresh(fullRequest({ status: "approved", applies_at: at(60) }, [BOB]));
    expect(panel()).toContain("Approved, but not in effect yet.");
    expect(panel()).toContain("It takes effect after 2026-12-28 13:00 UTC.");
    expect(byId(TEST_IDS.addKeyRequestLink)).toBeNull();
    vi.setSystemTime(NOW + 61 * 60_000);
    await refresh(fullRequest({ status: "approved", applies_at: at(60) }, [BOB]));
    expect(panel()).toContain("The gate checks about once a minute.");
    // begin decides, not the panel, which may be old by now.
    vi.setSystemTime(NOW);
    await toFinish();
    expect(panel()).toBeNull();
    // The rules on the page said no wait; the gate's answer about this key counts.
    expect(gate.text).not.toContain(WAIT);
    await gate.request(FINISH, "POST").json(finished({ ...NEW_KEY, usable_after: at(24 * 60) }), 201);
    expect(status()).toBe(
      "Your new key was added. It can't release or approve before 2026-12-29 12:00 UTC, because your rules make new keys wait.",
    );
    expect(gate.text).toContain("Not yet usable until");
  });

  it("S-369-3 begin's answer doesn't say who approved, so nobody is told that they can still sign", async () => {
    const ONE_OF_TWO = { quorum: { required_people: 2, approved_people: 1, satisfied: false } };
    const answer = waiting(ONE_OF_TWO);
    expect(answer.proposal).not.toHaveProperty("approvals");
    const said =
      "Your request needs approval first. 1 of 2 admins have approved it. It runs out 2026-12-29 12:00 UTC. " +
      "Once it is approved, choose Add another key here to go on. " +
      "If your rules let you approve changes and you haven't signed it yet, you can sign it there too. Open the request";
    const shown = () => panel()!.replace(/\s+/g, " ").trim();
    await open();
    // Alice, an admin, asked and signed. She comes back and asks again.
    await add(answer);
    expect(shown()).toBe(said);
    // A Refresh does say who approved. The sentence was true and stays, whoever it was.
    for (const approver of [PERSON_ID, BOB]) {
      await press(TEST_IDS.keysRefreshButton);
      await gate.request("/keys").json({ items: [KEY] });
      await gate.request("/policy").json(rules());
      expect(shown()).toBe(`${said} Checking your request…`);
      await gate.request(REQUEST).json(fullRequest({ ...PENDING, ...ONE_OF_TWO }, [approver]));
      expect(shown()).toBe(said);
    }
  });

  it("S-369-3 the panel after a failed Refresh, a rejection and an expiry", async () => {
    gate.holdPeople = true;
    await open();
    await add(waiting());
    const read = async () => {
      await press(TEST_IDS.keysRefreshButton);
      await gate.request("/keys").json({ items: [KEY] });
      expect(panel()).toContain("Checking your request…");
      return gate.request(REQUEST);
    };
    const STALE = "Couldn't refresh. This may be out of date. Use Refresh.";
    for (const fail of ["500", "drop", "late"] as const) {
      const sent = await read();
      await (fail === "500" ? sent.problem(500, "internal") : fail === "drop" ? sent.drop() : wait(60_000));
      expect(panel()).toContain("0 of 1 admins have approved it.");
      expect(panel()).toContain(STALE);
      expect(panel()).not.toContain("Checking your request…");
    }
    await (await read()).problem(500, "chain_invalid");
    expect(panel()).toContain(STALE);
    expect(panel()).toContain("Don't release anything");

    // An older answer never replaces a newer one.
    const older = await read();
    await read();
    await gate.waiting(REQUEST)[1]!.json(fullRequest({ status: "rejected", rejection: REJECTION }));
    await older.json(fullRequest(PENDING));
    expect(panel()).toContain("An admin rejected this change on 2026-12-28T11:50:00Z.");
    expect(panel()).toContain("Add another key opens a new request.");
    expect(panel()).not.toContain(STALE);
    expect(panel()).not.toContain("Don't release anything");
    await gate.waiting("/people").at(-1)!.json(PEOPLE);
    expect(panel()).toContain("ben rejected this change on 2026-12-28T11:50:00Z.");
    await (await read()).json(fullRequest({ status: "expired" }));
    expect(panel()).toContain("This request can't be used any more.");
    await (await read()).json(fullRequest());
    expect(panel()).toContain("Your request was approved.");
    expect(panel()).toContain(GO_ON);

    // A read that is still open can't bring the old request back.
    const late = await read();
    await add();
    await late.json(fullRequest());
    expect(panel()).toBeNull();
  });

  it.each([
    ["403", 403, "forbidden", SYNCED_REFUSED],
    ["400", 400, "invalid_parameter", "invalid parameter"],
    ["409 conflict", 409, "conflict", "resource conflict"],
    ["409 invalid_state", 409, "invalid_state", RESTART],
    ["500", 500, "internal", "internal"],
    ["500 chain_invalid", 500, "chain_invalid", "x"],
    ["no answer", 0, "", ""],
  ] as const)("S-369-4 says nothing about the new key until the key list answered: %s", async (_name, code, name, detail) => {
    const fail = async () => {
      const sent = gate.request(FINISH, "POST");
      await (code === 0 ? sent.drop() : sent.problem(code, name, detail));
      expect(step2()).toContain(CHECKING);
      expect(step2()).toContain("Checking your keys…");
      expect(gate.text).not.toMatch(CLAIM);
      expect(gate.text).not.toMatch(/No key was added|couldn't/);
    };
    await open();
    await toFinish();
    await fail();
    await gate.request("/keys").problem(500, "internal");
    const unchecked = "We couldn't check whether your new key was added. Use Refresh to check again.";
    expect(step2()).toBeNull();
    expect(status()).toContain(unchecked);
    expect(status()!.includes("Don't release anything")).toBe(name === "chain_invalid");
    // It stays until a Refresh works, and that one decides.
    await press(TEST_IDS.keysRefreshButton);
    await gate.request("/keys").drop();
    expect(status()).toContain(unchecked);
    await press(TEST_IDS.keysRefreshButton);
    await gate.request("/keys").json({ items: [KEY, NEW_KEY] });
    expect(status()).toBe(code === 409 && name === "conflict" ? "This key is already on your account." : "Your new key was added.");

    // Found in the first read.
    await toFinish(undefined, "Second");
    await fail();
    await gate.request("/keys").json({ items: [KEY, { ...NEW_KEY, credential_id: "Second" }] });
    expect(step2()).toBeNull();
    expect(status()).toMatch(CLAIM);

    // Not found: a refused key leaves the step open for another one.
    await toFinish(undefined, "Third");
    await fail();
    await gate.request("/keys").json({ items: [KEY] });
    const stays = code === 403 || code === 400 || name === "conflict";
    if (stays) {
      expect(step2()).toContain("No key was added this time.");
      await press(TEST_IDS.addKeyCreate);
      expect(step2()).not.toContain("No key was added");
      await gate.newKeyPrompts.at(-1)!.touchKey("Fourth");
      expect(gate.request(FINISH, "POST").body).toMatchObject({ attestation: { credential_id: "Fourth" } });
      await gate.request(FINISH, "POST").json(finished({ ...NEW_KEY, credential_id: "Fourth" }), 201);
      expect(status()).toBe("Your new key was added.");
    } else {
      expect(step2()).toBeNull();
      expect(status()).toContain(
        name === "invalid_state" ? "No key was added this time." : "It wasn't on your account when we checked.",
      );
    }
  });

  it("S-369-4 a 201 about another key counts as no answer", async () => {
    for (const credential of [{ ...NEW_KEY, credential_id: "Else" }, { ...NEW_KEY, person: { person_id: BOB, github_login: "ben" } }]) {
      await gate.close();
      gate = new FakeGate();
      await open();
      await toFinish();
      await gate.request(FINISH, "POST").json(finished(credential), 201);
      expect(step2()).toContain(CHECKING);
      await gate.request("/keys").json({ items: [KEY] });
      expect(status()).toContain("We couldn't confirm that your new key was added.");
    }
  });

  it("S-369-4 an older key list can't undo a newer answer", async () => {
    await open();
    await press(TEST_IDS.keysRefreshButton);
    const old = gate.request("/keys");
    await toFinish();
    await gate.request(FINISH, "POST").json(finished(NEW_KEY), 201);
    expect(status()).toBe("Your new key was added.");
    const rows = () => findAll(byId(TEST_IDS.keysTable)!, (el) => el.tagName === "TR").length;
    const withNew = rows();
    await old.json({ items: [KEY] });
    expect(rows()).toBe(withNew);
    // The read it replaced is made again.
    await gate.request("/keys").json({ items: [KEY, NEW_KEY] });
    expect(rows()).toBe(withNew);

    // A list asked for before finish ended can't say that the key is missing.
    await press(TEST_IDS.keysRefreshButton);
    const before = gate.request("/keys");
    await toFinish(undefined, "Second");
    await gate.request(FINISH, "POST").drop();
    await before.json({ items: [KEY] });
    expect(step2()).toContain(CHECKING);
    await gate.request("/keys").json({ items: [KEY] });
    expect(status()).toContain("It wasn't on your account when we checked.");
    // The gate was still working on it: a later list corrects the sentence.
    await press(TEST_IDS.keysRefreshButton);
    await gate.request("/keys").json({ items: [KEY, { ...NEW_KEY, credential_id: "Second" }] });
    expect(status()).toBe("Your new key was added.");
    // Revoked since: the table says so, and nothing calls it added.
    await press(TEST_IDS.keysRefreshButton);
    await gate.request("/keys").json({
      items: [KEY, { ...NEW_KEY, credential_id: "Second", status: "revoked", revoked_at: at(1) }],
    });
    expect(status()).toBe("");
  });

  it.each([
    ["step 1 closed", "status", `No key was added this time. ${GO_ON}`],
    ["step 2 closed", "status", `No key was added this time. ${GO_ON}`],
    ["step 2 prompt cancelled", "step 2", "No key was added this time. The prompt was cancelled"],
    ["confirm 403", "alert", "No key was added this time. The gate refused this signature."],
    ["confirm 409", "alert", `No key was added this time. ${RESTART}`],
    ["confirm lost", "alert", "No key was added this time, but we couldn't confirm that your signature arrived."],
    ["begin lost", "alert", "Can't reach the gate."],
    ["the new key refused", "step 2", `No key was added this time. ${SYNCED_REFUSED}`],
  ] as const)("S-369-4 a key whose answer was lost stays open while another try fails: %s", async (how, where, said) => {
    const UNREAD = "About an earlier try: We couldn't check whether your new key was added. Use Refresh to check again.";
    const LATER = { ...NEW_KEY, credential_id: "Later" };
    await open();
    await toFinish();
    // The gate adds the key, but neither its answer nor the list arrives.
    await gate.request(FINISH, "POST").drop();
    await gate.request("/keys").drop();
    expect(status()).toBe(UNREAD.replace("About an earlier try: ", ""));

    if (how === "begin lost") {
      await press(TEST_IDS.keysAddButton);
      expect(status()).toBe(UNREAD);
      await gate.request(BEGIN, "POST").drop();
    } else if (/^step 2|refused/.test(how)) {
      await toStep2();
      expect(status()).toBe(UNREAD);
      await press(TEST_IDS.addKeyCreate);
      if (how === "the new key refused") {
        await gate.newKeyPrompts.at(-1)!.touchKey("Second");
        await gate.request(FINISH, "POST").problem(403, "forbidden", SYNCED_REFUSED);
        await gate.request("/keys").json({ items: [KEY] });
      } else {
        await (how === "step 2 closed" ? press(TEST_IDS.addKeyClose) : gate.newKeyPrompts.at(-1)!.cancel());
      }
    } else {
      await add();
      expect(status()).toBe(UNREAD);
      if (how === "step 1 closed") {
        await press(TEST_IDS.keyConfirmationClose);
      } else {
        await press(TEST_IDS.keyConfirmationConfirm);
        await gate.prompts.at(-1)!.touchKey();
        const sent = gate.request(CONFIRM, "POST");
        await (how === "confirm lost"
          ? sent.drop()
          : how === "confirm 403"
            ? sent.problem(403, "forbidden", "no")
            : sent.problem(409, "invalid_state", RESTART));
      }
    }
    expect(where === "status" ? status() : where === "alert" ? alerts().join() : step2()).toContain(said);
    // Nothing on the page says that the account has no new key.
    expect(gate.text).not.toMatch(/No key was added(?! this time)/);
    expect(status()).toContain(
      how === "the new key refused"
        ? "About an earlier try: We couldn't confirm that your new key was added. It wasn't on your account when we checked."
        : UNREAD,
    );
    // A list that has the key settles it, also behind an open dialog.
    await press(TEST_IDS.keysRefreshButton);
    await gate.request("/keys").json({ items: [KEY, NEW_KEY] });
    expect(status()).toContain("About an earlier try: Your new key was added.");
    if (step2()) {
      await press(TEST_IDS.addKeyClose);
    }
    // Settled: the next try starts without it.
    await toFinish(undefined, "Later");
    expect(status()).toBe("");
    await gate.request(FINISH, "POST").json(finished(LATER), 201);
    expect(status()).toBe("Your new key was added.");
  });

  it("S-369-4 a key that was refused earlier isn't mixed up with the one just added", async () => {
    await open();
    await toFinish(undefined, "Refused");
    await gate.request(FINISH, "POST").problem(403, "forbidden", SYNCED_REFUSED);
    await gate.request("/keys").drop();
    await toFinish();
    await gate.request(FINISH, "POST").json(finished(NEW_KEY), 201);
    expect(status()).toContain("About an earlier try: We couldn't check whether your new key was added.");
    await gate.request("/keys").json({ items: [KEY, NEW_KEY] });
    expect(status()).toMatch(/^About an earlier try: No key was added then\.\s*Your new key was added\.$/);
  });

  it("S-369-4 closing while the key is sent still shows the result", async () => {
    await open();
    await toFinish();
    await press(TEST_IDS.addKeyClose);
    expect(step2()).toBeNull();
    expect(status()).toBe("Adding your new key…");
    expect(addIsOff()).toBe(true);
    await gate.request(FINISH, "POST").json(finished(NEW_KEY), 201);
    expect(status()).toBe("Your new key was added.");
    expect(addIsOff()).toBe(false);

    await toFinish(undefined, "Second");
    await press(TEST_IDS.addKeyClose);
    await gate.request(FINISH, "POST").problem(403, "forbidden", SYNCED_REFUSED);
    expect(status()).toBe(CHECKING);
    await gate.request("/keys").json({ items: [KEY, NEW_KEY] });
    expect(step2()).toBeNull();
    expect(status()).toContain(`No key was added this time. ${SYNCED_REFUSED}`);
    expect(addIsOff()).toBe(false);
  });

  it("S-369-1 slow or failed key, rules or people reads don't stop adding, and claim nothing", async () => {
    gate.holdPeople = true;
    await gate.open("/keys");
    expect(gate.text).toContain("Loading keys…");
    await press(TEST_IDS.keysAddButton);
    await gate.request(BEGIN, "POST").json(beginAnswer());
    expect(step1()).toContain("Step 1 of 2.");
    await press(TEST_IDS.keyConfirmationConfirm);
    await gate.prompts[0]!.touchKey();
    await gate.request(CONFIRM, "POST").json(WINDOW);
    // The rules aren't known, so nothing is said about them.
    expect(step2()).not.toMatch(/synced passkeys|With the current rules/);
    for (const read of [...gate.waiting("/policy"), ...gate.waiting("/people"), ...gate.waiting("/keys")]) {
      await read.problem(500, "internal");
    }
    expect(step2()).not.toMatch(/synced passkeys|With the current rules/);
    expect(gate.text).not.toMatch(/Usable now|at least two keys/);
    await press(TEST_IDS.addKeyCreate);
    await gate.newKeyPrompts[0]!.touchKey();
    await gate.request(FINISH, "POST").json(finished(NEW_KEY), 201);
    expect(status()).toBe("Your new key was added.");
    // One key isn't the list: the page reads it instead of showing a table with only that key.
    expect(byId(TEST_IDS.keysTable)).toBeNull();
    await gate.request("/keys").json({ items: [KEY, NEW_KEY] });
    expect(byId(TEST_IDS.keysTable)).not.toBeNull();
    expect(status()).toBe("Your new key was added.");
  });

  it.each([
    ["the key still waits", 409, "invalid_state", KEY_WAITS, KEY_WAITS],
    ["refused", 403, "forbidden", "caller is not allowed", "caller is not allowed"],
    ["500", 500, "internal", "secret", "The gate had an error."],
    ["chain_invalid", 500, "chain_invalid", "x", "The gate's event log failed its check. Don't release anything until an admin has looked at it."],
    ["lost", 0, "", "", "Can't reach the gate."],
  ] as const)("S-369-2 begin refused or lost opens no dialog: %s", async (_name, code, name, detail, said) => {
    await open();
    await press(TEST_IDS.keysAddButton);
    const sent = gate.request(BEGIN, "POST");
    await (code === 0 ? sent.drop() : sent.problem(code, name, detail));
    expect(step1()).toBeNull();
    expect(alerts()).toEqual([said]);
    expect(posts(BEGIN)).toHaveLength(0);
    expect(addIsOff()).toBe(false);
  });
});
