/**
 * S-436-2 to S-436-6: denying a pull request on its page, through the real App. The random
 * walk (s419_random_steps.test.tsx) checks every sentence against what the page was told;
 * here are the refusals, the answer check, and each source that can fail.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DenyBeginResponse, DenyView, ExplainHold, PRDetail } from "./api/client";
import { encodeBase64Url } from "./lib/base64url";
import { TEST_IDS } from "./testids";
import { FakeGate, PERSON_ID } from "./testing/gate";
import { byTestId, click, findAll, typeInto, visibleText } from "./testing/miniDom";
import {
  BOB,
  CONTENT,
  DECISION,
  DENIED,
  DENY,
  DETAIL,
  EXPLAIN,
  RELEASE,
  RELEASE_REQUEST,
  ROWS_NOW,
} from "./testing/readFactRows";

const PR = "/prs/acme/app/7";
const BEGIN = `${PR}/deny/begin`;
const FINISH = `${PR}/deny/finish`;
const REASON = "It logs the token.";
const RELEASED_BY_BOB = `Released: a person released this decision with a key (by ${BOB} at 2026-12-28T11:00:00Z).`;
const ID = "ab".repeat(32);
const NO_DENIES: DenyView = { state: "none", needed: 0, people: 0, items: [] };

type ViewerDenyState = NonNullable<PRDetail["viewer_deny"]>["state"];
type Change = Partial<NonNullable<PRDetail["decision"]>>;

function detailOf(change: Change = {}, viewer: ViewerDenyState | null = "can_deny", rest: Partial<PRDetail> = {}): PRDetail {
  const decision = { ...DETAIL.decision!, ...change };
  return { ...DETAIL, denies: decision.denies, decision, viewer_deny: viewer && { state: viewer }, ...rest };
}
const HELD = detailOf();
const PASSED = detailOf({ status: "approved", passes: true });
const RELEASED = detailOf({ status: "held", passes: true });

/** The deny that BEGUN starts, as the gate lists it afterwards. */
const MINE = { ...DENY, deny_id: ID, person_id: PERSON_ID, reason: REASON, pr: 7, overruled: false };
const viewOf = (needed: number): DenyView => ({
  state: needed === 1 ? "stops" : "below",
  needed,
  people: 1,
  items: [{ ...MINE, head_sha: DETAIL.decision!.head_sha }],
});
const deniedPage = (needed = 1): PRDetail => detailOf({ denies: viewOf(needed) }, "already_denied");

const { overrules: _, ...signed } = RELEASE_REQUEST.action;
const BEGUN: DenyBeginResponse = {
  deny_id: ID,
  action: { ...signed, action: "deny", reason: REASON },
  display: "deny action",
  needed: 1,
  expires_at: "2026-12-28T12:05:00Z",
  options: {
    challenge: encodeBase64Url(new Uint8Array(32).fill(0xab)),
    rp_id: "gate.example.com",
    timeout_ms: 60_000,
    user_verification: "required",
    allow_credential_ids: ["AAAA", "BBBB"],
  },
};
const SUCCESS = { conclusion: "success" as const, check_run_id: 1, seq: 16 };
const RECORDED = { deny_id: ID, seq: 30, at: "2026-12-28T12:00:00Z" };

let gate: FakeGate;
beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: ROWS_NOW });
  gate = new FakeGate();
});
afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const byId = (id: string) => byTestId(gate.page, id);
const press = (id: string) => gate.act(() => click(byId(id)));
const box = () => visibleText(byId(TEST_IDS.releasePanel)!);
const denyButton = () => byId(TEST_IDS.denyStartButton);
const field = () => byId(TEST_IDS.denyReason);
const step1 = () => (byId(TEST_IDS.denyDialog) ? visibleText(byId(TEST_IDS.denyDialog)!) : null);
const step2 = () => (byId(TEST_IDS.keyConfirmation) ? visibleText(byId(TEST_IDS.keyConfirmation)!) : null);
const error = () => visibleText(byId(TEST_IDS.denyDialog)!).split("\n").slice(-2)[0];
const value = () => (field() as unknown as { value: string }).value;
const off = (id: string) => byId(id)!.hasAttribute("disabled");
const type = (text: string) => gate.act(() => typeInto(field(), text));
const event = (name: string) => gate.event(name, (ms) => vi.advanceTimersByTimeAsync(ms));
const later = (ms: number) =>
  gate.act(() => {
    vi.advanceTimersByTime(ms);
  });
const banner = () => visibleText(byId(TEST_IDS.prSummary)!);
const badge = () =>
  findAll(gate.page, (el) => el.getAttribute("class")?.includes("status-badge-label") ?? false)[0]!.textContent;

type Hint = ExplainHold | null;
const hintOf = (detail: PRDetail, change: Partial<ExplainHold> = {}): ExplainHold => ({
  ...EXPLAIN,
  denies: detail.denies,
  outcome: detail.decision?.passes === true ? "approved" : "held",
  passes: detail.decision?.passes === true,
  held: detail.decision?.passes === false,
  ...change,
});

async function answerPage(detail: PRDetail, hint: Hint = hintOf(detail)): Promise<void> {
  await gate.request(PR).json(detail);
  const explain = gate.request(`${PR}/explain`);
  await (hint ? explain.json(hint) : explain.problem(500, "internal"));
  for (const read of gate.waiting(`${PR}/content`)) {
    await read.json(CONTENT);
  }
}
async function openPage(detail: PRDetail = HELD, hint?: Hint): Promise<void> {
  await gate.open(PR);
  await answerPage(detail, hint);
}
async function askToDeny(reason = REASON): Promise<void> {
  await press(TEST_IDS.denyStartButton);
  await type(reason);
  await press(TEST_IDS.denyContinue);
}
async function toKey(detail: PRDetail = HELD, begun = BEGUN, hint?: Hint): Promise<void> {
  await openPage(detail, hint);
  await askToDeny();
  await gate.request(BEGIN, "POST").json(begun);
}
async function send(...from: Parameters<typeof toKey>): Promise<void> {
  await toKey(...from);
  await press(TEST_IDS.keyConfirmationConfirm);
  await gate.prompts.at(-1)!.touchKey();
}

describe("S-436-2 who can deny, and what", () => {
  it.each<[string, PRDetail, Hint | undefined]>([
    ["passed", PASSED, undefined],
    ["released", RELEASED, { ...hintOf(RELEASED), viewer: null as never, summary: RELEASED_BY_BOB }],
    ["worked on it", HELD, hintOf(HELD, { viewer: "worked_on_pr" })],
    ["authors unknown", HELD, hintOf(HELD, { viewer: "authors_unknown" })],
    ["can't check who can release", HELD, null],
    ["the gate couldn't check it", detailOf({ valid: false }), undefined],
  ])("%s: a deny goes through", async (_, detail, hint) => {
    await openPage(detail, hint);
    expect(box()).toContain("Deny");
    await askToDeny();
    expect(gate.request(BEGIN, "POST").body).toEqual({ reason: REASON });
    await gate.request(BEGIN, "POST").json(BEGUN);
    await press(TEST_IDS.keyConfirmationConfirm);
    const prompt = gate.prompts.at(-1)!;
    expect(prompt.digest).toBe(BEGUN.options.challenge);
    expect(prompt.credentialIds).toEqual(["AAAA", "BBBB"]);
    await prompt.touchKey();
    expect(gate.request(FINISH, "POST").body).toEqual({ assertion: { signed: BEGUN.options.challenge } });
    await gate.request(FINISH, "POST").json(RECORDED);
    expect(box()).toBe("Your deny is recorded\nUse Refresh to see what it changed.\nRefresh");
    expect(badge()).toBe("Deny recorded");
    await answerPage(deniedPage());
    expect(visibleText(gate.page)).toContain("Denied by alice");
    expect(denyButton()).toBeNull();
  });

  it.each<[string, PRDetail]>([
    ...(["already_denied", "not_on_release_list", "key_refused", "key_waiting", "deny_limit", "no_base_branch", "new_state"] as const).map(
      (state): [string, PRDetail] => [state, detailOf({}, state as ViewerDenyState)],
    ),
    ["no viewer_deny", detailOf({}, null)],
    ["a denied pull request", detailOf({ denies: DENIED })],
    ["checks still running", detailOf({ status: "deciding", passes: null, recorded_seq: null, complete: false })],
    ["a newer version", detailOf({}, "can_deny", { current: false })],
    ["not checked yet", { ...HELD, decision: null }],
  ])("not offered: %s", async (_, detail) => {
    await openPage(detail);
    expect(denyButton()).toBeNull();
    expect(visibleText(gate.page)).not.toContain("You can still deny it.");
  });

  it("can still deny it, beside a passed one only with the button", async () => {
    await openPage(PASSED);
    expect(box()).toBe("Passed\nThe gate lets it merge.\nYou can still deny it.\nDeny");
  });
});

describe("S-436-3 a refused deny", () => {
  const REPEATED = "You had already denied this pull request, and that deny still stood for its latest commit.";
  const NOT_LISTED = "You weren't on the release list, so you couldn't deny it.";
  const NO_KEY = "You had no key that the rules accepted.";
  const WAITING = "Every key you could deny with was still waiting before it could be used. My keys shows until when.";
  const RESTART =
    "The gate had no open deny of this pull request from this sign-in. It may have run out, been used or replaced, or the gate may have restarted. Start again.";
  const RULES = "The rules changed after you started. Read them, then start again.";
  const LIMIT = "You had already signed at least 64 denies from other pull requests for this one's latest commit, and they still stood.";
  const NO_BASE = "The gate didn't know this pull request's base branch. If it is open, try again later.";
  const GENERAL = "caller is not allowed to perform this operation";
  const LOST = "The gate gave no usable answer, so nothing was signed. Try again.";

  it.each<[number, string, string, string]>([
    [409, "invalid_state", REPEATED, REPEATED],
    [409, "invalid_state", LIMIT, LIMIT],
    [409, "invalid_state", NO_BASE, NO_BASE],
    [409, "invalid_state", WAITING, WAITING],
    [403, "forbidden", NOT_LISTED, NOT_LISTED],
    [403, "forbidden", NO_KEY, NO_KEY],
    [403, "forbidden", GENERAL, "The gate didn't start this deny."],
    [400, "invalid_parameter", "invalid parameter", "The gate didn't accept this reason. Change it and try again."],
    [500, "chain_invalid", "x", "The gate's event log failed its check, so it couldn't start the deny."],
    [500, "internal", "x", LOST],
    [503, "unavailable", "x", LOST],
  ])("at the start: %i %s %s", async (status, code, detail, text) => {
    await openPage();
    await askToDeny();
    await gate.request(BEGIN, "POST").problem(status, code, detail);
    expect(error()).toBe(text);
    expect(value()).toBe(REASON);
    expect(gate.prompts).toHaveLength(0);
    // The page said that the reader can deny, so it reads that again.
    expect(gate.waiting(PR)).toHaveLength(status === 403 || status === 409 ? 1 : 0);
  });

  it.each<[number, string, string, string]>([
    [409, "invalid_state", REPEATED, REPEATED],
    [409, "invalid_state", RESTART, RESTART],
    [409, "conflict", RULES, RULES],
    [409, "invalid_state", WAITING, WAITING],
    [403, "forbidden", NOT_LISTED, NOT_LISTED],
    [403, "forbidden", NO_KEY, NO_KEY],
    [403, "forbidden", GENERAL, "The gate refused your signature. Start again."],
    [400, "invalid_parameter", "invalid parameter", "The gate refused your signature. Start again."],
  ])("after the signature: %i %s %s", async (status, code, detail, text) => {
    await send();
    await gate.request(FINISH, "POST").problem(status, code, detail);
    expect(step2()).toContain("Checking the latest state…");
    await answerPage(HELD);
    expect(error()).toBe(text);
    expect(value()).toBe(REASON);
    expect(visibleText(gate.page)).not.toContain("Nothing was");
  });

  it("a refusal that isn't the gate's, such as a proxy's, never shows its own text", async () => {
    await openPage();
    await askToDeny();
    await gate.request(BEGIN, "POST").json({}, 429);
    expect(error()).toBe(LOST);
    await press(TEST_IDS.denyContinue);
    await gate.request(BEGIN, "POST").json(BEGUN);
    await press(TEST_IDS.keyConfirmationConfirm);
    await gate.prompts.at(-1)!.touchKey();
    await gate.request(FINISH, "POST").json({}, 429);
    await answerPage(HELD);
    expect(error()).toBe("The gate gave no usable answer to your signature. Start again.");
    expect(value()).toBe(REASON);
  });

  it("a refused signature whose deny the page then reads counts as recorded", async () => {
    await send();
    await gate.request(FINISH, "POST").problem(403, "forbidden", GENERAL);
    await answerPage(deniedPage());
    expect([step1(), step2()]).toEqual([null, null]);
    expect(visibleText(gate.page)).toContain("Denied by alice");
    expect(visibleText(gate.page)).not.toContain("refused");
  });

  it("the line of a refused deny shows in the box once the dialog is closed", async () => {
    await send();
    await gate.request(FINISH, "POST").problem(403, "forbidden", NOT_LISTED);
    await press(TEST_IDS.keyConfirmationClose);
    expect(box()).toContain(NOT_LISTED);
  });

  it.each([
    ["before the prompt", false],
    ["at the prompt", true],
  ])("five minutes pass %s", async (_, atPrompt) => {
    await toKey();
    if (atPrompt) {
      await press(TEST_IDS.keyConfirmationConfirm);
    }
    await later(5 * 60_000 - 1);
    expect(step1()).toBeNull();
    await later(1);
    expect(error()).toBe("This took longer than 5 minutes. Start again.");
    expect(value()).toBe(REASON);
    expect(gate.prompts.map(({ aborted }) => aborted)).toEqual(atPrompt ? [true] : []);
    expect(gate.waiting(FINISH, "POST")).toHaveLength(0);
  });

  it("five minutes that pass after the signature was sent change nothing", async () => {
    await send();
    await later(5 * 60_000 - 1);
    expect(step2()).toContain("Sending your signature…");
    await later(1);
    expect(step2()).toContain("Sending your signature…");
  });

  it("a closed key prompt stays at the key, and the same deny can be signed again", async () => {
    await toKey();
    await press(TEST_IDS.keyConfirmationConfirm);
    await gate.prompts[0]!.cancel();
    expect(step2()).toContain("Nothing was signed.");
    await press(TEST_IDS.keyConfirmationConfirm);
    await gate.prompts[1]!.touchKey();
    await gate.request(FINISH, "POST").json(RECORDED);
    expect(box()).toContain("Your deny is recorded");
  });

  it("a deny that the reader made somewhere else ends this one before the key", async () => {
    await toKey();
    await event("deny.recorded");
    await answerPage(detailOf({ denies: { ...viewOf(1), items: [{ ...viewOf(1).items[0]!, deny_id: "cd".repeat(32) }] } }, "already_denied"));
    expect(step2()).toBeNull();
    expect(error()).toBe("You've already denied this pull request.");
  });

  it("old hint: a failed refresh keeps the button, and the gate decides", async () => {
    await openPage();
    await event("policy.version");
    await gate.request(PR).problem(500, "internal");
    await gate.request(`${PR}/explain`).problem(500, "internal");
    await askToDeny();
    await gate.request(BEGIN, "POST").problem(403, "forbidden", NOT_LISTED);
    expect(error()).toBe(NOT_LISTED);
  });
});

describe("S-436-4 a lost answer", () => {
  const LOST = "We can't tell if that went through\nYour key signed the deny, but we lost the answer. Use Refresh to see if it is here.\nRefresh";
  const NEXT = "e".repeat(64);
  it.each<[string, () => Promise<void>]>([
    ["no connection", () => gate.request(FINISH, "POST").drop()],
    ["a 500", () => gate.request(FINISH, "POST").problem(500, "internal")],
    ["an unreadable 200", () => gate.request(FINISH, "POST").json(null)],
    ["an answer about another deny", () => gate.request(FINISH, "POST").json({ ...RECORDED, deny_id: "cd".repeat(32) })],
  ])("%s: only a read with the deny, or a Refresh, ends it", async (_, lose) => {
    await send();
    await lose();
    expect([step1(), step2()]).toEqual([null, null]);
    expect(box()).toBe(LOST);
    for (const read of [
      HELD,
      detailOf({ decision_id: NEXT, opened_seq: 20, recorded_seq: 21 }),
      detailOf({ decision_id: NEXT, opened_seq: 20, recorded_seq: 21, passes: true }),
    ]) {
      if (gate.waiting(PR).length === 0) {
        await event("decision.recorded");
      }
      await answerPage(read, { ...hintOf(read), decision_id: read.decision!.decision_id });
      expect(visibleText(gate.page)).toContain("We can't tell if that went through");
      expect(visibleText(gate.page)).not.toContain("Nothing was signed");
    }
  });

  it("a late answer to a release doesn't take its place", async () => {
    // The page read the reader's signature first, so it offers Deny. Then Ben's deny ends that request.
    const bens = { ...viewOf(2), items: [{ ...viewOf(2).items[0]!, deny_id: "cd".repeat(32), person_id: BOB }] };
    const detail = detailOf({ denies: bens });
    await openPage();
    await press(TEST_IDS.releaseStartButton);
    await gate.request("/release-requests", "POST").json(RELEASE_REQUEST);
    await press(TEST_IDS.keyConfirmationConfirm);
    await gate.prompts.at(-1)!.touchKey();
    await press(TEST_IDS.keyConfirmationClose);
    await answerPage(HELD, hintOf(HELD, { viewer: "already_signed" }));
    await askToDeny();
    await gate.request(BEGIN, "POST").json({ ...BEGUN, needed: 2 });
    await press(TEST_IDS.keyConfirmationConfirm);
    await gate.prompts.at(-1)!.touchKey();
    await gate.request(FINISH, "POST").drop();
    await answerPage(detail);
    expect(box()).toBe(LOST);
    await gate.request(`/release-requests/${RELEASE}/approve`, "POST").problem(403, "forbidden", "x");
    expect(box()).toBe(LOST);
  });

  it("a read with the deny ends it", async () => {
    await send();
    await gate.request(FINISH, "POST").drop();
    await answerPage(deniedPage());
    expect(visibleText(gate.page)).toContain("Denied by alice");
    expect(visibleText(gate.page)).not.toContain("We can't tell");
  });

  it("a Refresh in which every read works ends it, and one that fails doesn't", async () => {
    await send();
    await gate.request(FINISH, "POST").drop();
    await press(TEST_IDS.releaseReloadButton);
    const last = async (hint: Hint) => {
      await gate.waiting(PR).at(-1)!.json(HELD);
      const explain = gate.waiting(`${PR}/explain`).at(-1)!;
      await (hint ? explain.json(hint) : explain.problem(500, "internal"));
      await gate.waiting(`${PR}/content`).at(-1)?.json(CONTENT);
    };
    await last(null);
    expect(box()).toContain("We can't tell if that went through");
    await press(TEST_IDS.releaseReloadButton);
    await last(hintOf(HELD));
    expect(box()).toContain("Your decision");
    expect(denyButton()).not.toBeNull();
  });
});

it("S-436-5 one of two", async () => {
  await toKey(HELD, { ...BEGUN, needed: 2 });
  expect(step2()).toContain("It takes 2 people to stop it. The gate counts each person once.\nYour deny stays after a new push.");
  expect(step2()).toContain("GitHub doesn't show your reason.");
  await press(TEST_IDS.keyConfirmationConfirm);
  await gate.prompts[0]!.touchKey();
  await gate.request(FINISH, "POST").json(RECORDED);
  expect(visibleText(gate.page)).not.toMatch(/\bDenied\b|1 of 2/);
  await answerPage(deniedPage(2));
  expect(visibleText(gate.page)).toContain(`1 of 2 denies\nalice denied this: “${REASON}”\nOne more person has to deny it.`);
  expect(badge()).toBe("held");
  expect(visibleText(gate.page)).not.toContain("Denied by");
});

describe("S-436-6 the gate answers for something else", () => {
  const action = (change: object): DenyBeginResponse => ({ ...BEGUN, action: { ...BEGUN.action, ...change } });
  it.each<[string, DenyBeginResponse]>([
    ["another pull request", action({ pr: 8 })],
    ["another repo", action({ repo: "other" })],
    ["another org", action({ org: "other" })],
    ["another reason", action({ reason: "It is fine." })],
    ["another action", action({ action: "release" })],
    ["another challenge", { ...BEGUN, options: { ...BEGUN.options, challenge: encodeBase64Url(new Uint8Array(32)) } }],
    ["a challenge that isn't one", { ...BEGUN, options: { ...BEGUN.options, challenge: "!" } }],
    ["any key", { ...BEGUN, options: { ...BEGUN.options, allow_credential_ids: [] } }],
    ["a deny that nobody has to sign", { ...BEGUN, needed: 0 }],
    ["no action", { ...BEGUN, action: undefined as never }],
  ])("%s", async (_, answer) => {
    await openPage();
    await askToDeny();
    await gate.request(BEGIN, "POST").json(answer);
    expect(error()).toBe("The gate's answer isn't for what you asked, so nothing was signed.");
    expect(gate.prompts).toHaveLength(0);
    expect(gate.waiting(FINISH, "POST")).toHaveLength(0);
  });
});

describe("the reason", () => {
  it("is needed, has a limit, and can't have characters that hide", async () => {
    await openPage();
    await press(TEST_IDS.denyStartButton);
    expect(step1()).toContain("Why?\n0 of 500\nEveryone who can read this gate can see your reason.");
    expect(off(TEST_IDS.denyContinue)).toBe(true);
    for (const [text, count, ready] of [
      ["   ", "3 of 500", false],
      ["No.", "3 of 500", true],
      ["🙂".repeat(500), "500 of 500", true],
      ["🙂".repeat(501), "501 of 500", false],
    ] as const) {
      await type(text);
      expect(step1()).toContain(count);
      expect(off(TEST_IDS.denyContinue)).toBe(!ready);
    }
    await type("fine\uFE0F");
    expect(step1()).toContain("This character can't be used here: U+FE0F.");
    expect(off(TEST_IDS.denyContinue)).toBe(true);
    await type("one\ntwo\tthree");
    expect(value()).toBe("one two three");
  });

  it("is kept when the dialog closes or goes back, and is nowhere else", async () => {
    await toKey();
    await press(TEST_IDS.keyConfirmationBack);
    expect(value()).toBe(REASON);
    await press(TEST_IDS.denyClose);
    expect(visibleText(gate.page)).not.toContain(REASON);
    await press(TEST_IDS.denyStartButton);
    expect(value()).toBe(REASON);
    expect(gate.pending).toHaveLength(0);
  });

  it("goes once the deny is recorded", async () => {
    await send(HELD, { ...BEGUN, needed: 2 });
    await gate.request(FINISH, "POST").json(RECORDED);
    // Someone overruled it, so the reader can deny it again.
    const overruled = { ...viewOf(1), state: "overruled" as const, items: [{ ...viewOf(1).items[0]!, overruled: true }] };
    const released = detailOf({ passes: true, denies: overruled });
    await answerPage(released, { ...hintOf(released), viewer: null as never, summary: RELEASED_BY_BOB });
    await press(TEST_IDS.denyStartButton);
    expect(value()).toBe("");
  });
});

describe("what the key signs", () => {
  it("says what the deny does to a held pull request", async () => {
    await toKey();
    expect(step2()!.split("\n").slice(0, 6)).toEqual([
      "Deny “Add workflow”?",
      `You're denying acme/app #7: “${REASON}”`,
      "The gate won't pass it unless a release overrules the deny. A new push doesn't change that.",
      "This doesn't undo a merge, and the gate can't tell whether it has merged.",
      "GitHub doesn't show your reason.",
      "It is recorded as alice.",
    ]);
  });

  it("says that it can still merge only where GitHub shows a success", async () => {
    await toKey(detailOf({ status: "approved", passes: true, settlement: SUCCESS }));
    expect(step2()).toContain("Until GitHub is updated, it can still merge.");
  });

  it.each<[string, PRDetail, DenyBeginResponse]>([
    ["the decision isn't valid", detailOf({ valid: false }), BEGUN],
    ["the deny is for another decision", HELD, { ...BEGUN, action: { ...BEGUN.action, decision: "e".repeat(64) } }],
    // The key of the release can have been revoked since, and then the check says "Error".
    ["it was released", detailOf({ status: "held", passes: true, settlement: SUCCESS }), BEGUN],
  ])("doesn't say what the check will show when %s", async (_, detail, begun) => {
    await toKey(detail, begun);
    expect(step2()).toContain("GitHub doesn't show your reason.");
    expect(step2()).not.toMatch(/GitHub (only )?(says|shows)|\bDenied\b/);
  });

  it.each([
    ["is of another version", { input_hash: "0".repeat(64) }],
    ["has characters that hide", { title: "Add\u202Eworkflow" }],
    ["is empty", { title: "" }],
  ])("no title: names the pull request when the title %s, and the session when the names failed", async (_, change) => {
    gate.holdPeople = true;
    await gate.open(PR);
    await gate.request(PR).json(HELD);
    await gate.request(`${PR}/explain`).json(hintOf(HELD));
    await gate.request(`${PR}/content`).json({ ...CONTENT, ...change });
    for (const read of gate.waiting("/people")) {
      await read.problem(500, "internal");
    }
    await askToDeny();
    await gate.request(BEGIN, "POST").json(BEGUN);
    expect(step2()).toContain("Deny app #7?");
    expect(step2()).toContain("It is recorded as alice.");
  });
});

describe("one thing at a time", () => {
  it("a release that starts turns Deny off, and a failed one brings it back", async () => {
    await openPage();
    await press(TEST_IDS.releaseStartButton);
    expect(off(TEST_IDS.denyStartButton)).toBe(true);
    await press(TEST_IDS.denyStartButton);
    expect(step1()).toBeNull();
    await gate.request("/release-requests", "POST").problem(500, "internal");
    expect(off(TEST_IDS.denyStartButton)).toBe(false);
  });

  it("late begin: an answer after the dialog closed opens nothing", async () => {
    await openPage();
    await askToDeny();
    expect(step1()).toContain("Starting…");
    await press(TEST_IDS.denyClose);
    await gate.request(BEGIN, "POST").json(BEGUN);
    expect([step1(), step2()]).toEqual([null, null]);
  });

  it("sent: closing the dialog can't take a signature back", async () => {
    await send();
    expect(step2()).toContain("Sending your signature…");
    expect(byId(TEST_IDS.keyConfirmationBack)).toBeNull();
    await press(TEST_IDS.keyConfirmationClose);
    expect(box()).toBe("Waiting for the gate\nYour signature was sent. Waiting for the gate's answer.");
    await gate.request(FINISH, "POST").json(RECORDED);
    expect(box()).toContain("Your deny is recorded");
  });

  it("closing at the prompt signs nothing", async () => {
    await toKey();
    await press(TEST_IDS.keyConfirmationConfirm);
    await press(TEST_IDS.keyConfirmationClose);
    expect(gate.prompts[0]!.aborted).toBe(true);
    expect(box()).toContain("Nothing was signed. The key prompt was closed or timed out.");
    expect(gate.waiting(FINISH, "POST")).toHaveLength(0);
  });

  it("a key touched just as its prompt closes sends nothing", async () => {
    gate.ignoreAbort = true;
    await toKey();
    await press(TEST_IDS.keyConfirmationConfirm);
    await press(TEST_IDS.keyConfirmationClose);
    await gate.prompts[0]!.touchKey();
    expect(gate.waiting(FINISH, "POST")).toHaveLength(0);
  });
});

describe("sources that fail", () => {
  it.each([PASSED, RELEASED, HELD])("recorded, reads fail: the page no longer says what it was before", async (detail) => {
    await send(detail);
    await gate.request(FINISH, "POST").json(RECORDED);
    await gate.request(PR).problem(500, "internal");
    await gate.request(`${PR}/explain`).problem(500, "internal");
    expect(box()).toContain("Your deny is recorded\nUse Refresh to see what it changed.");
    const said = [box(), banner(), badge()].join("\n");
    expect(said).not.toMatch(/passed|released|held|lets it merge|your decision/i);
    // An answer without the deny is older, whenever it came.
    await event("decision.recorded");
    await answerPage(detail);
    expect(box()).toContain("Your deny is recorded");
  });

  it("recorded, reads fail: History doesn't show the old badge either", async () => {
    const { decision_id, recorded_seq, status } = PASSED.decision!;
    const row = { ...PASSED.decision!, decision_id, recorded_seq, status, deny_state: "none" as const };
    await send({ ...PASSED, history: [row] });
    const badges = () =>
      findAll(gate.page, (el) => el.getAttribute("class")?.includes("status-badge-label") ?? false).map((el) => el.textContent);
    await gate.request(FINISH, "POST").json(RECORDED);
    await gate.request(PR).problem(500, "internal");
    expect(badges().filter((label) => label === "Deny recorded")).toHaveLength(3);
    expect(badges()).not.toContain("passed");
  });

  it("feed off: the page reads itself again after its own deny", async () => {
    await openPage();
    await gate.feedError("internal");
    expect(visibleText(gate.page)).toContain("Live updates are off.");
    await askToDeny();
    await gate.request(BEGIN, "POST").json(BEGUN);
    await press(TEST_IDS.keyConfirmationConfirm);
    await gate.prompts[0]!.touchKey();
    await gate.request(FINISH, "POST").json(RECORDED);
    await answerPage(deniedPage());
    expect(visibleText(gate.page)).toContain("Denied by alice");
  });

  it("signed out: a 401 ends the dialog and the reason", async () => {
    await openPage();
    await askToDeny();
    await gate.request(BEGIN, "POST").problem(401, "unauthenticated");
    expect([step1(), step2()]).toEqual([null, null]);
    expect(visibleText(gate.page)).not.toContain(REASON);
  });

  it("key time: says when the key can be used, and reads that again then and when a key changes", async () => {
    const waiting = detailOf({}, "key_waiting", {
      viewer_deny: { state: "key_waiting", key_usable_at: "2026-12-28T13:00:30Z" },
    });
    await openPage(waiting, hintOf(waiting, { viewer: "key_waiting" }));
    expect(box()).toContain("New keys wait before they can be used here. Yours can be used from 2026-12-28 13:01 UTC. See My keys.");
    expect(denyButton()).toBeNull();
    for (const type of ["credential.enrolled", "credential.revoked"]) {
      await event(type);
      await answerPage(waiting, hintOf(waiting, { viewer: "key_waiting" }));
    }
    await later(59 * 60_000);
    expect(gate.waiting(PR)).toHaveLength(0);
    await later(3 * 60_000);
    await answerPage(HELD);
    expect(denyButton()).not.toBeNull();
  });
});
