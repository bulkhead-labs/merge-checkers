/**
 * S-364: the key confirmation on the pull request page, through the real App.
 * The T numbers are the rows of the state table in the #364 plan. The signing
 * hook alone is in s364_signing_hook.test.tsx; focus, Escape, fit and real keys
 * are browser tests.
 */
import {
  byTestId,
  buttonNamed,
  click,
  findAll,
  miniWindow,
  visibleText,
} from "./testing/miniDom";
import { FakeGate, PERSON_ID } from "./testing/gate";
import { act } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ExplainHold, PRContent, PRDetail, ReleaseRequest } from "./api/client";
import { KeyConfirmation } from "./components/KeyConfirmation";
import { LIVE_UNHEALTHY_MESSAGE } from "./components/LiveStatus";
import { releaseActionRows, releaseSentence } from "./lib/releasewords";
import { LIVE_REQUEST_TIMEOUT_MS } from "./lib/useEvents";
import { TEST_IDS } from "./testids";

const NOW = Date.UTC(2026, 11, 27);
const BOB = "per_" + "b".repeat(32);
const DECISION = "d".repeat(64);
const HEAD = "1".repeat(40);
const BASE = "2".repeat(40);
const PR = "/prs/acme/app/7";
const REQUEST = `/release-requests/rrq_${"a".repeat(32)}`;
const APPROVE = `${REQUEST}/approve`;

const DETAIL: PRDetail = {
  denies: { state: "none", needed: 0, people: 0, items: [] },
  owner: "acme",
  repo: "app",
  number: 7,
  snapshot: null,
  input: { input_hash: "f".repeat(64), readable: true, reasons: [] },
  current: true,
  decision: {
    denies: { state: "none", needed: 0, people: 0, items: [] },
    decision_id: DECISION,
    repo: "app",
    number: 7,
    head_sha: HEAD,
    base_sha: BASE,
    base_ref: "main",
    policy_hash: "p".repeat(64),
    class: "ordinary",
    status: "held",
    complete: true,
    valid: true,
    opened_seq: 1,
    recorded_seq: 2,
    input_hash: "f".repeat(64),
    snapshot_seq: 1,
    passes: false,
    reasons: [],
    verdicts: [],
    settlement: null,
  },
  history: [],
  history_truncated: false,
  viewer_deny: null,
};
const decided = (change: Partial<NonNullable<PRDetail["decision"]>>): PRDetail => ({
  ...DETAIL,
  decision: { ...DETAIL.decision!, ...change },
});
const PUSHED = decided({ decision_id: "e".repeat(64), head_sha: "9".repeat(40) });
const RELEASED_PR = decided({ passes: true });

const CONTENT: PRContent = {
  owner: "acme",
  repo: "app",
  number: 7,
  input_hash: "f".repeat(64),
  head: HEAD,
  base: BASE,
  title: "Edit CI",
  body: "",
  title_truncated: false,
  body_truncated: false,
  diff: { state: "ok", text: "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n-x\n+y\n", truncated: false },
  runs: [],
};

/** An empty `viewer` is an answer without a hint. */
const explain = (viewer: string, request = REQUEST): ExplainHold => ({
  denies: { state: "none", needed: 0, people: 0, items: [] },
  repo: "app",
  number: 7,
  decision_id: DECISION,
  outcome: "held",
  held: true,
  passes: false,
  reasons: [],
  pending_checks: [],
  requires_person: true,
  release: {
    allowed: true,
    required_approvals: 1,
    initiator_rule: "initiators_excluded",
    approve_url: request,
  },
  ...(viewer ? { viewer: viewer as ExplainHold["viewer"] } : {}),
  summary: "Held.",
});

const OPEN: ReleaseRequest = {
  overrules: [],
  release_request_id: REQUEST.split("/").pop()!,
  action: {
    overrules: "",
    action: "release",
    org: "acme",
    repo: "app",
    pr: 7,
    head: HEAD,
    base: BASE,
    base_ref: "main",
    decision: DECISION,
    policy_hash: "p".repeat(64),
    nonce: "n".repeat(43),
    expires: NOW / 1000 + 600,
  },
  digest: "A".repeat(43),
  display: "signed text",
  approve_url: REQUEST,
  created_at: "2026-12-26T12:00:00Z",
  expires_at: new Date(NOW + 600_000).toISOString(),
  status: "open",
  approvals: [],
  quorum: { required_people: 1, approved_people: 0, satisfied: false },
};
const signedBy = (person_id: string) => ({
  person_id,
  credential_id: "cred",
  signed_at: "2026-12-26T12:05:00Z",
  seq: 9,
});
const TWO: ReleaseRequest = {
  ...OPEN,
  quorum: { required_people: 2, approved_people: 0, satisfied: false },
};
const oneOfTwo = (person: string): ReleaseRequest => ({
  ...TWO,
  approvals: [signedBy(person)],
  quorum: { required_people: 2, approved_people: 1, satisfied: false },
});
const RELEASED: ReleaseRequest = {
  ...OPEN,
  status: "released",
  approvals: [signedBy(PERSON_ID)],
  quorum: { required_people: 1, approved_people: 1, satisfied: true },
};
const OTHER: ReleaseRequest = { ...OPEN, digest: "Z".repeat(43), display: "another action" };

const CHANGED = "What your key would sign has changed. Close this and start again.";
const MOVED_ON =
  "This pull request changed, so this can't be signed any more. Close this and read what changed.";
const REPLACED =
  "This pull request changed or was denied, so this can't be signed any more. Close this and read what changed.";
const EXPIRED =
  "This request expired before enough people signed it. Close this and start again.";
const ALREADY = "This is already released. There's nothing left to sign.";
const COMPLETE = "Release complete: 1 of 1 people approved this exact action.";
const REFUSED = "Nothing was released. You're not allowed to release this.";
const HINT = "Couldn't check for changes. The gate checks again when you sign.";
const LIVE_OFF =
  "Live updates are off, so this page may not notice a change. The gate checks again when you sign.";
const NOTHING_SIGNED =
  "Nothing was signed. The key prompt was cancelled or timed out. Try again when you're ready.";
const UNCONFIRMED = "We couldn't confirm that your signature arrived.";
const SENT = "Your signature was sent. Waiting for the gate's answer.";

// What the decision box says, its title on the first line.
const CAN_SIGN = "Your decision\nOne person needs to release it. You can.";
const NOT_CHECKED = "Couldn't check who can release it\nUse Refresh.";
const CHANGED_BOX =
  "This changed while you were reading\nThere's a new commit, base or set of rules. Read it before you decide.";
const LOST_BOX =
  "We can't tell if that went through\nYour key signed, but we lost the answer. Check the state shown here before you try again.";
const NOTHING_SIGNED_NOTE =
  "Nothing was signed. The key prompt was closed or timed out. Try again when you're ready.";
const BAD_LOG =
  "Don't release anything\nThe activity log failed its check: it has been damaged or changed. Tell whoever runs this server.";
const WAITING_BOX = `Waiting for the gate\n${SENT}`;
const signedBox = (text: string) => `Your signature is recorded\n${text}`;
const releasedBox = (text: string) => `Release recorded\n${text}`;
const endedBox = (text: string) => `This can't be signed any more\n${text}`;

let gate: FakeGate;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
  gate = new FakeGate();
});

afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const event = (type = "decision.recorded") =>
  gate.event(type, (ms) => vi.advanceTimersByTimeAsync(ms));
const advance = (ms: number) => gate.act(() => void vi.advanceTimersByTime(ms));
const byId = (id: string) => byTestId(gate.page, id);
const clickId = (id: string) => gate.act(() => click(byId(id)));
const dialog = () => byId(TEST_IDS.keyConfirmation);
/** What a person can read in the dialog, one line per block. */
const said = () => (dialog() ? visibleText(dialog()!, { buttons: false }).split("\n") : []);
const keyButton = () => byId(TEST_IDS.keyConfirmationConfirm);
const closeButton = () => byId(TEST_IDS.keyConfirmationClose);
/** The decision box, without the line that always follows its Release button. */
const panel = () =>
  visibleText(byId(TEST_IDS.releasePanel)!, { buttons: false }).replace("\nYou'll need your release key.", "");
const panelState = () => byId(TEST_IDS.releasePanel)?.getAttribute("data-state");
const releaseButton = () => byId(TEST_IDS.releaseStartButton);
const reloadButton = () => byId(TEST_IDS.releaseReloadButton);
const path = () => (miniWindow.location as unknown as { pathname: string }).pathname;
const visit = (to: string) =>
  gate.act(() => {
    miniWindow.history.pushState({}, "", to);
    miniWindow.history.go(0);
  });

async function answerPage(
  { detail = DETAIL, content = CONTENT, viewer = "can_sign" as string | null, open = REQUEST } = {},
): Promise<void> {
  await gate.request(PR).json(detail);
  await (viewer !== null
    ? gate.request(`${PR}/explain`).json(explain(viewer, open))
    : gate.request(`${PR}/explain`).problem(500, "internal"));
  for (const read of gate.waiting(`${PR}/content`)) {
    await read.json(content);
  }
}

async function openPage(answers?: Parameters<typeof answerPage>[0]): Promise<void> {
  await gate.open(PR);
  await answerPage(answers);
}

/** Opens the page and its dialog, as a person does. */
async function openDialog(
  request: ReleaseRequest = OPEN,
  answers?: Parameters<typeof answerPage>[0],
): Promise<void> {
  await openPage(answers);
  await clickId(TEST_IDS.releaseStartButton);
  await gate.request("/release-requests", "POST").json(request, 201);
  expect(dialog()?.open).toBe(true);
}

/** Answers one live reread of the page and the request. */
async function answerReread(
  request: ReleaseRequest | null,
  answers?: Parameters<typeof answerPage>[0],
): Promise<void> {
  if (request) {
    await gate.request(REQUEST).json(request);
  }
  await answerPage(answers);
}

const close = () => clickId(TEST_IDS.keyConfirmationClose);
const refresh = () => gate.act(() => click(buttonNamed(gate.page, "Refresh")));
async function failPage(): Promise<void> {
  await gate.request(PR).problem(500, "internal");
  await gate.request(`${PR}/explain`).problem(500, "internal");
}

const sign = () => clickId(TEST_IDS.keyConfirmationConfirm);
const touch = () => gate.prompts.at(-1)!.touchKey();
async function signAndSend(): Promise<void> {
  await sign();
  await touch();
  expect(gate.waiting(APPROVE, "POST")).toHaveLength(1);
}

/** The key button is gone or dead, the reason shows, and no click opens a prompt. */
async function expectBlocked(text: string): Promise<void> {
  const prompts = gate.prompts.length;
  expect(said()).toContain(text);
  const others = [CHANGED, MOVED_ON, HINT, LIVE_OFF].filter((other) => other !== text);
  expect(said().filter((line) => others.includes(line))).toEqual([]);
  expect(keyButton()).toBeNull();
  expect(closeButton()?.textContent).toBe("Close");
  // What was being signed stays on screen; it is never swapped.
  expect(byId(TEST_IDS.keyConfirmationDigest)?.textContent).toBe(OPEN.digest);
  expect(byId(TEST_IDS.keyConfirmationText)?.textContent).toBe(OPEN.display);
  expect(gate.prompts).toHaveLength(prompts);
}

describe("S-364-1 Release opens the confirmation on the page", () => {
  it("stays on the pull request and signs the same bytes as the separate page", async () => {
    const attempts: unknown[] = [];
    await openDialog();
    expect(path()).toBe(PR);
    await signAndSend();
    attempts.push([gate.prompts[0]!.digest, gate.request(APPROVE, "POST").body]);
    await gate.close();

    gate = new FakeGate();
    await gate.open(REQUEST);
    await gate.request(REQUEST).json(OPEN);
    await clickId(TEST_IDS.releaseApproveButton);
    await touch();
    attempts.push([gate.prompts[0]!.digest, gate.request(APPROVE, "POST").body]);

    expect(attempts[0]).toEqual([OPEN.digest, { assertion: { signed: OPEN.digest } }]);
    expect(attempts[1]).toEqual(attempts[0]);
  });

  it.each(["already_signed", "key_waiting", "not_on_release_list", "worked_on_pr"])(
    "opens the page to share, not the dialog, for %s",
    async (viewer) => {
      await openPage({ viewer });
      await clickId(TEST_IDS.releaseStartButton);
      await gate.request("/release-requests", "POST").json(OPEN, 201);
      expect(path()).toBe(REQUEST);
      expect(dialog()).toBeNull();
    },
  );
});

describe("S-364-2 the sentence is built from what is signed", () => {
  const words = ({ lead, pull, branch, commit }: ReturnType<typeof releaseSentence>) =>
    [lead, pull, branch, commit].join("|");

  it.each([
    { org: "other" },
    { repo: "other" },
    { pr: 8 },
    { base_ref: "other" },
    { head: "7".repeat(40) },
  ])("changes with %o", (change) => {
    expect(words(releaseSentence({ ...OPEN.action, ...change }, false))).not.toBe(
      words(releaseSentence(OPEN.action, false)),
    );
  });

  it("says what happens, and keeps the exact text one click away", async () => {
    await openDialog();
    expect(said()).toEqual([
      "Release “Edit CI”?",
      "You're letting acme/app #7 merge into main.",
      "This covers commit 1111111 only. If the code or the rules change, it is checked again.",
      "It is recorded as alice.",
      "Exactly what your key signs",
    ]);
    const section = byId(TEST_IDS.keyConfirmationSigns)!;
    expect(section.hasAttribute("open")).toBe(false);
    section.setAttribute("open", "");
    const cells = findAll(section, (el) => el.tagName === "TR").slice(1).map((row) =>
      row.childNodes.map((cell) => cell.textContent),
    );
    expect(cells).toEqual(
      releaseActionRows(OPEN.action).map((row) => [row.label, row.value + (row.hint ?? "")]),
    );
    expect(byId(TEST_IDS.keyConfirmationText)?.textContent).toBe(OPEN.display);
    expect(byId(TEST_IDS.keyConfirmationDigest)?.textContent).toBe(OPEN.digest);
    expect(said().join(" ")).toContain("Signing uses a fresh WebAuthn assertion over the digest above");
  });

  it("doesn't change with the pull request behind it", async () => {
    await openDialog();
    const before = said().slice(0, 4);
    await event();
    await answerReread(OPEN, { detail: decided({ base_ref: "other", policy_hash: "q".repeat(64) }) });
    expect(said().slice(0, 4)).toEqual(before);
  });

  it("says a signature isn't enough when more people must sign after it", async () => {
    await openDialog(TWO);
    expect(said()).toContain("You're agreeing to let acme/app #7 merge into main.");
    expect(said()).toContain("0 of 2 people have signed.");
    await event();
    await answerReread(oneOfTwo(BOB));
    expect(said()).toContain("You're letting acme/app #7 merge into main.");
  });
});

describe("S-364-3 nothing is signed once it isn't what the dialog says", () => {
  it.each([
    { name: "another digest", next: { ...OPEN, digest: OTHER.digest } },
    { name: "another text", next: { ...OPEN, display: OTHER.display } },
    { name: "another action", next: { ...OPEN, action: { ...OPEN.action, nonce: "m".repeat(43) } } },
  ])("S-364-T6 $name", async ({ next }) => {
    await openDialog();
    await event();
    await answerReread(next);
    await expectBlocked(CHANGED);
  });

  it("S-364-T2 the request is superseded, or the page's decision moves on", async () => {
    const moves: Array<[ReleaseRequest, PRDetail, string]> = [
      // Only the page can say which of the two it was.
      [{ ...OPEN, status: "superseded" }, DETAIL, REPLACED],
      [{ ...OPEN, status: "superseded" }, PUSHED, MOVED_ON],
      [OPEN, PUSHED, MOVED_ON],
      [OPEN, { ...DETAIL, current: false }, MOVED_ON],
    ];
    for (const [request, detail, text] of moves) {
      await openDialog();
      await event();
      await answerReread(request, { detail, viewer: null });
      await expectBlocked(text);
      await gate.close();
      gate = new FakeGate();
    }
  });

  it("S-364-T2 a decision that arrived but isn't drawn yet stops the click", async () => {
    await openDialog();
    await event();
    await gate.request(PR).json(PUSHED);
    await gate.request(`${PR}/explain`).problem(500, "internal");
    await gate.request(REQUEST).json(OPEN);
    const button = keyButton()!;
    await act(async () => {
      await gate.request(`${PR}/content`).json(CONTENT);
      // React draws the answer only after this click.
      expect(keyButton()).toBe(button);
      click(button);
    });
    expect(said()).toContain(MOVED_ON);
    expect(gate.prompts).toHaveLength(0);
  });

  it("S-364-T2 the page says it is released before the request was reread", async () => {
    await openDialog();
    await event("release.recorded");
    await gate.request(REQUEST).drop();
    await answerPage({ detail: RELEASED_PR });
    await expectBlocked(ALREADY);
  });

  describe("the page says this person has signed before the request does", () => {
    const SIGNED = "You've signed. Waiting for someone else.";
    /** The request's own read still lacks the signature, or fails. */
    const pageKnows = async (read: "old" | "failed") => {
      await (read === "old" ? gate.request(REQUEST).json(TWO) : gate.request(REQUEST).problem(500, "internal"));
      await answerPage({ viewer: "already_signed" });
    };

    it.each(["old", "failed"] as const)("signed in another tab, request read: %s", async (read) => {
      await openDialog(TWO);
      await event("release.recorded");
      await pageKnows(read);
      await expectBlocked(SIGNED);
      expect(said().join(" ")).not.toContain("0 of 2");
      await close();
      expect(panelState()).toBe("already_signed");
    });

    it("a lost answer whose first reload came too early", async () => {
      await openDialog(TWO);
      await signAndSend();
      await gate.request(APPROVE, "POST").problem(504, "internal");
      await gate.request(REQUEST).json(TWO);
      expect(keyButton()).not.toBeNull();
      await pageKnows("failed");
      await expectBlocked(SIGNED);
    });

    it("drops 'Nothing was signed' and the advice to use Refresh", async () => {
      await openDialog(TWO);
      await sign();
      await gate.prompts[0]!.cancel();
      expect(said()).toContain(NOTHING_SIGNED);
      await pageKnows("old");
      await expectBlocked(SIGNED);
      expect(said()).not.toContain(NOTHING_SIGNED);
      await gate.close();
      gate = new FakeGate();
      await openDialog(TWO);
      await signAndSend();
      await gate.request(APPROVE, "POST").drop();
      await gate.request(REQUEST).problem(500, "internal");
      await pageKnows("failed");
      await expectBlocked(SIGNED);
      expect(said().join(" ")).not.toContain("use Refresh");
    });

    it("stops a click before it is drawn", async () => {
      await openDialog(TWO);
      await event("release.recorded");
      await gate.request(REQUEST).json(TWO);
      await gate.request(PR).json(DETAIL);
      const button = keyButton()!;
      await act(async () => {
        await gate.request(`${PR}/explain`).json(explain("already_signed"));
        // React draws the answer only after this click.
        expect(keyButton()).toBe(button);
        click(button);
      });
      expect(said()).toContain(SIGNED);
      expect(gate.prompts).toHaveLength(0);
    });
  });

  it("S-364-T7 the request expires", async () => {
    await openDialog();
    await advance(601_000);
    await answerReread({ ...OPEN, status: "expired" });
    await expectBlocked(EXPIRED);
  });

  it.each([
    { name: "the page read it", detail: RELEASED_PR, text: ALREADY },
    { name: "the page's reread failed", detail: null, text: EXPIRED },
  ])("never says nothing was released once a new request released it: $name", async ({ detail, text }) => {
    await openDialog();
    await advance(601_000);
    await gate.request(REQUEST).json({ ...OPEN, status: "expired" });
    if (detail) {
      await answerPage({ detail, viewer: null });
    } else {
      await gate.request(PR).problem(500, "internal");
    }
    await expectBlocked(text);
    expect(gate.text).not.toContain("Nothing was released");
  });

  it("says a release counted even when the pull request changed after it", async () => {
    await openDialog();
    await event("release.recorded");
    await answerReread({ ...RELEASED, status: "superseded" }, { detail: PUSHED, viewer: null });
    await expectBlocked(
      "Release complete: 1 of 1 people approved this exact action. The pull request has changed since. Close this and read what changed.",
    );
  });

  it("names one reason, the one that matters most", async () => {
    await openDialog();
    await event();
    await answerReread({ ...OTHER, status: "expired" }, { detail: PUSHED, viewer: null });
    await expectBlocked(CHANGED);
  });
});

describe("S-364-4 closing the key prompt, and a lost answer", () => {
  it("S-364-T12 says nothing was signed, posts nothing, and lets the person try again", async () => {
    await openDialog();
    await sign();
    await gate.prompts[0]!.cancel();
    expect(said()).toContain(NOTHING_SIGNED);
    expect(gate.waiting(APPROVE, "POST")).toHaveLength(0);
    expect(keyButton()?.textContent).toBe("Release with your key");
    await sign();
    expect(gate.prompts).toHaveLength(2);
    expect(said()).not.toContain(NOTHING_SIGNED);
  });

  it("S-364-T12 says the result isn't known when the answer is lost", async () => {
    await openDialog(TWO);
    await signAndSend();
    await gate.request(APPROVE, "POST").drop();
    expect(said()).toContain(UNCONFIRMED);
    // The gate did get it.
    await gate.request(REQUEST).json(oneOfTwo(PERSON_ID));
    expect(said()).toContain(UNCONFIRMED);
    expect(said()).toContain("You've signed. Waiting for someone else.");
    expect(keyButton()).toBeNull();
    expect(gate.text).not.toContain("Nothing was signed");
    // The page itself wasn't reread, so the dialog doesn't claim it was.
    expect(gate.text).not.toContain("The latest state is shown.");
  });

  it.each([
    { name: "fails", then: () => gate.request(REQUEST).problem(500, "internal") },
    { name: "never answers", then: () => advance(LIVE_REQUEST_TIMEOUT_MS) },
  ])("S-364-T12 says so when the reload after it $name", async ({ then }) => {
    await openDialog();
    await signAndSend();
    await gate.request(APPROVE, "POST").drop();
    await then();
    const text = `${UNCONFIRMED} We couldn't load the latest state. Close this and use Refresh before you try again.`;
    expect(said()).toContain(text);
    expect(keyButton()).toBeNull();
    // Only the part that the reread after it makes untrue goes.
    await answerReread(OPEN);
    expect(said()).toContain(UNCONFIRMED);
    expect(said()).not.toContain(HINT);
    expect(keyButton()?.textContent).toBe("Release with your key");
  });

  /** Signs, loses the answer, and loses every read after it too. */
  const loseEverything = async () => {
    await openDialog();
    await signAndSend();
    await gate.request(APPROVE, "POST").drop();
    await gate.request(REQUEST).problem(500, "internal");
    await gate.request(REQUEST).problem(500, "internal");
    await gate.request(PR).problem(500, "internal");
    await gate.request(`${PR}/explain`).problem(500, "internal");
  };
  const start = () => clickId(TEST_IDS.releaseStartButton);

  it("offers no key while the result isn't known, and the panel keeps saying so", async () => {
    await loseEverything();
    expect(keyButton()).toBeNull();
    expect(closeButton()?.textContent).toBe("Close");
    await close();
    // Closing reads the page again.
    await failPage();
    expect(panel()).toBe(LOST_BOX);
    // Only a read can settle it, so the box has no button to sign again.
    expect(releaseButton()).toBeNull();
    expect(reloadButton()?.textContent).toBe("Refresh");

    // A failed Refresh doesn't make it known.
    await clickId(TEST_IDS.releaseReloadButton);
    await gate.request(PR).problem(500, "internal");
    await gate.request(`${PR}/content`).problem(500, "internal");
    await gate.request(`${PR}/explain`).problem(500, "internal");
    // Nor a page that can't say who may sign.
    await refresh();
    await answerPage({ viewer: null });
    expect(panel()).toBe(LOST_BOX);
    expect(gate.text).not.toContain("Nothing was signed");
    await refresh();
    await answerPage();
    expect(panel()).toBe(CAN_SIGN);
  });

  it.each([
    { name: "your signature", request: { ...RELEASED, status: "open" as const, quorum: TWO.quorum }, text: "You've signed. Waiting for someone else." },
    { name: "the release", request: RELEASED, text: COMPLETE },
  ])("starting again after a lost answer shows $name", async ({ request, text }) => {
    await loseEverything();
    await close();
    await failPage();
    await clickId(TEST_IDS.releaseReloadButton);
    await answerPage();
    await start();
    await gate.request("/release-requests", "POST").json(request, 201);
    await expectBlocked(text);
    expect(gate.text).not.toMatch(/couldn't confirm|can't tell/);
  });

  it.each([
    { name: "the release", answers: { detail: RELEASED_PR, viewer: null }, state: "released" },
    { name: "the signature", answers: { viewer: "already_signed" }, state: "already_signed" },
  ])("the panel lets $name speak once the page shows it", async ({ answers, state }) => {
    await loseEverything();
    await close();
    await failPage();
    await event("release.recorded");
    await answerPage(answers);
    expect(panelState()).toBe(state);
    expect(gate.text).not.toMatch(/couldn't confirm|can't tell/);
  });

  it("drops the advice to try again, and the line itself on closing, once the page shows the release", async () => {
    await loseEverything();
    await event("release.recorded");
    await gate.request(REQUEST).problem(500, "internal");
    await answerPage({ detail: RELEASED_PR, viewer: null });
    await expectBlocked(ALREADY);
    expect(said()).toContain(UNCONFIRMED);
    await close();
    expect(panelState()).toBe("released");
    expect(gate.text).not.toMatch(/couldn't confirm|can't tell/);
  });

  it("the panel takes a failed start back once the page shows the release", async () => {
    await openPage();
    await start();
    await gate.request("/release-requests", "POST").problem(500, "internal");
    expect(panel()).toContain("problem internal");
    await event("release.recorded");
    await answerPage({ detail: RELEASED_PR, viewer: null });
    expect(panel()).not.toContain("problem internal");
  });

  it("a Refresh that began before the answer was lost doesn't settle it", async () => {
    await openDialog();
    await signAndSend();
    await close();
    await answerPage();
    await refresh();
    await gate.request(APPROVE, "POST").drop();
    await answerPage();
    expect(panel()).toBe(LOST_BOX);
  });

  it.each([
    { name: "lost", fail: () => gate.request(APPROVE, "POST").drop(), text: LOST_BOX },
    { name: "refused", fail: () => gate.request(APPROVE, "POST").problem(403, "forbidden"), text: REFUSED },
    { name: "too late", fail: () => gate.request(APPROVE, "POST").problem(409, "conflict"), text: "This release request changed. problem conflict" },
  ])("closing while the page looks up why says the answer at once: $name", async ({ fail, text }) => {
    await openDialog();
    await signAndSend();
    await fail();
    await close();
    expect(panel()).toContain(text);
    expect(panel()).not.toContain(SENT);
  });

  it.each([
    { name: "Nothing was signed", attempt: async () => { await sign(); await gate.prompts[0]!.cancel(); }, line: NOTHING_SIGNED },
    {
      name: "Nothing was released",
      attempt: async () => {
        await signAndSend();
        await gate.request(APPROVE, "POST").problem(403, "forbidden");
        await gate.request(`${PR}/explain`).problem(500, "internal");
      },
      line: REFUSED,
    },
  ])("takes '$name' back once a reread shows the release or a new decision", async ({ attempt, line }) => {
    const facts: Array<[() => Promise<void>, string]> = [
      [() => answerReread(RELEASED), COMPLETE],
      [async () => { await gate.request(REQUEST).drop(); await answerPage({ detail: RELEASED_PR, viewer: null }); }, ALREADY],
      [() => answerReread(OPEN, { detail: PUSHED, viewer: null }), MOVED_ON],
      [() => answerReread({ ...OPEN, status: "expired" }), EXPIRED],
    ];
    for (const [answer, text] of facts) {
      await openDialog();
      await attempt();
      await answerReread(OPEN);
      expect(said()).toContain(line);
      await event("release.recorded");
      await answer();
      await expectBlocked(text);
      expect(said()).not.toContain(line);
      await gate.close();
      gate = new FakeGate();
    }
  });

  it("an error is an alert of its own, not inside the status line", async () => {
    await openDialog();
    await sign();
    await gate.prompts[0]!.cancel();
    const live = findAll(dialog()!, (el) => ["status", "alert"].includes(el.getAttribute("role") ?? ""));
    expect(live.filter((el) => el.textContent.includes(NOTHING_SIGNED))).toHaveLength(1);
  });

  it("S-364-T12 gives the reason for a refusal, and never swaps what a reload found", async () => {
    await openDialog();
    await signAndSend();
    await gate.request(APPROVE, "POST").problem(403, "forbidden");
    await gate.request(`${PR}/explain`).json(explain("worked_on_pr"));
    expect(said()).toContain(
      "Nothing was released. You're not allowed to release this. You worked on this pull request, so someone else has to release it.",
    );
    await answerReread(OPEN);

    await signAndSend();
    await gate.request(APPROVE, "POST").problem(409, "invalid_state");
    await gate.request(REQUEST).json(OTHER);
    expect(said()).toContain("This release request changed. problem invalid_state");
    await expectBlocked(CHANGED);
  });

  it("never gives up on the signature itself", async () => {
    await openDialog({ ...OPEN, expires_at: "2030-01-01T00:00:00Z" });
    await signAndSend();
    await advance(10 * LIVE_REQUEST_TIMEOUT_MS);
    expect(keyButton()?.textContent).toBe("Sending your signature…");
    await gate.request(APPROVE, "POST").json(RELEASED);
    expect(panel()).toBe("Release recorded");
  });
});

describe("S-364-5 warnings about what can't be read show without opening anything", () => {
  const BIDI = "\u202e";
  const HIDDEN = "hidden or direction-changing characters.";
  const withContent = (change: Partial<PRContent>) => ({ content: { ...CONTENT, ...change } });
  const diff = (state: string, truncated = false) =>
    withContent({ diff: { ...CONTENT.diff, state, truncated } as PRContent["diff"] });
  // Each is also on the page behind the dialog, in the same words.
  const onPage: Array<[string, Parameters<typeof answerPage>[0]]> = [
    [`The title has ${HIDDEN}`, withContent({ title: `Edit${BIDI} CI` })],
    ["Title was truncated for display.", withContent({ title_truncated: true })],
    ["The diff was unavailable when this input was recorded.", diff("unavailable")],
    ["The diff is binary and is not shown as readable review text.", diff("binary")],
    ["The diff was too large to record; a person must review the input without it.", diff("too_large")],
    ["The diff was truncated for display at the gate's 1 MiB cap.", diff("ok", true)],
    ["This diff is for a different commit, so findings aren't marked on lines.", withContent({ head: "8".repeat(40) })],
    ["This diff is against a different base, so findings aren't marked on lines.", withContent({ base: "8".repeat(40) })],
  ];

  it.each(onPage)("%s", async (warning, answers) => {
    await openDialog(OPEN, answers);
    expect(byId(TEST_IDS.keyConfirmationSigns)!.hasAttribute("open")).toBe(false);
    expect(said()).toContain(warning);
    expect(gate.text.split(warning)).toHaveLength(3);
    expect(keyButton()).not.toBeNull();
  });

  const runs = (findings_truncated: boolean) => ({
    detail: decided({
      verdicts: [{ check: "ci", kind: "deny", seq: 3, run: { run_id: "r1" } }],
    } as unknown as Partial<NonNullable<PRDetail["decision"]>>),
    content: { ...CONTENT, runs: [{ run_id: "r1", check: "ci", findings: [], findings_truncated }] } as unknown as PRContent,
  });
  const patch = (added: string[]) =>
    `diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -0,0 +1,${added.length} @@\n${added.map((line) => `+${line}`).join("\n")}\n`;
  const withDiff = (text: string) => withContent({ diff: { ...CONTENT.diff, text } });
  // [as the page says it, as the dialog says it, the answers]
  const inOtherWords: Array<[string, string, Parameters<typeof answerPage>[0]]> = [
    [`The description has ${HIDDEN}`, `The description has ${HIDDEN}`, withContent({ body: `a${BIDI}b` })],
    ["Body was truncated for display.", "The description was truncated for display.", withContent({ body_truncated: true })],
    [
      "1 line has hidden or direction-changing characters and is marked.",
      "In the diff, 1 line has hidden or direction-changing characters and is marked.",
      withDiff(patch([`a${BIDI}b`])),
    ],
    [
      "Line numbers aren't available for this diff.",
      "Line numbers aren't available for this diff.",
      withDiff("@@ -1,9 +1,9 @@\n-x\n+y\n"),
    ],
    ["Findings were capped for display at 200 entries.", "Findings were capped for display at 200 entries.", runs(true)],
  ];

  it.each(inOtherWords)("%s", async (onThePage, inTheDialog, answers) => {
    await openDialog(OPEN, answers);
    expect(gate.text).toContain(onThePage);
    expect(said()).toContain(inTheDialog);
  });

  it("says no more than it has to when nothing is wrong", async () => {
    await openDialog(OPEN, runs(false));
    expect(findAll(dialog()!, (el) => el.getAttribute("data-tone") !== null)).toEqual([]);
  });

  it("says how much of a long diff the page shows, until the reader shows all", async () => {
    const lines = Array.from({ length: 2100 }, (_, index) => (index === 2050 ? `a${BIDI}b` : "x"));
    const past = "In the diff, 1 line has hidden or direction-changing characters and is marked.";
    await openPage(withDiff(patch(lines)));
    for (const all of [false, true]) {
      if (all) {
        await close();
        await answerPage(withDiff(patch(lines)));
        await gate.act(() => click(buttonNamed(gate.page, "Show all")));
      }
      await clickId(TEST_IDS.releaseStartButton);
      await gate.request("/release-requests", "POST").json(OPEN, 201);
      expect(said().includes(past)).toBe(all);
      expect(said().includes(`${past} 1 of them is past the lines shown.`)).toBe(!all);
      expect(said().some((line) => /^Showing 2,000 of [\d,]+ lines of the diff on this page\.$/.test(line))).toBe(!all);
    }
    // A Refresh draws the first lines again, so it says so again.
    await close();
    await answerPage(withDiff(patch(lines)));
    await refresh();
    await answerPage(withDiff(patch(lines)));
    expect(buttonNamed(gate.page, "Show all")).not.toBeNull();
  });

  it("repeats every warning the page draws when everything is wrong at once", async () => {
    await openPage({
      detail: { ...PUSHED, decision: { ...PUSHED.decision!, verdicts: runs(true).detail.decision!.verdicts } },
      viewer: null,
      content: {
        ...runs(true).content,
        title: `Edit${BIDI} CI`,
        title_truncated: true,
        body: `a${BIDI}b`,
        body_truncated: true,
        diff: { state: "ok", text: `@@ -1,9 +1,9 @@\n-x\n+y${BIDI}\n`, truncated: true },
      },
    });
    const { decision, head } = { decision: PUSHED.decision!.decision_id, head: PUSHED.decision!.head_sha };
    // Read before the dialog exists, so these are the page's own lines.
    const technical = findAll(byId("pr-technical-details")!, () => true);
    const drawn = [
      ...new Set(
        findAll(byId("pr-detail")!, (el) =>
          /(^| )(warning-banner|hint)( |$)/.test(el.getAttribute("class") ?? ""),
        )
          .filter((el) => !technical.includes(el))
          // It says what the button takes, and warns about nothing.
          .filter((el) => !el.getAttribute("class")!.includes("decision-box-key"))
          .map((el) => el.textContent)
          .filter((line) => !line.startsWith("Commit ")),
      ),
    ];
    await clickId(TEST_IDS.releaseStartButton);
    await gate.request("/release-requests", "POST").json({ ...OPEN, action: { ...OPEN.action, decision, head } }, 201);
    const words = (line: string) =>
      line.replace(/^In the diff, /, "").replace("The description was truncated", "Body was truncated");
    const dialogLines = said().map(words);
    expect(drawn.length).toBeGreaterThanOrEqual(8);
    for (const line of drawn) {
      expect(dialogLines).toContain(line);
    }
  });

  it("adds what the page starts to warn about while it is open, and keeps the rest", async () => {
    await openDialog(OPEN, withContent({ title_truncated: true }));
    await event("pr.input");
    const input = { ...DETAIL.input!, input_hash: "0".repeat(64) };
    await answerReread(OPEN, {
      detail: { ...DETAIL, input },
      content: { ...CONTENT, input_hash: input.input_hash, body: `a${BIDI}b` },
    });
    expect(said()).toContain("Title was truncated for display.");
    expect(said()).toContain(`The description has ${HIDDEN}`);
  });

  it.each([
    ["repository", { repo: `a${BIDI}pp` }],
    ["branch", { base_ref: `ma${BIDI}in` }],
  ])("hidden characters in the %s name", async (name, change) => {
    const detail = "repo" in change ? { ...DETAIL, ...change } : DETAIL;
    await openDialog({ ...OPEN, action: { ...OPEN.action, ...change } }, { detail });
    expect(said()).toContain(`The ${name} name has ${HIDDEN}`);
  });

  it("S-364-T3 names what the page couldn't load, and shows no stale title", async () => {
    await openDialog(OPEN, withContent({ input_hash: "0".repeat(64), head: "8".repeat(40) }));
    expect(said()[0]).toBe("Release app #7?");
    expect(said()).toContain("The latest title, description and diff aren't loaded on this page.");
  });

  it("S-364-T3 keeps the title it was opened with", async () => {
    await openDialog();
    await event("pr.input");
    await answerReread(OPEN, {
      detail: { ...DETAIL, input: { ...DETAIL.input!, input_hash: "0".repeat(64) } },
      content: { ...CONTENT, input_hash: "0".repeat(64), title: "Another title" },
    });
    expect(byId("pr-detail")!.textContent).toContain("Another title");
    expect(said()[0]).toBe("Release “Edit CI”?");
    expect(keyButton()).not.toBeNull();
  });

  it("shows markup in names as text", async () => {
    const title = '<img src=x onerror="alert(1)">';
    await openDialog(OPEN, withContent({ title }));
    expect(said()[0]).toBe(`Release “${title}”?`);
    expect(findAll(gate.page, (el) => el.tagName === "IMG")).toEqual([]);
  });
});

describe("S-364-T1 the session ends", () => {
  it("on a reread: the dialog goes, the prompt closes, nothing is posted", async () => {
    await openDialog();
    await event();
    await gate.request(PR).problem(401, "unauthenticated");
    expect(dialog()).toBeNull();
    expect(byId(TEST_IDS.signInButton)).not.toBeNull();
  });

  it("on the approve call, also after the dialog was closed", async () => {
    for (const close of [false, true]) {
      await openDialog();
      await signAndSend();
      if (close) {
        await clickId(TEST_IDS.keyConfirmationClose);
      }
      await gate.request(APPROVE, "POST").problem(401, "unauthenticated");
      expect(dialog()).toBeNull();
      expect(byId(TEST_IDS.signInButton)).not.toBeNull();
      await gate.close();
      gate = new FakeGate();
    }
  });
});

describe("S-364-T2, T6 and T10 a live reread that fails", () => {
  const FAILURES = [
    { name: "500", fail: (at: string) => gate.request(at).problem(500, "internal"), line: HINT },
    { name: "403", fail: (at: string) => gate.request(at).problem(403, "forbidden"), line: HINT },
    { name: "no answer", fail: (at: string) => gate.request(at).drop(), line: HINT },
    {
      name: "chain_invalid",
      fail: (at: string) => gate.request(at).problem(500, "chain_invalid"),
      line: LIVE_UNHEALTHY_MESSAGE,
    },
  ];
  const READS = [
    { read: "the page", at: PR, other: REQUEST, good: OPEN as unknown },
    { read: "the request", at: REQUEST, other: PR, good: DETAIL as unknown },
  ];

  it.each(FAILURES.flatMap((failure) => READS.map((read) => ({ ...failure, ...read }))))(
    "$name for $read: keeps the dialog, says so, and takes it back once it works",
    async ({ fail, line, at, other, good }) => {
      await openDialog();
      expect(said()).not.toContain(line);
      await event();
      await fail(at);
      if (at === REQUEST) {
        // Known at once, before the slower read answers.
        expect(said()).toContain(line);
      }
      await gate.request(other).json(good);
      await gate.request(`${PR}/explain`).json(explain("can_sign"));
      expect(said()).toContain(line);
      expect(keyButton()).not.toBeNull();
      await event();
      await answerReread(OPEN);
      expect(said()).not.toContain(line);
    },
  );

  const chainInvalidAt: Array<{ at: string; before: () => Promise<void>; after: () => Promise<void> }> = [
    { at: REQUEST, before: async () => undefined, after: () => answerPage() },
    {
      at: PR,
      before: async () => undefined,
      after: async () => {
        await gate.request(`${PR}/explain`).json(explain("can_sign"));
        await gate.request(REQUEST).json(OPEN);
      },
    },
    {
      at: `${PR}/explain`,
      before: () => gate.request(PR).json(DETAIL),
      after: () => gate.request(REQUEST).json(OPEN),
    },
  ];

  it.each(chainInvalidAt)(
    "keeps the event-log warning from $at until that read works again, also when closed",
    async ({ at, before, after }) => {
      await openDialog();
      await event();
      await before();
      await gate.request(at).problem(500, "chain_invalid");
      await after();
      expect(said()).toContain(LIVE_UNHEALTHY_MESSAGE);

      const failAll = async () => {
        for (const read of [REQUEST, PR, `${PR}/explain`]) {
          for (const pending of gate.waiting(read)) {
            await pending.problem(500, "internal");
          }
        }
      };
      await event();
      await failAll();
      expect(said()).toContain(LIVE_UNHEALTHY_MESSAGE);
      expect(said()).not.toContain(HINT);

      // Closed, the page offers no release at all until a good Refresh.
      await clickId(TEST_IDS.keyConfirmationClose);
      expect(panel()).toBe(BAD_LOG);
      expect(releaseButton()).toBeNull();
      await failAll();
      expect(panel()).toBe(BAD_LOG);
      await refresh();
      await answerPage();
      expect(panel()).toBe(CAN_SIGN);
      await clickId(TEST_IDS.releaseStartButton);
      await gate.request("/release-requests", "POST").json(OPEN, 201);
      expect(said()).not.toContain(LIVE_UNHEALTHY_MESSAGE);
    },
  );

  it("keeps the event-log warning while the read that reported it only fails", async () => {
    await openDialog();
    await event();
    await gate.request(REQUEST).json(OPEN);
    await gate.request(PR).json(DETAIL);
    await gate.request(`${PR}/explain`).problem(500, "chain_invalid");
    await event();
    await answerReread(OPEN, { viewer: null });
    expect(said()).toContain(LIVE_UNHEALTHY_MESSAGE);
    // The same through an explicit Refresh.
    await close();
    await answerPage({ viewer: null });
    await refresh();
    await answerPage({ viewer: null });
    expect(panel()).toBe(BAD_LOG);
    expect(releaseButton()).toBeNull();
    // The content is read again until it answers, too.
    await refresh();
    await answerPage();
    await clickId(TEST_IDS.releaseStartButton);
    await gate.request("/release-requests", "POST").json(OPEN, 201);
    await event();
    const newer = { ...DETAIL, input: { ...DETAIL.input!, input_hash: "0".repeat(64) } };
    await gate.request(REQUEST).json(OPEN);
    await gate.request(PR).json(newer);
    await gate.request(`${PR}/explain`).json(explain("can_sign"));
    await gate.request(`${PR}/content`).problem(500, "chain_invalid");
    expect(said()).toContain(LIVE_UNHEALTHY_MESSAGE);
    await event();
    await gate.request(REQUEST).json(OPEN);
    await gate.request(PR).json(newer);
    await gate.request(`${PR}/explain`).json(explain("can_sign"));
    await gate.request(`${PR}/content`).problem(500, "internal");
    expect(said()).toContain(LIVE_UNHEALTHY_MESSAGE);
    await event();
    await answerReread(OPEN, { detail: newer, content: { ...CONTENT, input_hash: "0".repeat(64) } });
    expect(said()).not.toContain(LIVE_UNHEALTHY_MESSAGE);
  });

  it("S-364-T10 says that live updates are off, or that the log is unhealthy", async () => {
    await openDialog();
    expect(said()).not.toContain(LIVE_OFF);
    await gate.feedError("internal");
    expect(said()).toContain(LIVE_OFF);
    await gate.close();
    gate = new FakeGate();
    await openDialog();
    await gate.feedError("chain_invalid");
    expect(said()).toContain(LIVE_UNHEALTHY_MESSAGE);
  });
});

it("S-364-T4 opens when the page couldn't check who can release", async () => {
  await openDialog(OPEN, { viewer: null });
  expect(panel()).toBe(NOT_CHECKED);
  await signAndSend();
});

describe("S-364-T5 creating the request", () => {
  const start = async () => {
    await clickId(TEST_IDS.releaseStartButton);
    return gate.request("/release-requests", "POST");
  };

  it("asks once for two clicks, and shows no dialog until there is something to sign", async () => {
    await openPage();
    await gate.act(() => {
      const button = releaseButton();
      click(button);
      click(button);
    });
    expect(gate.waiting("/release-requests", "POST")).toHaveLength(1);
    expect(releaseButton()?.textContent).toBe("Starting release…");
    expect(dialog()).toBeNull();
  });

  it.each([
    { org: "other" },
    { repo: "other" },
    { pr: 8 },
    { decision: "e".repeat(64) },
    { head: "9".repeat(40) },
  ])("doesn't open for a request that isn't for this page: %o", async (change) => {
    await openPage();
    await (await start()).json({ ...OPEN, action: { ...OPEN.action, ...change } }, 201);
    expect(dialog()).toBeNull();
    expect(panel()).toContain("This pull request changed while the release was starting.");
    expect(releaseButton()?.textContent).toBe("Release");
  });

  it("doesn't open when the page moved on before the answer", async () => {
    await openPage();
    const create = await start();
    await event();
    await answerPage({ detail: PUSHED, viewer: null });
    await create.json(OPEN, 201);
    expect(dialog()).toBeNull();
    expect(panel()).toContain("This pull request changed while the release was starting.");
  });

  it("rereads once after opening when an event came first", async () => {
    await openPage();
    const create = await start();
    await event();
    await answerPage();
    await create.json(OPEN, 201);
    expect(gate.waiting(REQUEST)).toHaveLength(1);
    await answerReread(OPEN);
    expect(gate.pending).toHaveLength(0);
  });

  it("drops the answer when the reader used Refresh meanwhile", async () => {
    await openPage();
    const create = await start();
    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    await answerPage();
    expect(releaseButton()?.hasAttribute("disabled")).toBe(false);
    await create.json(OPEN, 201);
    expect(dialog()).toBeNull();
    expect(panel()).not.toContain("changed");
    // Pressing again works.
    await (await start()).json(OPEN, 201);
    expect(dialog()).not.toBeNull();
  });
});

describe("S-364-T8 and T9 who has signed", () => {
  it("counts a second person, by name once names have loaded", async () => {
    gate.holdPeople = true;
    await openDialog(TWO);
    await event("release.recorded");
    await answerReread(oneOfTwo(BOB));
    expect(said()).toContain("1 of 2 people have signed: Unknown person (per_bbbb…)");
    const people = { items: [{ person_id: BOB, github_login: "bob", roles: [] }] };
    await gate.request("/people").json(people);
    expect(said()).toContain("1 of 2 people have signed: bob");
    expect(keyButton()).not.toBeNull();
    // A failed reread keeps the names.
    await gate.request("/people").problem(500, "internal");
    expect(said()).toContain("1 of 2 people have signed: bob");
  });

  it("offers no key once enough people, or this one, have signed", async () => {
    for (const [request, text] of [
      [RELEASED, "Release complete: 1 of 1 people approved this exact action."],
      [oneOfTwo(PERSON_ID), "You've signed. Waiting for someone else."],
    ] as const) {
      await openDialog();
      await event("release.recorded");
      await answerReread(request);
      await expectBlocked(text);
      await gate.close();
      gate = new FakeGate();
    }
  });
});

describe("S-364-T11 under the key prompt", () => {
  it("drops the page's and the request's answers in flight, starts none, then rereads once", async () => {
    await openDialog();
    await event();
    const late = [gate.request(PR), gate.request(REQUEST), gate.request(`${PR}/explain`)];
    await sign();
    expect(keyButton()?.textContent).toBe("Waiting for your key…");
    await late[0]!.json(PUSHED);
    await late[1]!.json(OTHER);
    await late[2]!.problem(500, "internal");
    for (const read of gate.waiting(`${PR}/content`)) {
      await read.json(CONTENT);
    }
    expect(said()).not.toContain(MOVED_ON);
    expect(said()).not.toContain(CHANGED);
    expect(gate.text).not.toContain("changed while you were reading");
    await event();
    await event();
    expect(gate.pending).toHaveLength(0);

    await gate.prompts[0]!.cancel();
    expect(gate.waiting(PR)).toHaveLength(1);
    expect(gate.waiting(REQUEST)).toHaveLength(1);
  });

  it("opens one prompt and sends one signature for many clicks", async () => {
    await openDialog();
    await gate.act(() => {
      const button = keyButton();
      click(button);
      click(button);
    });
    await sign();
    expect(gate.prompts).toHaveLength(1);
    await touch();
    await sign();
    expect(gate.prompts).toHaveLength(1);
    expect(gate.waiting(APPROVE, "POST")).toHaveLength(1);
  });
});

describe("S-364-T13 the panel after signing", () => {
  it("says what was recorded, without a button, until the page shows the release", async () => {
    await openDialog();
    await signAndSend();
    await gate.request(APPROVE, "POST").json(RELEASED);
    expect(dialog()).toBeNull();
    expect(panel()).toBe("Release recorded");
    expect(panelState()).toBe("recorded");
    expect(releaseButton()).toBeNull();
    // A failed reread takes nothing back.
    await gate.request(PR).problem(500, "internal");
    await gate.request(`${PR}/explain`).problem(500, "internal");
    expect(panelState()).toBe("recorded");
    await event("release.recorded");
    await answerPage({ detail: RELEASED_PR, viewer: null });
    expect(panelState()).toBe("released");
    expect(gate.text).not.toContain("Release recorded");
  });

  it.each([
    { name: "you've signed", answers: { viewer: "already_signed" }, state: "already_signed" },
    { name: "a new decision", answers: { detail: PUSHED, viewer: null }, state: "changed" },
  ])("counts who is missing, until a reread shows $name", async ({ answers, state }) => {
    await openDialog(TWO);
    await signAndSend();
    await gate.request(APPROVE, "POST").json(oneOfTwo(PERSON_ID));
    expect(panel()).toContain("Approval recorded — waiting for 1 more people.");
    expect(releaseButton()).toBeNull();
    await answerPage(answers);
    expect(gate.text).not.toContain("Approval recorded");
    expect(panelState()).toBe(state);
  });

  it("keeps the button when the request ran out as it was signed", async () => {
    await openDialog(TWO);
    await signAndSend();
    await gate.request(APPROVE, "POST").json({ ...oneOfTwo(PERSON_ID), status: "expired" });
    expect(panel()).toContain("Approval recorded — the request is no longer open.");
    expect(releaseButton()).not.toBeNull();
  });
});

describe("S-364-4 closing never makes the panel say something older", () => {
  const SIGNED = "You've signed. Waiting for someone else.";
  const LOST: ReleaseRequest = oneOfTwo(PERSON_ID);
  /** The request is read and the page's own read of the same moment fails. */
  const learn = async (request: ReleaseRequest) => {
    await event("release.recorded");
    await gate.request(REQUEST).json(request);
    await failPage();
  };
  /** Signs; the gate answers with a failure, and the request read after it says `reload`. */
  const failWith = async (answer: () => Promise<void>, reload: ReleaseRequest | null) => {
    await signAndSend();
    await answer();
    for (let reads = 0; reads < 2; reads += 1) {
      await (reload ? gate.request(REQUEST).json(reload) : gate.request(REQUEST).problem(500, "internal"));
    }
    await failPage();
  };
  const lost = () => gate.request(APPROVE, "POST").drop();
  const conflict = () => gate.request(APPROVE, "POST").problem(409, "conflict");

  /** Lines that take the place of the page's own state: there is nothing to sign. */
  const NOTHING_TO_SIGN = [
    { name: "a lost answer that did count", learned: () => failWith(lost, LOST), line: signedBox(SIGNED) },
    { name: "a lost answer that released it", learned: () => failWith(lost, RELEASED), line: releasedBox(COMPLETE) },
    { name: "a 409 whose reload has the signature", learned: () => failWith(conflict, LOST), line: signedBox(SIGNED) },
    { name: "the reader's signature", learned: () => learn(LOST), line: signedBox(SIGNED) },
    { name: "someone else's release", learned: () => learn(RELEASED), line: releasedBox(COMPLETE) },
    {
      name: "superseded",
      learned: () => learn({ ...OPEN, status: "superseded" }),
      line: endedBox("This pull request changed or was denied, so this can't be signed any more. Use Refresh to see what changed."),
      state: "outdated",
    },
    {
      name: "released, then superseded",
      learned: () => learn({ ...RELEASED, status: "superseded" }),
      line: releasedBox(`${COMPLETE} The pull request has changed since.`),
    },
  ];
  it.each(NOTHING_TO_SIGN)("$name: says so until a later read of the page", async ({ learned, line, state = "recorded" }) => {
    const expectLine = () => {
      expect(panel()).toBe(line);
      expect(panelState()).toBe(state);
      expect(releaseButton()).toBeNull();
    };
    for (const settle of ["a live reread", "Refresh"]) {
      await openDialog();
      await learned();
      await close();
      expectLine();
      // Closing reads the page again, and a failure takes nothing back.
      await failPage();
      expectLine();
      // While a release is being recorded the gate gives no hint. That isn't news.
      await event();
      await gate.request(PR).json(DETAIL);
      await gate.request(`${PR}/explain`).json({ ...explain(""), viewer: undefined });
      expectLine();
      // Nobody is left without a way to sign once the gate says they can.
      await (settle === "Refresh" ? refresh() : event());
      await answerPage();
      expect(panel()).toBe(CAN_SIGN);
      expect(releaseButton()).not.toBeNull();
      await gate.close();
      gate = new FakeGate();
    }
  });

  /** Lines about one attempt or request, after which the reader can start again. */
  const START_AGAIN = [
    { name: "expired", learned: () => learn({ ...OPEN, status: "expired" }), line: EXPIRED.replace(" Close this and start again.", "") },
    { name: "would sign something else", learned: () => learn(OTHER), line: CHANGED.replace(" Close this and start again.", "") },
    { name: "a 409", learned: () => failWith(conflict, null), line: "This release request changed. problem conflict" },
    {
      name: "refused",
      learned: async () => {
        await signAndSend();
        await gate.request(APPROVE, "POST").problem(403, "forbidden");
        await gate.request(`${PR}/explain`).json(explain("worked_on_pr"));
        await gate.request(REQUEST).json(OPEN);
        await failPage();
      },
      line: `${REFUSED} You worked on this pull request, so someone else has to release it.`,
    },
    {
      name: "a cancelled prompt",
      learned: async () => {
        await sign();
        await gate.prompts[0]!.cancel();
        await gate.request(REQUEST).json(OPEN);
        await failPage();
      },
      line: NOTHING_SIGNED_NOTE,
    },
  ];
  it.each(START_AGAIN)("$name: says so, and never that the reader can release it", async ({ learned, line }) => {
    await openDialog();
    await learned();
    await close();
    const expectLine = (state: string) => {
      expect(panel()).toBe(`${state}\n${line}`);
      expect(releaseButton()?.textContent).toBe("Release");
    };
    expectLine(NOT_CHECKED);
    await failPage();
    expectLine(NOT_CHECKED);
    // A later read of the page brings its own state back, and Refresh ends the line.
    await event();
    await answerPage();
    expectLine(CAN_SIGN);
    await refresh();
    await answerPage();
    expect(panel()).toBe(CAN_SIGN);
  });

  it("a lost answer takes the button away until a read settles it", async () => {
    await openDialog();
    await failWith(lost, null);
    await close();
    const expectLost = () => {
      expect(panel()).toBe(LOST_BOX);
      expect(panelState()).toBe("unconfirmed");
      expect(releaseButton()).toBeNull();
    };
    expectLost();
    await failPage();
    expectLost();
    // A live reread can be from before the signature arrived, so only Refresh ends it.
    await event();
    await answerPage();
    expectLost();
    await clickId(TEST_IDS.releaseReloadButton);
    await answerPage();
    expect(panel()).toBe(CAN_SIGN);
  });

  it.each(["before", "after"])(
    "a refusal beats an older 'You can.' at once, closed %s the answer",
    async (closed) => {
      await openDialog();
      await signAndSend();
      if (closed === "before") {
        await close();
        await answerPage();
      }
      await gate.request(APPROVE, "POST").problem(403, "forbidden");
      if (closed === "after") {
        await close();
      }
      // The page's reread hasn't answered yet.
      expect(gate.waiting(PR)).not.toHaveLength(0);
      expect(panel()).toBe(`${NOT_CHECKED}\n${REFUSED}`);
    },
  );

  it("a page that couldn't be reread no longer says who can release", async () => {
    await openDialog();
    await learn(OPEN);
    await close();
    expect(panel()).toBe(NOT_CHECKED);
    // Closing reads the page again.
    await answerPage();
    expect(panel()).toBe(CAN_SIGN);
  });

  /** What the page can read later, and what its panel says then without a line. */
  const COLUMNS = {
    "no hint": { answers: { viewer: "" }, text: "Needs a person\nA person with a key can release it." },
    "can sign": { answers: { viewer: "can_sign" }, text: CAN_SIGN },
    "can't sign": {
      answers: { viewer: "not_on_release_list" },
      text: "You can't release yet\nAsk an admin to add you on People.",
    },
    // On a request that replaced the one of the line, which can have run out.
    "has signed": {
      answers: { viewer: "already_signed", open: `/release-requests/rrq_${"9".repeat(32)}` },
      text: "You've signed\nWaiting for someone else.",
    },
    stale: {
      answers: { detail: { ...DETAIL, current: false }, viewer: "" },
      text: "A newer version is waiting\nThere's a newer commit, base or set of rules. Wait for the new checks.",
    },
    incomplete: {
      answers: { detail: decided({ complete: false }), viewer: "" },
      // The column's explainHold is newer: it has no check left to wait for.
      text: "The checks have finished\nThe checks have finished. Use Refresh to see the result.",
    },
    released: {
      answers: { detail: RELEASED_PR, viewer: "" },
      text: "Released\nSigned with a key.\nGitHub may not show it as passed.",
    },
    // A Refresh shows the new one at once; a live reread asks the reader first.
    "new decision": { answers: { detail: PUSHED, viewer: null }, text: NOT_CHECKED, live: CHANGED_BOX },
  };
  /**
   * Which read ends which line. "any": also one that began before the line.
   * "live": any that began after it. "Refresh": only the reader's own Refresh.
   * "none": the line stays. The columns are those above, in their order.
   */
  const ENDED_BY: Record<string, string> = {
    "recorded, more to sign": "none live    live    any  any     any     any any",
    "signed, seen on closing": "none live    live    any  any     any     any any",
    "recorded, complete": "    none live    live    live any     live    any any",
    stale: "                   none live    live    any  any     any     any any",
    sent: "                    none none    none    any  none    none    any any",
    unconfirmed: "             none Refresh Refresh any  Refresh Refresh any any",
    failed: "                  none Refresh Refresh any  Refresh Refresh any any",
    "recorded, ran out": "     none Refresh Refresh any  Refresh Refresh any any",
  };
  /**
   * The lines, and the late answer that brings each, if one does. `instead`: it
   * takes the place of the page's own state and its button.
   */
  const LINES: Record<string, { text: string; answer?: () => Promise<void>; instead?: boolean }> = {
    "recorded, more to sign": {
      text: signedBox("Approval recorded — waiting for 1 more people."),
      answer: () => gate.request(APPROVE, "POST").json(LOST),
      instead: true,
    },
    "signed, seen on closing": { text: signedBox(SIGNED), instead: true },
    "recorded, complete": {
      text: "Release recorded",
      answer: () => gate.request(APPROVE, "POST").json(RELEASED),
      instead: true,
    },
    stale: {
      text: endedBox("Approval recorded — the request is no longer open. Use Refresh to see what changed."),
      answer: () => gate.request(APPROVE, "POST").json({ ...LOST, status: "superseded" }),
      instead: true,
    },
    sent: { text: WAITING_BOX, instead: true },
    unconfirmed: { text: LOST_BOX, answer: lost, instead: true },
    failed: { text: "This release request changed. problem conflict", answer: conflict },
    "recorded, ran out": {
      text: "Approval recorded — the request is no longer open.",
      answer: () => gate.request(APPROVE, "POST").json({ ...LOST, status: "expired" }),
    },
  };
  const CELLS = Object.entries(ENDED_BY).flatMap(([line, row]) =>
    row.trim().split(/ +/).flatMap((endedBy, index) => {
      const read = Object.keys(COLUMNS)[index] as keyof typeof COLUMNS;
      return [
        { line, read, how: "older", ends: endedBy === "any" },
        { line, read, how: "live", ends: endedBy === "any" || endedBy === "live" },
        { line, read, how: "Refresh", ends: endedBy !== "none" },
      ].filter(({ how }) => how !== "older" || LINES[line]!.answer);
    }),
  );
  it.each(CELLS)("$line, then the page reads $read ($how): ends is $ends", async ({ line, read, how, ends }) => {
    const { text, answer, instead } = LINES[line]!;
    const { answers, ...column } = COLUMNS[read];
    const own = how !== "Refresh" && "live" in column ? column.live : column.text;
    await openDialog(TWO);
    if (line === "signed, seen on closing") {
      await learn(LOST);
      await close();
    } else {
      await signAndSend();
      await close();
      if (answer) {
        await answerPage(how === "older" ? answers : { viewer: "" });
        await answer();
      }
    }
    if (how !== "older") {
      expect(panel()).toContain(text);
      // A page read that began after the line is on its way.
      expect(gate.waiting(PR)).toHaveLength(1);
      if (how === "Refresh") {
        await failPage();
        await refresh();
      }
      await answerPage(answers);
    }
    if (ends) {
      expect(panel()).toBe(own);
    } else if (instead) {
      expect(panel()).toBe(text);
      expect(releaseButton()).toBeNull();
    } else {
      // A failed answer also takes back an older "You can.".
      const takenBack = how === "older" && read === "can sign" && line !== "recorded, ran out";
      expect(panel()).toBe(`${takenBack ? NOT_CHECKED : own}\n${text}`);
    }
  });

  it("a page read that began before the line doesn't replace it", async () => {
    await openDialog();
    await event("release.recorded");
    await gate.request(REQUEST).json(LOST);
    await close();
    expect(gate.waiting(PR)).toHaveLength(2);
    await answerPage();
    expect(panel()).toBe(signedBox(SIGNED));
    await answerPage({ viewer: "already_signed" });
    expect(panelState()).toBe("already_signed");
  });

  it("a release beats the page's older 'You've signed'", async () => {
    await openDialog(TWO);
    await event("release.recorded");
    await answerReread(LOST, { viewer: "already_signed" });
    await learn({ ...RELEASED, quorum: { required_people: 2, approved_people: 2, satisfied: true } });
    await close();
    expect(panel()).toBe(releasedBox("Release complete: 2 of 2 people approved this exact action."));
    // The page's own line does when it knows as much, with its link to the request.
    await event();
    await answerPage({ viewer: "already_signed" });
    await answerPage({ viewer: "already_signed" });
    expect(panelState()).toBe("already_signed");
    expect(releaseButton()?.textContent).toBe("Open the request");
  });

  it("the page's own line comes first when it knows as much", async () => {
    await openDialog(TWO);
    await event("release.recorded");
    await answerReread(LOST, { viewer: "already_signed" });
    await close();
    expect(panelState()).toBe("already_signed");
    await gate.close();
    gate = new FakeGate();
    await openDialog();
    await event();
    await answerReread({ ...OPEN, status: "superseded" }, { detail: { ...DETAIL, current: false }, viewer: null });
    await close();
    expect(panel()).toBe(COLUMNS.stale.text);
  });

  it("a Refresh that began before the answer doesn't settle it", async () => {
    await openDialog();
    await signAndSend();
    await close();
    await answerPage();
    await refresh();
    await gate.request(APPROVE, "POST").json(RELEASED);
    await answerPage();
    expect(panel()).toBe("Release recorded");
    // The answer came during the load, so the page is read once more.
    await answerPage();
    expect(panel()).toBe(CAN_SIGN);
  });

  it("offers nothing to sign when the pull request changed as the signature was recorded", async () => {
    await openDialog(TWO);
    await signAndSend();
    await gate.request(APPROVE, "POST").json({ ...LOST, status: "superseded" });
    expect(panel()).toBe(
      endedBox("Approval recorded — the request is no longer open. Use Refresh to see what changed."),
    );
    expect(panelState()).toBe("outdated");
    expect(releaseButton()).toBeNull();
  });

  it.each([REQUEST, PR])("keeps the event-log warning from %s until a Refresh that works", async (at) => {
    await openDialog();
    await event();
    await gate.request(at).problem(500, "chain_invalid");
    if (at === REQUEST) {
      await answerPage();
    } else {
      await gate.request(REQUEST).json(OPEN);
      await gate.request(`${PR}/explain`).json(explain("can_sign"));
    }
    await close();
    expect(panel()).toBe(BAD_LOG);
    await failPage();
    await refresh();
    await answerPage({ viewer: null });
    expect(panel()).toBe(BAD_LOG);
    await refresh();
    await answerPage();
    expect(panel()).toBe(CAN_SIGN);
  });

  describe("a late answer after a new decision", () => {
    const NEXT: ReleaseRequest = {
      ...OPEN,
      digest: "N".repeat(43),
      release_request_id: `rrq_${"c".repeat(32)}`,
      action: { ...OPEN.action, decision: PUSHED.decision!.decision_id, head: PUSHED.decision!.head_sha },
    };
    const openNext = async () => {
      await openDialog();
      await signAndSend();
      await close();
      await answerPage({ detail: PUSHED, viewer: null });
      expect(panel()).toBe(CHANGED_BOX);
      await clickId(TEST_IDS.releaseReloadButton);
      await answerPage({ detail: PUSHED, viewer: null });
      await clickId(TEST_IDS.releaseStartButton);
      await gate.request("/release-requests", "POST").json(NEXT, 201);
      expect(byId(TEST_IDS.keyConfirmationDigest)?.textContent).toBe(NEXT.digest);
    };

    it.each([
      { name: "recorded", answer: () => gate.request(APPROVE, "POST").json(RELEASED) },
      { name: "lost", answer: lost },
    ])("leaves the newer confirmation open: $name", async ({ answer }) => {
      await openNext();
      await answer();
      expect(byId(TEST_IDS.keyConfirmationDigest)?.textContent).toBe(NEXT.digest);
      await sign();
      expect(gate.prompts.at(-1)!.digest).toBe(NEXT.digest);
    });

    it("doesn't take away what the panel says about the newer one", async () => {
      await openNext();
      await event("release.recorded");
      await gate.request(`/release-requests/${NEXT.release_request_id}`).json({
        ...NEXT,
        approvals: RELEASED.approvals,
        status: "released",
        quorum: RELEASED.quorum,
      });
      await close();
      expect(panel()).toBe(releasedBox(COMPLETE));
      await gate.request(APPROVE, "POST").json(RELEASED);
      expect(panel()).toBe(releasedBox(COMPLETE));
    });
  });

  it.each([
    { name: "409", status: 409, code: "conflict", read: REQUEST },
    { name: "403", status: 403, code: "forbidden", read: `${PR}/explain` },
  ])("doesn't say it is still sending once the gate has answered: $name", async ({ status, code, read }) => {
    await openDialog();
    await signAndSend();
    expect(keyButton()?.textContent).toBe("Sending your signature…");
    await gate.request(APPROVE, "POST").problem(status, code);
    expect(gate.waiting(read)).toHaveLength(1);
    expect(keyButton()?.textContent).toBe("Checking the latest state…");
    expect(keyButton()?.getAttribute("aria-disabled")).toBe("true");
    expect(closeButton()?.textContent).toBe("Close");
    await sign();
    expect(gate.prompts).toHaveLength(1);
  });
});

describe("S-364-T14 closing and leaving", () => {
  it("before the prompt: nothing is signed and nothing is said", async () => {
    await openDialog();
    expect(closeButton()?.textContent).toBe("Cancel");
    await close();
    expect(dialog()).toBeNull();
    expect(panel()).toBe(CAN_SIGN);
  });

  it.each(["the button", "Escape or the browser"])(
    "during the prompt, by %s: closes it and sends nothing",
    async (how) => {
      gate.ignoreAbort = true;
      await openDialog();
      await sign();
      await (how === "the button" ? close() : gate.act(() => dialog()!.close()));
      expect(dialog()).toBeNull();
      expect(gate.prompts[0]!.aborted).toBe(true);
      expect(panel()).toContain("Nothing was signed.");
      expect(releaseButton()).not.toBeNull();
      // Touched just as it was cancelled.
      await touch();
      expect(gate.waiting(APPROVE, "POST")).toHaveLength(0);
      expect(panel()).toContain("Nothing was signed.");
      // It goes with the next attempt.
      await answerPage();
      await clickId(TEST_IDS.releaseStartButton);
      expect(panel()).not.toContain("Nothing was signed.");
    },
  );

  describe("after the signature was sent", () => {
    const closeSent = async (request = OPEN) => {
      await openDialog(request);
      await signAndSend();
      expect(closeButton()?.textContent).toBe("Close");
      await close();
      expect(dialog()).toBeNull();
      expect(panel()).toBe(WAITING_BOX);
      expect(releaseButton()).toBeNull();
      // The page updates again at once.
      await answerPage();
      expect(panel()).toBe(WAITING_BOX);
    };

    it.each([
      {
        name: "recorded",
        answer: () => gate.request(APPROVE, "POST").json(RELEASED),
        text: "Release recorded",
        button: false,
      },
      {
        name: "lost",
        answer: () => gate.request(APPROVE, "POST").drop(),
        text: LOST_BOX,
        button: false,
      },
      {
        name: "refused",
        answer: () => gate.request(APPROVE, "POST").problem(403, "forbidden"),
        text: "Nothing was released. You're not allowed to release this.",
        button: true,
      },
      {
        name: "too late",
        answer: () => gate.request(APPROVE, "POST").problem(409, "conflict"),
        text: "This release request changed. problem conflict",
        button: true,
      },
    ])("the panel says the answer: $name", async ({ answer, text, button }) => {
      await closeSent();
      await answer();
      expect(panel()).toContain(text);
      expect(panel()).not.toContain(SENT);
      expect(gate.text).not.toContain("Nothing was signed");
      expect(releaseButton() !== null).toBe(button);
      expect(dialog()).toBeNull();
      // And the page rereads.
      expect(gate.waiting(PR)).toHaveLength(1);
    });

    it("lets a reread that shows the release speak instead", async () => {
      await closeSent();
      await event("release.recorded");
      await answerPage({ detail: RELEASED_PR, viewer: null });
      expect(panelState()).toBe("released");
      await gate.request(APPROVE, "POST").drop();
      expect(panelState()).toBe("released");
      expect(gate.text).not.toMatch(/couldn't confirm|can't tell/);
    });

    it("keeps waiting through a Refresh, and says nothing about a newer decision", async () => {
      await closeSent();
      await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
      await answerPage();
      expect(panel()).toBe(WAITING_BOX);
      await event();
      await answerPage({ detail: PUSHED, viewer: null });
      expect(panel()).toBe(CHANGED_BOX);
      await gate.request(APPROVE, "POST").json(oneOfTwo(PERSON_ID));
      expect(gate.text).not.toContain("recorded —");
      expect(panel()).toBe(CHANGED_BOX);
    });

    it("changes nothing on the next page", async () => {
      await closeSent();
      await visit("/prs/acme/app/8");
      const before = gate.pending.length;
      await gate.request(APPROVE, "POST").json(RELEASED);
      expect(gate.text).not.toContain("Release recorded");
      expect(gate.pending).toHaveLength(before - 1);
      expect(gate.waiting(PR)).toHaveLength(0);
    });
  });

  it("leaving during the prompt closes it and sends nothing", async () => {
    gate.ignoreAbort = true;
    await openDialog();
    await sign();
    await visit("/prs/acme/app/8");
    expect(gate.prompts[0]!.aborted).toBe(true);
    await touch();
    expect(gate.waiting(APPROVE, "POST")).toHaveLength(0);
  });

  it("an explicit Refresh ends it and never reads under the lock", async () => {
    await openDialog();
    await sign();
    // A person can't reach it behind the dialog.
    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    expect(dialog()).toBeNull();
    expect(gate.prompts[0]!.aborted).toBe(true);
    expect(gate.waiting(PR)).toHaveLength(1);
    await answerPage();
    expect(panel()).toBe(CAN_SIGN);
    expect(gate.pending).toHaveLength(0);
  });

  it("carries nothing into the next request", async () => {
    await openDialog();
    await sign();
    await gate.prompts[0]!.cancel();
    await answerReread(OTHER);
    expect(said()).toContain(NOTHING_SIGNED);
    expect(said()).toContain(CHANGED);
    await close();
    await clickId(TEST_IDS.releaseStartButton);
    await gate.request("/release-requests", "POST").json(OTHER, 201);
    expect(said()).not.toContain(NOTHING_SIGNED);
    expect(said()).not.toContain(CHANGED);
    expect(byId(TEST_IDS.keyConfirmationDigest)?.textContent).toBe(OTHER.digest);
    await sign();
    expect(gate.prompts.at(-1)!.digest).toBe(OTHER.digest);
  });
});

it("the shared confirmation takes several warnings and its own content, all in view", async () => {
  const items = Array.from({ length: 10 }, (_, index) => `Denied by person ${index}`);
  await gate.mount(() => (
    <KeyConfirmation
      title="Sure?"
      sentence="Something happens."
      warnings={[
        { id: "a", tone: "bad", content: "First warning" },
        { id: "b", tone: "warning", content: "Second warning" },
      ]}
      signs={{ rows: [], text: "signed text", digest: "digest" }}
      phase="ready"
      actionLabel="Do it"
      onConfirm={() => undefined}
      onClose={() => undefined}
    >
      <ul>
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </KeyConfirmation>
  ));
  const shown = said();
  const closed = shown.indexOf("Exactly what your key signs");
  for (const line of ["First warning", "Second warning", ...items]) {
    expect(shown.indexOf(line), line).toBeGreaterThan(0);
    expect(shown.indexOf(line), line).toBeLessThan(closed);
  }
  expect(shown).not.toContain("signed text");
});
