/**
 * Page-level tests for S-258: the real App, routes, live feed and refresh gate,
 * with a hand-played gate. They cover the code that connects the pieces, which
 * the unit tests of the gate and the static screen tests cannot.
 */
import { byTestId, buttonNamed, click, findAll, miniWindow } from "./testing/miniDom";
import { FakeGate, PERSON_ID, type PendingRequest } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CredentialSummary, PRContent, PRDetail, PRSummary, Proposal, ReleaseRequest } from "./api/client";
import { LIVE_REQUEST_TIMEOUT_MS } from "./lib/useEvents";
import { TEST_IDS } from "./testids";
import { EXPLAIN } from "./testing/readFactRows";
import { prSummary } from "./testing/prSummary";

let gate: FakeGate;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: Date.UTC(2026, 11, 27) });
  gate = new FakeGate();
});

afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const event = (type: string) => gate.event(type, (ms) => vi.advanceTimersByTimeAsync(ms));
const go = (delta: number) => gate.act(() => miniWindow.history.go(delta));
const clickId = (id: string) => gate.act(() => click(byTestId(gate.page, id)));
const clickNamed = (name: string) => gate.act(() => click(buttonNamed(gate.page, name)));
const textOf = (id: string) => byTestId(gate.page, id)?.textContent ?? null;
const visit = (path: string) =>
  gate.act(() => {
    miniWindow.history.pushState({}, "", path);
    miniWindow.history.go(0);
  });

const NO_APPROVALS = { required_people: 2, approved_people: 0, satisfied: false };

function release(letter: string, overrides: Partial<ReleaseRequest> = {}): ReleaseRequest {
  return {
    release_request_id: "rrq_" + letter.repeat(32),
    action: {
      overrules: "",
      action: "release",
      org: "acme",
      repo: "app",
      pr: 7,
      head: "1".repeat(40),
      base: "2".repeat(40),
      base_ref: "main",
      decision: letter.repeat(64),
      policy_hash: "p".repeat(64),
      nonce: letter.repeat(43),
      expires: 1900000000,
    },
    digest: letter.repeat(43),
    display: `signed text ${letter}`,
    approve_url: `/release-requests/rrq_${letter.repeat(32)}`,
    created_at: "2026-12-26T12:00:00Z",
    expires_at: "2030-01-01T00:00:00Z",
    status: "open",
    approvals: [],
    quorum: NO_APPROVALS,
    overrules: [],
    ...overrides,
  };
}

function proposal(letter: string, overrides: Partial<Proposal> = {}): Proposal {
  return {
    proposal_id: "prp_" + letter.repeat(32),
    action: {
      action: "key.enroll",
      org: "acme",
      base_policy_hash: "b".repeat(64),
      applies_at: 1800000000,
      nonce: letter.repeat(43),
      expires: 1900000000,
      person_id: PERSON_ID,
    },
    digest: letter.repeat(43),
    display: `signed text ${letter}`,
    base_policy_hash: "b".repeat(64),
    applies_at: "2027-01-15T08:00:00Z",
    expires_at: "2030-01-01T00:00:00Z",
    created_at: "2026-12-26T12:00:00Z",
    status: "pending",
    approvals: [],
    quorum: NO_APPROVALS,
    approve_url: `/proposals/prp_${letter.repeat(32)}`,
    effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
    ...overrides,
  } as Proposal;
}

type SigningRecord = ReleaseRequest | Proposal;

interface SigningPage {
  name: string;
  path(letter: string): string;
  record(letter: string, overrides?: object): SigningRecord;
  event: string;
  sign: string;
  digest: string;
  display: string;
  changed: string;
  recorded: string;
  /** The page's Approve opens a dialog, whose own button asks for the key. */
  confirms: boolean;
  count(signed: number): string;
  /** One of two approvals, with which the reader can still sign. */
  partial: object;
  partialName: string;
  /** What the failure line says once the reload has failed too. */
  notLoaded: string;
}

const BOB = "per_" + "b".repeat(32);
/** The reader's own, and somebody else's. */
const ONE_OF_TWO = oneOfTwo(PERSON_ID);
const BOBS = oneOfTwo(BOB);

function oneOfTwo(person_id: string) {
  return {
    quorum: { required_people: 2, approved_people: 1, satisfied: false },
    approvals: [{ person_id, credential_id: "cred", signed_at: "2026-12-26T12:05:00Z", seq: 9 }],
  };
}

const SIGNING_PAGES: SigningPage[] = [
  {
    name: "release confirmation",
    path: (letter) => `/release-requests/rrq_${letter.repeat(32)}`,
    record: (letter, overrides) => release(letter, overrides),
    event: "release.recorded",
    sign: TEST_IDS.releaseApproveButton,
    digest: TEST_IDS.releaseDigest,
    display: TEST_IDS.releaseDisplay,
    changed: "release-request-changed",
    recorded: "Approval recorded — waiting for 1 more",
    confirms: false,
    count: (signed) => `${signed} / 2 people approved`,
    partial: ONE_OF_TWO,
    partialName: "alice (You)",
    notLoaded: "We couldn't load the latest state. Use Refresh before you try again.",
  },
  {
    name: "proposal approval",
    path: (letter) => `/proposals/prp_${letter.repeat(32)}`,
    record: (letter, overrides) => proposal(letter, overrides),
    event: "proposal.approved",
    sign: TEST_IDS.proposalApproveButton,
    digest: TEST_IDS.proposalDigest,
    display: TEST_IDS.proposalDisplay,
    changed: "proposal-changed",
    recorded: "You approved this",
    confirms: true,
    count: (signed) => `${signed} of 2 approvals so far`,
    partial: BOBS,
    partialName: "bob",
    notLoaded: "We couldn't load the latest state. Close this and use Refresh before you try again.",
  },
];

const PEOPLE = {
  items: [
    { person_id: PERSON_ID, github_login: "alice", roles: ["admin"] },
    { person_id: BOB, github_login: "bob", roles: ["admin"] },
  ],
};

describe.each(SIGNING_PAGES)("S-258-6 $name never swaps what is being signed", (page) => {
  const { path, record } = page;
  /** Another action under the same id. */
  const swapped = (letter: string) =>
    record(letter, { digest: "Z".repeat(43), display: "another action" });
  /** Opens the key prompt: from the page's button, or from the dialog it opened. */
  const sign = async () => {
    if (!page.confirms || !byTestId(gate.page, TEST_IDS.keyConfirmation)) {
      await clickId(page.sign);
    }
    if (page.confirms && byTestId(gate.page, TEST_IDS.keyConfirmation)) {
      await clickId(TEST_IDS.keyConfirmationConfirm);
    }
  };
  const signDisabled = () => byTestId(gate.page, page.sign)?.hasAttribute("disabled");
  const showsUnchanged = (letter: string) => {
    expect(textOf(page.digest)).toBe(letter.repeat(43));
    expect(textOf(page.display)).toBe(`signed text ${letter}`);
  };
  const openLoaded = async (letter = "a") => {
    await gate.open(path(letter));
    await gate.request(path(letter)).json(record(letter));
    showsUnchanged(letter);
  };

  it("keeps the old text and blocks signing when a refetch signs something else", async () => {
    for (const change of [
      { digest: "Z".repeat(43) },
      { display: "another action" },
      { action: { ...record("a").action, nonce: "Z".repeat(43) } },
    ]) {
      await gate.close();
      gate = new FakeGate();
      await openLoaded();
      expect(signDisabled()).toBe(false);
      await event(page.event);
      await gate.request(path("a")).json(record("a", change));
      showsUnchanged("a");
      expect(byTestId(gate.page, page.changed)).not.toBeNull();
      expect(signDisabled()).toBe(true);
      await sign();
      expect(gate.prompts).toHaveLength(0);

      // Refresh loads the new action and allows signing it.
      await clickNamed("Refresh");
      await gate.request(path("a")).json(record("a", change));
      expect(byTestId(gate.page, page.changed)).toBeNull();
      expect(signDisabled()).toBe(false);
    }
  });

  it("shows the page and live updates without waiting for people's names", async () => {
    gate.holdPeople = true;
    await openLoaded();
    expect(gate.waiting("/people")).toHaveLength(1);
    expect(signDisabled()).toBe(false);
    for (let i = 0; i < 3; i++) {
      await event(page.event);
      await gate.request(path("a")).json(record("a", ONE_OF_TWO));
    }
    expect(gate.text).toContain(page.count(1));
    expect(gate.text).toContain("Unknown person (per_aaaa…) (You)");
    // Live events don't pile up requests behind a hanging one.
    expect(gate.waiting("/people")).toHaveLength(1);

    await gate.request("/people").json(PEOPLE);
    expect(gate.text).toContain("alice (You)");
    expect(gate.text).not.toContain("Unknown person");
    // The events during the first request are covered by one more.
    expect(gate.waiting("/people")).toHaveLength(1);
    await gate.request("/people").problem(500, "internal");
    expect(gate.text).toContain("alice (You)");
    expect(gate.waiting("/people")).toHaveLength(0);
  });

  it("changes nothing but names when they arrive under an open key prompt", async () => {
    gate.holdPeople = true;
    await gate.open(path("a"));
    await gate.request(path("a")).json(record("a", page.partial));
    await event(page.event);
    const inFlight = gate.request(path("a"));
    await sign();
    await gate.request("/people").json(PEOPLE);
    await inFlight.json(swapped("a"));
    expect(gate.text).toContain(page.partialName);
    showsUnchanged("a");
    expect(byTestId(gate.page, page.changed)).toBeNull();
    expect(gate.waiting(path("a"))).toHaveLength(0);
    await gate.prompts[0]!.touchKey();
    expect(gate.request(`${path("a")}/approve`, "POST").body).toEqual({
      assertion: { signed: "a".repeat(43) },
    });
  });

  it("applies a refetch that signs the same thing", async () => {
    await openLoaded();
    await event(page.event);
    await gate.request(path("a")).json(record("a", ONE_OF_TWO));
    expect(gate.text).toContain(page.count(1));
    showsUnchanged("a");
  });

  it("drops an answer already in flight when the key prompt opens", async () => {
    await openLoaded();
    await event(page.event);
    const inFlight = gate.request(path("a"));
    await sign();
    expect(gate.prompts.map((prompt) => prompt.digest)).toEqual(["a".repeat(43)]);
    await inFlight.json(swapped("a"));
    showsUnchanged("a");
    expect(byTestId(gate.page, page.changed)).toBeNull();
  });

  it("starts no refetch while the key prompt is open and one when it closes", async () => {
    await openLoaded();
    await sign();
    await event(page.event);
    await event(page.event);
    expect(gate.waiting(path("a"))).toHaveLength(0);
    await gate.prompts[0]!.cancel();
    expect(gate.text).toContain("Nothing was signed.");
    expect(gate.waiting(path("a"))).toHaveLength(1);
  });

  it("ignores an older Refresh answer, also under an open key prompt", async () => {
    await openLoaded();
    await clickNamed("Refresh");
    await clickNamed("Refresh");
    const [first, second] = gate.waiting(path("a"));
    await second!.json(record("a"));
    await sign();
    expect(gate.prompts).toHaveLength(1);
    await first!.json(swapped("a"));
    showsUnchanged("a");
    await gate.prompts[0]!.touchKey();
    expect(gate.request(`${path("a")}/approve`, "POST").body).toEqual({
      assertion: { signed: "a".repeat(43) },
    });
  });

  it("ignores a live answer that is older than a Refresh", async () => {
    await openLoaded();
    await event(page.event);
    const older = gate.request(path("a"));
    await clickNamed("Refresh");
    await gate.waiting(path("a"))[1]!.json(record("a", ONE_OF_TWO));
    await older.json(record("a"));
    expect(gate.text).toContain(page.count(1));
  });

  it("carries no result, answer or error into another request", async () => {
    await openLoaded();
    await sign();
    await gate.prompts[0]!.touchKey();
    await gate.request(`${path("a")}/approve`, "POST").json(record("a", ONE_OF_TWO));
    expect(gate.text).toContain(page.recorded);
    await gate.request(path("a")).json(record("a", ONE_OF_TWO));

    // A live answer for A is in flight when Back or Forward opens B.
    await event(page.event);
    const late = gate.request(path("a"));
    await visit(path("b"));
    expect(gate.text).not.toContain(page.recorded);
    await gate.request(path("b")).json(record("b"));
    await late.json(record("a", ONE_OF_TWO));
    showsUnchanged("b");
    expect(gate.text).not.toContain(page.recorded);
    expect(byTestId(gate.page, page.changed)).toBeNull();
    await sign();
    expect(gate.prompts[1]!.digest).toBe("b".repeat(43));

    // Leaving with B's key prompt open opens A normally.
    await go(-1);
    await gate.request(path("a")).json(record("a"));
    showsUnchanged("a");
    expect(signDisabled()).toBe(false);
  });

  it("says the latest state is shown only when the reload worked", async () => {
    await openLoaded();
    const signAndDrop = async () => {
      await sign();
      await gate.prompts[gate.prompts.length - 1]!.touchKey();
      await gate.request(`${path("a")}/approve`, "POST").drop();
      expect(textOf(TEST_IDS.errorBanner)).toBe(
        "We couldn't confirm that your signature arrived.",
      );
    };
    await signAndDrop();
    await gate.request(path("a")).drop();
    expect(textOf(TEST_IDS.errorBanner)).toBe(
      `We couldn't confirm that your signature arrived. ${page.notLoaded}`,
    );
    // It may have counted, so nobody signs again until a read works.
    expect(signDisabled()).toBe(true);
    await gate.request(path("a")).problem(500, "internal");
    expect(signDisabled()).toBe(true);
    await clickId(page.sign);
    expect(byTestId(gate.page, TEST_IDS.keyConfirmationConfirm)).toBeNull();
    expect(gate.prompts).toHaveLength(1);
    await event(page.event);
    await gate.request(path("a")).json(record("a"));
    expect(signDisabled()).toBe(false);
    expect(textOf(TEST_IDS.errorBanner)).toBe(
      "We couldn't confirm that your signature arrived. The latest state is shown.",
    );

    await signAndDrop();
    await gate.request(path("a")).json(record("a", ONE_OF_TWO));
    expect(textOf(TEST_IDS.errorBanner)).toBe(
      "We couldn't confirm that your signature arrived. The latest state is shown.",
    );
    expect(gate.text).toContain(page.count(1));
    // Nor once a later read has failed: the state on screen may be old by then.
    await gate.request(path("a")).drop();
    expect(textOf(TEST_IDS.errorBanner)).toBe("We couldn't confirm that your signature arrived.");
  });

  it("takes 'Nothing was signed' back once the reader's signature shows", async () => {
    await openLoaded();
    await sign();
    await gate.prompts[0]!.cancel();
    await gate.request(path("a")).json(record("a"));
    expect(gate.text).toContain("Nothing was signed.");
    await event(page.event);
    await gate.request(path("a")).json(record("a", ONE_OF_TWO));
    expect(gate.text).toContain(page.count(1));
    expect(gate.text).not.toContain("Nothing was signed.");
    if (page.confirms) {
      // Somebody who has approved a change can't approve it again.
      expect(byTestId(gate.page, page.sign)).toBeNull();
      expect(byTestId(gate.page, TEST_IDS.keyConfirmationConfirm)).toBeNull();
      return;
    }
    // It is about this attempt, so an older signature doesn't hide it.
    await sign();
    await gate.prompts[1]!.cancel();
    await gate.request(path("a")).json(record("a", ONE_OF_TWO));
    expect(gate.text).toContain("Nothing was signed.");
  });

  it("reloads after both kinds of 409 and is honest when that fails", async () => {
    await openLoaded();
    for (const code of ["invalid_state", "conflict"]) {
      for (const works of [true, false]) {
        await sign();
        await gate.prompts[gate.prompts.length - 1]!.touchKey();
        await gate.request(`${path("a")}/approve`, "POST").problem(409, code);
        const reload = gate.request(path("a"));
        await (works ? reload.json(record("a")) : reload.drop());
        const banner = textOf(TEST_IDS.errorBanner)!;
        expect(banner.includes("The latest state is shown."), `${code} ${works}`).toBe(works);
        expect(banner.includes("We couldn't load the latest state."), `${code} ${works}`).toBe(!works);
        // The refetch that follows every unlock.
        await gate.request(path("a")).json(record("a"));
      }
    }
  });

  it("does not swap the text when the reload after a failure signs something else", async () => {
    await openLoaded();
    await sign();
    await gate.prompts[0]!.touchKey();
    await gate.request(`${path("a")}/approve`, "POST").problem(409, "invalid_state");
    await gate.request(path("a")).json(swapped("a"));
    showsUnchanged("a");
    expect(byTestId(gate.page, page.changed)).not.toBeNull();
    expect(signDisabled()).toBe(true);
    expect(gate.text).not.toContain("The latest state is shown.");
    // It did load: the page says what changed instead.
    expect(gate.text).not.toContain("We couldn't load the latest state.");
  });

  it("gives up on a live refetch that never answers, but never on a signature", async () => {
    await openLoaded();
    await event(page.event);
    await gate.act(() => void vi.advanceTimersByTime(LIVE_REQUEST_TIMEOUT_MS));
    expect(gate.waiting(path("a"))).toHaveLength(0);
    showsUnchanged("a");
    await event(page.event);
    await gate.request(path("a")).json(record("a", page.partial));
    expect(gate.text).toContain(page.count(1));

    await sign();
    await gate.prompts[0]!.touchKey();
    await gate.act(() => void vi.advanceTimersByTime(10 * LIVE_REQUEST_TIMEOUT_MS));
    const twoOfTwo = { quorum: { required_people: 2, approved_people: 2, satisfied: true } };
    await gate.request(`${path("a")}/approve`, "POST").json(record("a", twoOfTwo));
    expect(gate.text).toContain(page.count(2));
    expect(byTestId(gate.page, TEST_IDS.errorBanner)).toBeNull();
  });

  it("refetches after a load that an event overlapped", async () => {
    await gate.open(path("a"));
    await event(page.event);
    expect(gate.waiting(path("a"))).toHaveLength(1);
    await gate.request(path("a")).json(record("a"));
    await gate.request(path("a")).json(record("a", ONE_OF_TWO));
    expect(gate.text).toContain(page.count(1));
  });

  it("runs one refetch at a time, so steady events still update the page", async () => {
    await openLoaded();
    await event(page.event);
    await event(page.event);
    await event(page.event);
    expect(gate.waiting(path("a"))).toHaveLength(1);
    await gate.request(path("a")).json(record("a", ONE_OF_TWO));
    expect(gate.text).toContain(page.count(1));
    await gate.act(() => void vi.advanceTimersByTime(300));
    expect(gate.waiting(path("a"))).toHaveLength(1);
  });

  it("keeps the notice true when someone else signs later", async () => {
    await openLoaded();
    await sign();
    await gate.prompts[0]!.touchKey();
    await gate.request(`${path("a")}/approve`, "POST").json(record("a", ONE_OF_TWO));
    expect(gate.text).toContain(page.recorded);
    await gate.request(path("a")).json(
      record("a", {
        status: page.name === "proposal approval" ? "applied" : "released",
        quorum: { required_people: 2, approved_people: 2, satisfied: true },
      }),
    );
    expect(gate.text).not.toContain("waiting for");
    expect(gate.text).not.toContain("more admin");
  });
});

describe("S-258-6 an open invite survives live updates", () => {
  const path = SIGNING_PAGES[1]!.path("a");
  const INVITE_URL = "https://gate.example/enroll#token=" + "t".repeat(43);
  const invite = {
    invite_id: "inv_" + "a".repeat(32),
    url: INVITE_URL,
    expires_at: "2026-12-27T00:15:00Z",
    person: { person_id: PERSON_ID, github_login: "alice" },
  };
  const applied = proposal("a", { status: "applied" });
  const gone = proposal("a", { status: "superseded" });
  const createInvite = () =>
    gate.pending.find((request) => request.method === "POST") as PendingRequest;

  const shownInvite = () =>
    byTestId(gate.page, TEST_IDS.proposalInviteUrl)?.value ?? null;

  it("drops an answer in flight when the invite is created, then holds updates until it is dismissed", async () => {
    await gate.open(path);
    await gate.request(path).json(applied);
    await event("proposal.superseded");
    const inFlight = gate.request(path);
    await clickId(TEST_IDS.proposalInviteCreateButton);
    await inFlight.json(gone);
    await createInvite().json(invite, 201);
    expect(shownInvite()).toBe(INVITE_URL);

    await event("proposal.superseded");
    expect(gate.waiting(path)).toHaveLength(0);
    expect(shownInvite()).toBe(INVITE_URL);

    await clickId(TEST_IDS.proposalInviteDismissButton);
    await gate.request(path).json(gone);
    expect(gate.text).toContain("Out of date");
    expect(shownInvite()).toBeNull();
    expect(findAll(gate.page, (el) => el.value === INVITE_URL)).toEqual([]);
  });

  it("reads the change again after a refused invite, and the refusal says nothing of that read", async () => {
    await gate.open(path);
    await gate.request(path).json(applied);
    for (const works of [false, true]) {
      await clickId(TEST_IDS.proposalInviteCreateButton);
      await createInvite().problem(409, "invalid_state");
      const refused = "No invite link was made: the gate said that this change can't give one.";
      expect(gate.text).toContain(refused);
      expect(gate.waiting(path)).toHaveLength(1);
      await (works ? gate.request(path).json(applied) : gate.request(path).drop());
      expect(gate.text).toContain(refused);
      expect(gate.text).not.toContain("latest state");
      // An older answer on screen is said once, by the page's own note.
      expect(gate.text.includes("Couldn't refresh. This may be out of date.")).toBe(!works);
    }
  });
});

function prDetail(number: number, letter = String(number)): PRDetail {
  const decision = {
    decision_id: letter.repeat(64),
    head_sha: letter.repeat(40),
    base_sha: "2".repeat(40),
    base_ref: "main",
    policy_hash: "p".repeat(64),
    class: "ordinary",
    status: "held",
    complete: true,
    valid: true,
    opened_seq: 1,
    recorded_seq: 2,
    denies: { state: "none", needed: 0, people: 0, items: [] },
  };
  return {
    denies: { state: "none", needed: 0, people: 0, items: [] },
    owner: "acme",
    repo: "app",
    number,
    snapshot: null,
    input: { input_hash: letter.repeat(64), readable: true, reasons: [] },
    current: true,
    decision: { ...decision, repo: "app", number, passes: false, reasons: [], verdicts: [], settlement: null },
    history: [],
    history_truncated: false,
  } as unknown as PRDetail;
}

function prContent(number: number, title: string, letter = String(number)): PRContent {
  return {
    owner: "acme",
    repo: "app",
    number,
    input_hash: letter.repeat(64),
    head: letter.repeat(40),
    base: "2".repeat(40),
    title,
    body: "",
    title_truncated: false,
    body_truncated: false,
    diff: { state: "unavailable", text: "", truncated: false },
    runs: [],
  };
}

describe("S-258-2 the pull request page shows only the pull request in the URL", () => {
  const api = (number: number) => `/prs/acme/app/${number}`;
  const answer = async (number: number, title: string, letter?: string) => {
    await gate.request(api(number)).json(prDetail(number, letter));
    await gate.request(`${api(number)}/content`).json(prContent(number, title, letter));
    await gate.request(`${api(number)}/explain`).problem(500, "internal");
  };
  const refetch = async (number: number, letter?: string) => {
    await event("decision.recorded");
    await gate.request(api(number)).json(prDetail(number, letter));
    await gate.request(`${api(number)}/explain`).problem(500, "internal");
  };

  it("drops a late answer and a late release request for the one left behind", async () => {
    await gate.open(api(1));
    await answer(1, "First one");
    await event("decision.recorded");
    const late = gate.request(api(1));
    const lateExplain = gate.request(`${api(1)}/explain`);
    await clickId(TEST_IDS.releaseStartButton);
    const lateRelease = gate.request("/release-requests", "POST");

    await visit(api(2));
    await answer(2, "Second one");
    expect(textOf(TEST_IDS.releaseStartButton)).toBe("Release");
    await late.json(prDetail(1));
    await lateExplain.problem(500, "internal");
    await lateRelease.json(release("a"), 201);
    expect(gate.text).toContain("Second one");
    expect(gate.text).toContain("app #2");
    expect(gate.text).not.toContain("app #1");
    expect(miniWindow.location).toHaveProperty("pathname", api(2));

    await clickId(TEST_IDS.releaseStartButton);
    expect(gate.request("/release-requests", "POST").body).toEqual({ decision_id: "2".repeat(64) });
  });

  it("shows the page and live updates without waiting for people's names", async () => {
    gate.holdPeople = true;
    await gate.open(api(1));
    await answer(1, "First one");
    expect(gate.text).toContain("First one");
    const released = prDetail(1);
    Object.assign(released.decision!, { passes: true });
    await event("release.recorded");
    await gate.request(api(1)).json(released);
    await gate.request(`${api(1)}/explain`).json({
      ...EXPLAIN,
      decision_id: "1".repeat(64),
      passes: true,
      requires_person: false,
      release: { ...EXPLAIN.release, allowed: false },
      viewer: undefined,
      summary: `Released: a person released this decision with a key (by ${PERSON_ID} at 2026-12-27T09:30:00Z).`,
    });
    expect(textOf(TEST_IDS.releasePanel)).toContain("Signed with a key.");
    expect(gate.waiting("/people")).toHaveLength(1);
    await gate.request("/people").json(PEOPLE);
    expect(textOf(TEST_IDS.releasePanel)).toContain("Signed by alice at 2026-12-27 09:30 UTC.");
  });

  it("S-364-1 opens the confirmation here when the reader stays", async () => {
    await gate.open(api(1));
    await answer(1, "First one");
    await clickId(TEST_IDS.releaseStartButton);
    const { action } = release("1");
    await gate
      .request("/release-requests", "POST")
      .json(release("1", { action: { ...action, pr: 1 } }), 201);
    expect(miniWindow.location).toHaveProperty("pathname", api(1));
    expect(textOf(TEST_IDS.keyConfirmation)).toContain("First one");
  });

  it("rereads the content on the next event after a content refetch failed", async () => {
    await gate.open(api(1));
    await answer(1, "Old title");
    await refetch(1, "9");
    await gate.request(`${api(1)}/content`).drop();
    // The old title belongs to the old input, and nothing of the new commit is here yet.
    expect(gate.text).not.toContain("Old title");
    expect(gate.text).toContain("Pull request #1");
    expect(gate.text).not.toContain("You're now looking at");
    expect(gate.text).toContain("The decision shown is for commit 9999999.");
    expect(gate.text).toContain("The latest title, description and diff aren't loaded. Use Refresh.");

    await refetch(1, "9");
    await gate.request(`${api(1)}/content`).json(prContent(1, "New title", "9"));
    expect(gate.text).toContain("New title");
    expect(gate.text).toContain("You're now looking at commit 9999999.");
    expect(gate.text).not.toContain("aren't loaded");

    // Nothing changed since, so the content (up to 1 MiB) is not read again.
    await refetch(1, "9");
    expect(gate.waiting(`${api(1)}/content`)).toHaveLength(0);
  });

  it("refetches after a load that an event overlapped", async () => {
    await gate.open(api(1));
    await event("pr.input");
    await answer(1, "Old title");
    await gate.request(api(1)).json(prDetail(1));
    await gate.request(`${api(1)}/explain`).problem(500, "internal");
    await gate.request(`${api(1)}/content`).json(prContent(1, "New title"));
    expect(gate.text).toContain("New title");
  });

  it("says the state was refreshed after a 409 only when it was", async () => {
    await gate.open(api(1));
    await answer(1, "First one");
    await clickId(TEST_IDS.releaseStartButton);
    await gate.request("/release-requests", "POST").problem(409, "invalid_state");
    expect(gate.text).not.toContain("the state was refreshed");
    const released = prDetail(1);
    Object.assign(released.decision!, { passes: true });
    await gate.request(api(1)).json(released);
    await gate.request(`${api(1)}/explain`).problem(500, "internal");
    await gate.request(`${api(1)}/content`).json(prContent(1, "First one"));
    expect(gate.text).toContain("This decision is no longer releasable; the state was refreshed.");
  });

  it("says that the release couldn't start while nothing shows why", async () => {
    await gate.open(api(1));
    await answer(1, "First one");
    await clickId(TEST_IDS.releaseStartButton);
    await gate.request("/release-requests", "POST").problem(409, "invalid_state");
    await answer(1, "First one");
    expect(gate.text).toContain("The release couldn't start. Read what changed, then try again.");
    // explainHold failed, so nothing says that the gate would start one now.
    expect(textOf(TEST_IDS.releaseStartButton)).toBeNull();
    expect(gate.text).not.toContain("the state was refreshed");
  });

  it("says only what went wrong when the reload after a 409 fails", async () => {
    await gate.open(api(1));
    await answer(1, "First one");
    await clickId(TEST_IDS.releaseStartButton);
    await gate.request("/release-requests", "POST").problem(409, "invalid_state");
    for (const request of [...gate.pending]) {
      await request.drop();
    }
    expect(gate.text).toContain("Can't reach the gate.");
    expect(gate.text).not.toContain("the state was refreshed");
  });
});

/** Adds first-check's verdict, and the run behind it, to a decision. */
function withVerdict(detail: PRDetail, runId: string, kind = "deny"): PRDetail {
  detail.decision!.reasons = kind === "deny" ? [{ code: "deny_threshold" }] : [];
  detail.decision!.verdicts = [
    {
      check: "first-check",
      kind,
      at: 1,
      seq: 3,
      run: {
        run_id: runId,
        attempts: 1,
        outcome: kind,
        error: "",
        provider: "p",
        model: "m",
        output_digest: "o".repeat(64),
        cost_micros: 1,
        tokens_in: 1,
        tokens_out: 1,
        latency_ms: 1,
      },
    },
  ] as NonNullable<PRDetail["decision"]>["verdicts"];
  return detail;
}

/** Content whose diff adds a line that only this commit has, and one finding on it. */
function withRun(content: PRContent, runId: string, message: string): PRContent {
  const text = [
    "diff --git a/a.txt b/a.txt",
    "--- a/a.txt",
    "+++ b/a.txt",
    "@@ -1 +1,2 @@",
    " one",
    `+added by ${content.title}`,
    "",
  ].join("\n");
  return {
    ...content,
    diff: { state: "ok", text, truncated: false },
    runs: [
      {
        check: "first-check",
        run_id: runId,
        output: `output of ${runId}`,
        truncated: false,
        findings: [
          {
            check: "first-check",
            kind: "model",
            side: "",
            status: "",
            path: "a.txt",
            normalized: "",
            protected: "",
            line: 2,
            message,
          },
        ],
        findings_truncated: false,
      },
    ],
  };
}

describe("S-258-3 evidence is only shown for the decision it belongs to", () => {
  const api = "/prs/acme/app/1";
  const NONE_RECORDED = "No findings were recorded for this check.";
  const FOUND = "first-check found 1 problem";
  const oldDetail = () => withVerdict(prDetail(1), "run-old");
  const newDetail = () => withVerdict(prDetail(1, "9"), "run-new");
  const oldContent = () => withRun(prContent(1, "Old title"), "run-old", "old finding");
  const newContent = () => withRun(prContent(1, "New title", "9"), "run-new", "new finding");
  const detailAndExplain = async (detail: PRDetail) => {
    await gate.request(api).json(detail);
    await gate.request(`${api}/explain`).problem(500, "internal");
  };
  const open = async (detail: PRDetail, content: PRContent) => {
    await gate.open(api);
    await detailAndExplain(detail);
    await gate.request(`${api}/content`).json(content);
  };
  const refetch = async (detail: PRDetail) => {
    await event("decision.recorded");
    await detailAndExplain(detail);
  };
  const contentReads = () => gate.waiting(`${api}/content`);
  /** `changed`: it changed on screen, so the banner says that until the reader asks for the new one. */
  const showsOnlyNew = (changed = false) => {
    expect(textOf(TEST_IDS.prSummary)).toBe(changed ? "This changed while you were reading" : `Held: ${FOUND}`);
    expect(textOf(TEST_IDS.prHeldReasons)).toContain("new finding");
    expect(gate.text).toContain("added by New title");
    expect(gate.text).not.toContain("old finding");
    expect(gate.text).not.toContain("Old title");
    expect(gate.text).not.toContain("aren't loaded");
  };

  it.each(["problem", "drop"] as const)(
    "shows nothing of the old commit after a new push when the content read fails (%s)",
    async (failure) => {
      await open(oldDetail(), oldContent());
      expect(textOf(TEST_IDS.prHeldReasons)).toContain("old finding");
      expect(textOf(TEST_IDS.prSummary)).toBe(`Held: ${FOUND}`);

      await refetch(newDetail());
      const read = gate.request(`${api}/content`);
      await (failure === "drop" ? read.drop() : read.problem(500, "internal"));
      expect(gate.text).not.toContain("old finding");
      expect(gate.text).not.toContain("Old title");
      expect(gate.text).not.toContain("output of run-old");
      expect(textOf(TEST_IDS.prSummary)).not.toContain("found");
      expect(gate.text).not.toContain(NONE_RECORDED);
      expect(gate.text).not.toContain("No recorded input");
      expect(gate.text).not.toContain("You're now looking at");
      expect(gate.text).toContain("The decision shown is for commit 9999999.");
      expect(gate.text).toContain(
        "The latest findings, title, description and diff aren't loaded. Use Refresh.",
      );
      expect(textOf(TEST_IDS.prHeldReasons)).toContain("Its findings aren't loaded. Use Refresh.");
      // It waits for the next event instead of retrying by itself.
      await gate.act(() => void vi.advanceTimersByTime(30_000));
      expect(contentReads()).toHaveLength(0);

      await refetch(newDetail());
      await gate.request(`${api}/content`).json(newContent());
      showsOnlyNew(true);
      expect(gate.text).toContain("You're now looking at commit 9999999.");
    },
  );

  it("says findings aren't loaded, not that none exist, when a check objects and the read fails", async () => {
    const waiting = prDetail(1);
    Object.assign(waiting.decision!, { status: "deciding", recorded_seq: null, passes: null });
    await open(waiting, { ...oldContent(), runs: [] });
    await refetch(oldDetail());
    await gate.request(`${api}/content`).problem(500, "internal");
    expect(textOf(TEST_IDS.prHeldReasons)).toContain(
      "This check objected. Its findings aren't loaded. Use Refresh.",
    );
    expect(gate.text).not.toContain(NONE_RECORDED);
    expect(gate.text).toContain("The latest findings aren't loaded. Use Refresh.");
    // The commit is the same, so its title and diff are still right.
    expect(gate.text).toContain("Old title");
    expect(gate.text).toContain("added by Old title");

    await refetch(oldDetail());
    await gate.request(`${api}/content`).json(oldContent());
    expect(textOf(TEST_IDS.prHeldReasons)).toContain("old finding");
    expect(gate.text).not.toContain("aren't loaded");
  });

  it("rereads content that a first load read before the run was recorded", async () => {
    await open(oldDetail(), { ...oldContent(), runs: [] });
    expect(textOf(TEST_IDS.prHeldReasons)).toContain("Its findings aren't loaded. Use Refresh.");
    expect(gate.text).not.toContain(NONE_RECORDED);
    expect(contentReads()).toHaveLength(0);

    await refetch(oldDetail());
    await gate.request(`${api}/content`).json(oldContent());
    expect(textOf(TEST_IDS.prHeldReasons)).toContain("old finding");
    expect(gate.text).not.toContain("aren't loaded");
    await refetch(oldDetail());
    expect(contentReads()).toHaveLength(0);
  });

  it("does the same when the first load's content is for the commit before", async () => {
    await open(newDetail(), oldContent());
    expect(gate.text).not.toContain("old finding");
    expect(gate.text).not.toContain("Old title");
    expect(gate.text).not.toContain(NONE_RECORDED);
    expect(gate.text).toContain("The latest findings, title, description and diff aren't loaded.");
    await refetch(newDetail());
    await gate.request(`${api}/content`).json(newContent());
    showsOnlyNew();
  });

  it("says nothing was loaded when the content was read before any input", async () => {
    await gate.open(api);
    await detailAndExplain(oldDetail());
    await gate.request(`${api}/content`).problem(404, "not_found");
    expect(gate.text).not.toContain("No recorded input");
    expect(gate.text).toContain("The diff isn't loaded. Use Refresh.");
    await refetch(oldDetail());
    await gate.request(`${api}/content`).json(oldContent());
    expect(textOf(TEST_IDS.prHeldReasons)).toContain("old finding");
  });

  it("doesn't use a newer content read either, and rereads it once per event only", async () => {
    await open(oldDetail(), oldContent());
    // A push lands between the two reads of a refetch, over and over.
    await refetch(withVerdict(prDetail(1), "run-old", "grey"));
    for (let i = 0; i < 3; i++) {
      await gate.request(`${api}/content`).json(newContent());
      expect(gate.text).not.toContain("new finding");
      expect(gate.text).not.toContain("New title");
      expect(gate.text).not.toContain(NONE_RECORDED);
      await gate.act(() => void vi.advanceTimersByTime(30_000));
      expect(gate.pending).toHaveLength(0);
      await refetch(oldDetail());
      expect(contentReads()).toHaveLength(1);
    }
    await contentReads()[0]!.json(oldContent());
    expect(textOf(TEST_IDS.prHeldReasons)).toContain("old finding");
  });

  it("doesn't pass another decision's output off as this one's", async () => {
    // A policy change decides the same commit again; its checks haven't answered.
    const again = prDetail(1);
    Object.assign(again.decision!, { decision_id: "8".repeat(64) });
    await open(oldDetail(), oldContent());
    await refetch(again);
    await gate.request(`${api}/content`).drop();
    expect(textOf(TEST_IDS.prSummary)).not.toContain("found");
    expect(textOf(TEST_IDS.prHeldReasons)).not.toContain("old finding");
    expect(textOf(TEST_IDS.prVerdicts)).toContain("The output may be from another decision.");

    // The new decision's run has another id, even for the same check and commit.
    await refetch(withVerdict(again, "run-again"));
    await gate.request(`${api}/content`).drop();
    expect(textOf(TEST_IDS.prHeldReasons)).toContain("Its findings aren't loaded. Use Refresh.");
    expect(gate.text).not.toContain("You're now looking at");
    expect(gate.text).toContain("The decision shown is for commit 1111111.");
    expect(gate.text).not.toContain("old finding");
    expect(gate.text).not.toContain("output of run-old");
  });

  it("says a passing check's findings aren't loaded", async () => {
    await open(withVerdict(prDetail(1), "run-new", "pass"), oldContent());
    expect(textOf(TEST_IDS.prPassingChecks)).toContain("Its findings aren't loaded. Use Refresh.");
    expect(gate.text).not.toContain("old finding");
  });

  it("ignores a live answer that is older than a Refresh", async () => {
    await open(oldDetail(), oldContent());
    await event("decision.recorded");
    const older = gate.request(api);
    const olderExplain = gate.request(`${api}/explain`);
    await clickNamed("Refresh");
    await gate.waiting(api)[1]!.json(newDetail());
    await gate.waiting(`${api}/explain`)[1]!.problem(500, "internal");
    await gate.request(`${api}/content`).json(newContent());
    await older.json(oldDetail());
    await olderExplain.problem(500, "internal");
    for (const read of contentReads()) {
      await read.json(oldContent());
    }
    showsOnlyNew();
  });

  it("doesn't describe a hold in a released decision's panel", async () => {
    const released = oldDetail();
    Object.assign(released.decision!, { passes: true });
    await gate.open(api);
    await gate.request(api).json(released);
    await gate.request(`${api}/content`).json(oldContent());
    // Read just before the release was recorded.
    await gate.request(`${api}/explain`).json({
      ...EXPLAIN,
      decision_id: "1".repeat(64),
      viewer: undefined,
      summary: "Held: the change does not pass the gate.",
    });
    expect(textOf(TEST_IDS.releasePanel)).toContain("Signed with a key.");
    expect(textOf(TEST_IDS.releasePanel)).not.toContain("Held:");
  });

  it("keeps updating after a refetch that never answers", async () => {
    await open(oldDetail(), oldContent());
    await event("decision.recorded");
    await event("decision.recorded");
    expect(gate.waiting(api)).toHaveLength(1);
    await gate.act(() => void vi.advanceTimersByTime(LIVE_REQUEST_TIMEOUT_MS));
    expect(gate.waiting(api)).toHaveLength(0);
    expect(textOf(TEST_IDS.prHeldReasons)).toContain("old finding");
    // The event that waited behind it refetches.
    await gate.act(() => void vi.advanceTimersByTime(300));
    await detailAndExplain(newDetail());
    await gate.request(`${api}/content`).json(newContent());
    showsOnlyNew(true);
  });
});

describe("S-258-2 the pull request list keeps its rows when requests overlap", () => {
  const allUrl = (cursor = "") => (cursor ? `/prs?cursor=${cursor}` : "/prs");
  const needsUrl = (cursor = "") =>
    cursor ? `/prs?status=needs_release&cursor=${cursor}` : "/prs?status=needs_release";
  const row = (number: number, title = `Title ${number}`): PRSummary =>
    prSummary({
      number,
      title,
      passes: false,
      decision: { opened_seq: number },
    });
  const page = (items: PRSummary[], next: string | null) => ({
    items,
    next_cursor: next,
  });
  const shown = () =>
    findAll(byTestId(gate.page, TEST_IDS.prs)!, (el) => el.tagName === "BDI").map(
      (el) => el.textContent,
    );
  const policy = async () => {
    for (const request of gate.waiting("/policy")) {
      await request.problem(404, "not_found");
    }
  };
  const answerInitial = async (items: PRSummary[], cursor: string | null = null) => {
    await gate.request(allUrl()).json(page(items, cursor));
    await gate.request(needsUrl()).json(page([], null));
    await policy();
  };

  it("lets a live refetch neither drop nor repeat rows that Load more adds", async () => {
    await gate.open("/prs");
    await answerInitial([row(3), row(2)], "c1");
    expect(shown()).toEqual(["Title 3", "Title 2"]);

    await event("decision.recorded");
    const live = gate.request(allUrl());
    await clickNamed("Load more");
    // #2 moved since the first page was read, so the next page repeats it.
    await gate.request(allUrl("c1")).json(page([row(2, "Title 2 new"), row(1)], null));
    expect(shown()).toEqual(["Title 3", "Title 2 new", "Title 1"]);
    await live.json(page([row(4), row(3)], "c1"));
    await policy();
    // The dropped refetch runs again and covers both pages.
    await gate.request(allUrl()).json(page([row(4), row(3)], "c2"));
    await gate.request(allUrl("c2")).json(page([row(2, "Title 2 new"), row(1)], null));
    await gate.request(needsUrl()).json(page([], null));
    await policy();
    expect(shown()).toEqual(["Title 4", "Title 3", "Title 2 new", "Title 1"]);
  });

  it("keeps a held pull request older than the first page on top", async () => {
    await gate.open("/prs");
    await gate.request(allUrl()).json(page([row(3), row(2)], "c1"));
    await gate.request(needsUrl()).json(page([row(1)], null));
    await policy();
    expect(shown()).toEqual(["Title 3", "Title 2", "Title 1"]);
  });

  it("keeps updating after a refetch that never answers", async () => {
    await gate.open("/prs");
    await answerInitial([row(1)]);
    await event("decision.recorded");
    await gate.act(() => void vi.advanceTimersByTime(LIVE_REQUEST_TIMEOUT_MS));
    expect(gate.pending).toHaveLength(0);
    await event("decision.recorded");
    await gate.request(allUrl()).json(page([row(2)], null));
    await gate.request(needsUrl()).json(page([], null));
    await policy();
    expect(shown()).toEqual(["Title 2"]);
  });

  it("clears a load error once a live refetch works", async () => {
    await gate.open("/prs");
    await gate.request(allUrl()).drop();
    await policy();
    expect(gate.text).toContain("Can't reach the gate.");
    await event("decision.recorded");
    await gate.request(allUrl()).json(page([row(1)], null));
    await gate.request(needsUrl()).json(page([], null));
    await policy();
    expect(shown()).toEqual(["Title 1"]);
    expect(gate.text).not.toContain("Can't reach the gate.");
  });
});

describe("S-276-3 the last-key warning follows other changes", () => {
  const path = `/proposals/prp_${"a".repeat(32)}`;
  const revoke = proposal("a", {
    action: {
      action: "key.revoke",
      org: "acme",
      base_policy_hash: "b".repeat(64),
      applies_at: 1800000000,
      nonce: "a".repeat(43),
      expires: 1900000000,
      credential_id: "K2",
    },
  } as Partial<Proposal>);
  const key = (credential_id: string, status = "active") =>
    ({
      credential_id,
      person: { person_id: PERSON_ID, github_login: "alice" },
      aaguid: "0".repeat(32),
      backup_eligible: false,
      enrolled_at: "2026-12-20T12:00:00Z",
      usable_after: "2026-12-20T12:00:00Z",
      status,
    }) as unknown as CredentialSummary;
  const RULES = {
    policy: { release: { approvers: [], allow_synced_passkeys: false }, governance: { admin_quorum: 1 } },
    policy_hash: "b".repeat(64),
    policy_seq: 1,
  };
  const facts = async (keys: CredentialSummary[]) => {
    await gate.request("/keys").json({ items: keys });
    await gate.request("/policy").json(RULES);
  };
  const warning = () => textOf(TEST_IDS.proposalLastKeyWarning);
  const canSign = () => !byTestId(gate.page, TEST_IDS.proposalApproveButton)!.hasAttribute("disabled");

  it.each(["proposal.applied", "credential.revoked"])(
    "warns once a second open revoke is approved elsewhere (%s)",
    async (type) => {
      await gate.open(path);
      await gate.request(path).json(revoke);
      expect(gate.text).toContain("Checking whether this is");
      await facts([key("K1"), key("K2")]);
      expect(warning()).toBeNull();
      expect(gate.text).not.toContain("Checking whether this is");

      await event(type);
      await gate.request(path).json(revoke);
      await facts([key("K1", "revoked"), key("K2")]);
      expect(warning()).toContain("This is your last usable key.");
      expect(warning()).toContain("Not enough other admins have a usable key");
      // Advice only.
      expect(canSign()).toBe(true);
    },
  );

  it("keeps the warning during a reread and says it can't tell when that fails", async () => {
    await gate.open(path);
    await gate.request(path).json(revoke);
    await facts([key("K2")]);
    expect(warning()).toContain("This is your last usable key.");
    await event("credential.enrolled");
    await gate.request(path).json(revoke);
    expect(warning()).toContain("This is your last usable key.");
    // News during a read is covered by one more read, not by a pile of them.
    await event("credential.revoked");
    await gate.request(path).json(revoke);
    expect(gate.waiting("/keys")).toHaveLength(1);
    await facts([key("K1"), key("K2")]);
    expect(warning()).toBeNull();
    await gate.request("/keys").problem(500, "internal");
    await gate.request("/policy").json(RULES);
    expect(warning()).toContain("can't tell whether");
    expect(gate.waiting("/keys")).toHaveLength(0);
  });
});
