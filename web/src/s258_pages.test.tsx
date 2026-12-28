/**
 * Page-level tests for S-258: the real App, routes, live feed and refresh gate,
 * with a hand-played gate. They cover the code that connects the pieces, which
 * the unit tests of the gate and the static screen tests cannot.
 */
import { byTestId, buttonNamed, click, findAll, miniWindow } from "./testing/miniDom";
import { FakeGate, PERSON_ID, type PendingRequest } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PRContent, PRDetail, PRSummary, Proposal, ReleaseRequest } from "./api/client";
import { TEST_IDS } from "./testids";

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
    recorded: "Approval recorded — waiting for 1 more",
  },
];

const PEOPLE = { items: [{ person_id: PERSON_ID, github_login: "alice", roles: ["admin"] }] };

const ONE_OF_TWO = {
  quorum: { required_people: 2, approved_people: 1, satisfied: false },
  approvals: [
    { person_id: PERSON_ID, credential_id: "cred", signed_at: "2026-12-26T12:05:00Z", seq: 9 },
  ],
};

describe.each(SIGNING_PAGES)("S-258-6 $name never swaps what is being signed", (page) => {
  const { path, record } = page;
  /** Another action under the same id. */
  const swapped = (letter: string) =>
    record(letter, { digest: "Z".repeat(43), display: "another action" });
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
      await clickId(page.sign);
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
    expect(gate.text).toContain("1 / 2 people approved");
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
    await gate.request(path("a")).json(record("a", ONE_OF_TWO));
    await event(page.event);
    const inFlight = gate.request(path("a"));
    await clickId(page.sign);
    await gate.request("/people").json(PEOPLE);
    await inFlight.json(swapped("a"));
    expect(gate.text).toContain("alice (You)");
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
    expect(gate.text).toContain("1 / 2 people approved");
    showsUnchanged("a");
  });

  it("drops an answer already in flight when the key prompt opens", async () => {
    await openLoaded();
    await event(page.event);
    const inFlight = gate.request(path("a"));
    await clickId(page.sign);
    expect(gate.prompts.map((prompt) => prompt.digest)).toEqual(["a".repeat(43)]);
    await inFlight.json(swapped("a"));
    showsUnchanged("a");
    expect(byTestId(gate.page, page.changed)).toBeNull();
  });

  it("starts no refetch while the key prompt is open and one when it closes", async () => {
    await openLoaded();
    await clickId(page.sign);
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
    await clickId(page.sign);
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
    expect(gate.text).toContain("1 / 2 people approved");
  });

  it("carries no result, answer or error into another request", async () => {
    await openLoaded();
    await clickId(page.sign);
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
    await clickId(page.sign);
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
      await clickId(page.sign);
      await gate.prompts[gate.prompts.length - 1]!.touchKey();
      await gate.request(`${path("a")}/approve`, "POST").drop();
      expect(textOf(TEST_IDS.errorBanner)).toBe(
        "We couldn't confirm that your signature arrived.",
      );
    };
    await signAndDrop();
    await gate.request(path("a")).drop();
    expect(textOf(TEST_IDS.errorBanner)).toBe(
      "We couldn't confirm that your signature arrived. We couldn't load the latest state. Use Refresh before you try again.",
    );
    await gate.request(path("a")).json(record("a"));

    await signAndDrop();
    await gate.request(path("a")).json(record("a", ONE_OF_TWO));
    expect(textOf(TEST_IDS.errorBanner)).toBe(
      "We couldn't confirm that your signature arrived. The latest state is shown.",
    );
    expect(gate.text).toContain("1 / 2 people approved");
  });

  it("reloads after both kinds of 409 and is honest when that fails", async () => {
    await openLoaded();
    for (const code of ["invalid_state", "conflict"]) {
      for (const works of [true, false]) {
        await clickId(page.sign);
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
    await clickId(page.sign);
    await gate.prompts[0]!.touchKey();
    await gate.request(`${path("a")}/approve`, "POST").problem(409, "invalid_state");
    await gate.request(path("a")).json(swapped("a"));
    showsUnchanged("a");
    expect(byTestId(gate.page, page.changed)).not.toBeNull();
    expect(signDisabled()).toBe(true);
    expect(gate.text).not.toContain("The latest state is shown.");
  });

  it("refetches after a load that an event overlapped", async () => {
    await gate.open(path("a"));
    await event(page.event);
    expect(gate.waiting(path("a"))).toHaveLength(1);
    await gate.request(path("a")).json(record("a"));
    await gate.request(path("a")).json(record("a", ONE_OF_TWO));
    expect(gate.text).toContain("1 / 2 people approved");
  });

  it("runs one refetch at a time, so steady events still update the page", async () => {
    await openLoaded();
    await event(page.event);
    await event(page.event);
    await event(page.event);
    expect(gate.waiting(path("a"))).toHaveLength(1);
    await gate.request(path("a")).json(record("a", ONE_OF_TWO));
    expect(gate.text).toContain("1 / 2 people approved");
    await gate.act(() => void vi.advanceTimersByTime(300));
    expect(gate.waiting(path("a"))).toHaveLength(1);
  });

  it("keeps the notice true when someone else signs later", async () => {
    await openLoaded();
    await clickId(page.sign);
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

  it("drops an answer in flight when the invite is created, then holds updates until it is dismissed", async () => {
    await gate.open(path);
    await gate.request(path).json(applied);
    await event("proposal.superseded");
    const inFlight = gate.request(path);
    await clickId(TEST_IDS.proposalInviteCreateButton);
    await inFlight.json(gone);
    await createInvite().json(invite, 201);
    expect(textOf(TEST_IDS.proposalInviteUrl)).toBe(INVITE_URL);

    await event("proposal.superseded");
    expect(gate.waiting(path)).toHaveLength(0);
    expect(textOf(TEST_IDS.proposalInviteUrl)).toBe(INVITE_URL);

    await clickId(TEST_IDS.proposalInviteDismissButton);
    await gate.request(path).json(gone);
    expect(gate.text).toContain("This proposal was superseded");
    expect(gate.text).not.toContain(INVITE_URL);
  });

  it("says the proposal was reloaded after a refused invite only when it was", async () => {
    await gate.open(path);
    await gate.request(path).json(applied);
    for (const works of [false, true]) {
      await clickId(TEST_IDS.proposalInviteCreateButton);
      await createInvite().problem(409, "invalid_state");
      const reload = gate.request(path);
      await (works ? reload.json(applied) : reload.drop());
      expect(gate.text.includes("The latest state is shown.")).toBe(works);
      expect(gate.text.includes("We couldn't load the latest state.")).toBe(!works);
      await gate.request(path).json(applied);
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
  };
  return {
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
    expect(textOf(TEST_IDS.releaseStartButton)).toBe("Review and release");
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
      decision_id: "1".repeat(64),
      status: "released",
      summary: `Released by ${PERSON_ID}.`,
    });
    expect(textOf(TEST_IDS.releasePanel)).toContain("Released with a key.");
    expect(gate.waiting("/people")).toHaveLength(1);
    await gate.request("/people").json(PEOPLE);
    expect(textOf(TEST_IDS.releasePanel)).toContain("Released by alice.");
  });

  it("still opens the release request when the reader stays", async () => {
    await gate.open(api(1));
    await answer(1, "First one");
    await clickId(TEST_IDS.releaseStartButton);
    await gate.request("/release-requests", "POST").json(release("a"), 201);
    expect(miniWindow.location).toHaveProperty("pathname", SIGNING_PAGES[0]!.path("a"));
  });

  it("rereads the content on the next event after a content refetch failed", async () => {
    await gate.open(api(1));
    await answer(1, "Old title");
    await refetch(1, "9");
    await gate.request(`${api(1)}/content`).drop();
    expect(gate.text).toContain("Old title");
    expect(gate.text).toContain("You're now looking at commit 9999999.");

    await refetch(1, "9");
    await gate.request(`${api(1)}/content`).json(prContent(1, "New title", "9"));
    expect(gate.text).toContain("New title");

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
    await answer(1, "First one");
    expect(gate.text).toContain("This decision is no longer releasable; the state was refreshed.");

    await clickId(TEST_IDS.releaseStartButton);
    await gate.request("/release-requests", "POST").problem(409, "invalid_state");
    for (const request of [...gate.pending]) {
      await request.drop();
    }
    expect(gate.text).toContain("Can't reach the gate.");
    expect(gate.text).not.toContain("the state was refreshed");
  });
});

describe.each([
  ["/holds", "status=needs_release", TEST_IDS.holdsTable],
  ["/prs", "", TEST_IDS.prsTable],
])("S-258-2 %s keeps its rows when requests overlap", (path, query, table) => {
  const url = (cursor = "") => {
    const parts = [query, cursor ? `cursor=${cursor}` : ""].filter(Boolean).join("&");
    return parts ? `/prs?${parts}` : "/prs";
  };
  const row = (number: number) =>
    ({ ...prDetail(number), title: `Title ${number}`, passes: false }) as unknown as PRSummary;
  const page = (numbers: number[], next: string | null) => ({
    items: numbers.map(row),
    next_cursor: next,
  });
  const shown = () =>
    findAll(byTestId(gate.page, table)!, (el) => el.tagName === "BDI").map((el) => el.textContent);
  const policy = async () => {
    for (const request of gate.waiting("/policy")) {
      await request.problem(404, "not_found");
    }
  };

  it("lets a live refetch neither drop nor repeat rows that Load more adds", async () => {
    await gate.open(path);
    await gate.request(url()).json(page([3, 2], "c1"));
    await policy();
    expect(shown()).toEqual(["Title 3", "Title 2"]);

    await event("decision.recorded");
    const live = gate.request(url());
    await clickNamed("Load more");
    // #2 moved since the first page was read, so the next page repeats it.
    await gate.request(url("c1")).json(page([2, 1], null));
    await live.json(page([4, 3], "c1"));
    await policy();
    expect(shown()).toEqual(["Title 3", "Title 2", "Title 1"]);

    // The dropped refetch runs again and covers both pages.
    await gate.request(url()).json(page([4, 3], "c2"));
    await gate.request(url("c2")).json(page([2, 1], null));
    await policy();
    expect(shown()).toEqual(["Title 4", "Title 3", "Title 2", "Title 1"]);
  });

  it("clears a load error once a live refetch works", async () => {
    await gate.open(path);
    await gate.request(url()).drop();
    await policy();
    expect(gate.text).toContain("Can't reach the gate.");
    await event("decision.recorded");
    await gate.request(url()).json(page([1], null));
    await policy();
    expect(shown()).toEqual(["Title 1"]);
    expect(gate.text).not.toContain("Can't reach the gate.");
  });
});
