/**
 * S-367-2: random walks over the approval page and its key confirmation, with a gate that
 * changes meanwhile (testing/changeModel.ts) and answers that come late, fail or get lost.
 * After each step the whole page is read, with the dialog and the closed sections:
 * - every line has a row that says when it is true, and is true, for an admin that the rules
 *   list, and for an Admin that they don't and a Member, whose signatures the gate always refuses;
 * - it is also true of what no answer says: whether the change's invite link was made or used;
 * - all of it fits one single answer about the change, never older than the one before, and
 *   not older than the newest read once that has succeeded;
 * - the box, the button and the dialog agree;
 * - the key is asked for this change only, and only while it still takes the approval.
 */
import { byTestId, buttonNamed, click, findAll, visibleText } from "./testing/miniDom";
import { FakeGate, PERSON_ID, type PendingRequest, SESSION } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  BOB,
  CAROL,
  CHANGE,
  ChangeModel,
  DIGEST,
  falseLine,
  keyOf,
  type KeysTold,
  type Known,
  NOW,
  PEOPLE,
  RULE_CHANGES,
  SENTENCES,
  TODAY,
  type Told,
  valuesOf,
} from "./testing/changeModel";
import { withExtraSeeds } from "./testing/randomSteps";
import { CHANGE_READERS } from "./testing/readers";
import { randomNumbers } from "./testing/releaseWalk";
import { TEST_IDS } from "./testids";

const SEEDS = Array.from({ length: 250 }, (_, index) => index + 1);
const STEPS = 40;
const met = new Set<string>();

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
});
afterEach(() => {
  vi.useRealTimers();
});

const LINK = {
  invite_id: "inv_1",
  url: "https://gate.example.com/enroll#token=x",
  expires_at: "2030-01-01T00:00:00Z",
  person: { person_id: BOB, github_login: "the invited person" },
};

/** A read of the change: what the gate had when it was asked, and which Refresh it belongs to. */
interface Read {
  request: PendingRequest;
  load: number;
  askedAt: number;
  /** The gate has answered; the answer is still on its way. */
  late?: Told;
}

/** How often a step is taken: what ends a change early, or says little, is rarer. */
const WEIGHTS: Array<[step: RegExp, weight: number]> = [
  [/^(?:open|sign|touch the key|the signature counts|it runs out)$/, 8],
  [/^(?:cancel the key|the key fails|time passes)$/, 2.5],
  [/another tab/, 1],
  [/superseded|rejects/, 0.3],
  [/restarts|refresh|gains or loses|lost|no event/, 0.6],
  [/refused|used before/, 1.5],
  [/^make the link$/, 4],
  [/makes the link|used for a key/, 0.1],
  [/: answered$/, 4],
];
const weightOf = (name: string) => WEIGHTS.find(([words]) => words.test(name))?.[1] ?? 1;

async function walk(seed: number): Promise<string[]> {
  vi.setSystemTime(NOW);
  const random = randomNumbers(seed);
  const chance = (part: number) => random() < part;
  const pick = <T,>(items: Array<[string, T]>): [string, T] => {
    let left = random() * items.reduce((sum, [name]) => sum + weightOf(name), 0);
    return items.find(([name]) => (left -= weightOf(name)) < 0) ?? items.at(-1)!;
  };
  const among = <T,>(items: readonly T[]) => items[Math.floor(random() * items.length)]!;
  const kind = among(["key.revoke", "key.revoke", "key.revoke", "policy.change", "policy.change", "policy.change", "key.enroll", "key.enroll", "person.add", "person.add"] as const);
  const own = kind === "key.enroll" && chance(0.5) ? { person_id: PERSON_ID } : {};
  const first = kind === "person.add" && chance(0.7) ? { first_key: true } : {};
  const model = new ChangeModel(kind, chance(0.35) ? 1 : 2, chance(0.5), chance(0.4), among(Object.keys(RULE_CHANGES)), { ...own, ...first });
  const reader = CHANGE_READERS[seed % 3]!;
  model.reader = reader;
  // The page is shown for good, so it can also be opened long after the change was applied.
  if ((kind === "key.enroll" || kind === "person.add") && chance(0.5)) {
    model.appliedBefore(among(["not made", "made", "used"] as const), chance(0.3));
  }
  const roles: Array<"admin" | "member"> = [reader === "member" ? "member" : "admin"];
  const people = { items: PEOPLE.items.map((one) => (one.person_id === PERSON_ID ? { ...one, roles } : one)) };
  const governance = { admins: reader === "listed admin" ? [PERSON_ID, BOB, CAROL] : [BOB, CAROL], admin_quorum: 1 };
  const today = { ...TODAY, policy: { ...TODAY.policy, governance } };
  const values = valuesOf(model);
  const gate = new FakeGate();
  gate.holdPeople = true;
  gate.ignoreAbort = chance(0.5);
  const steps: string[] = [];

  let load = 0;
  let reads: Read[] = [];
  /** The Refresh that each request for the full rules belongs to. */
  const fullReads = new Map<PendingRequest, number>();
  const keyReads = new Map<PendingRequest, { load: number; rules: boolean }>();
  /** Every answer about the change since the last Refresh. */
  let told: Told[] = [];
  let shownAtLeast = 0;
  /** How the newest read of the change ended. An older one that ends later doesn't count. */
  let last: { ok: boolean; askedAt: number } | null = null;
  let newest: PendingRequest | null = null;
  let keys: KeysTold = { other: "loading", rules: true };
  let full: Known["full"] = "loading";
  let attempt: Known["attempt"] = "none";
  /** A signature was lost and no read has succeeded since. */
  let unsure = false;
  let invite = "none" as Known["invite"];

  const el = (id: string) => byTestId(gate.page, id);
  const press = (id: string) => gate.act(() => click(el(id)));
  const enabled = (id: string) => {
    const button = el(id);
    return button !== null && !button.hasAttribute("disabled") && button.getAttribute("aria-disabled") !== "true";
  };
  const post = (path: string) => gate.waiting(path, "POST")[0];
  const fail = (request: PendingRequest) => (chance(0.5) ? request.drop() : request.problem(500, "internal"));

  /** Notes what the page asks for, answers the reads that no step is about, and finds the ones it gave up on. */
  const look = async () => {
    for (let round = 0; round < 10; round++) {
      const next = gate.pending.find(({ path }) => path === "/people" || path === "/policy" || path.startsWith("/events"));
      for (const request of gate.waiting("/keys")) {
        if (!keyReads.has(request)) keyReads.set(request, { load, rules: true });
      }
      for (const request of gate.waiting(`${CHANGE}/policy`)) {
        if (!fullReads.has(request)) fullReads.set(request, load);
      }
      for (const request of gate.waiting(CHANGE)) {
        if (reads.some((read) => read.request === request)) continue;
        reads.push({ request, load, askedAt: model.version });
        [newest, last] = [request, null];
      }
      if (!next) break;
      if (next.path === "/people") {
        await next.json(people);
      } else {
        const good = chance(0.8);
        for (const [request, read] of keyReads) {
          if (read.load === load && gate.pending.includes(request)) read.rules = good;
        }
        await (good ? next.json(today) : next.problem(500, "internal"));
      }
    }
    for (const read of reads.filter(({ request }) => !gate.pending.includes(request))) {
      reads = reads.filter((one) => one !== read);
      ended(read, null); // It took too long, and the page gave up on it.
    }
    for (const [request, read] of keyReads) {
      if (!gate.pending.includes(request)) keysEnded(request, read.load === load ? "failed" : null);
    }
  };
  /** Null when the answer is for a page from before a Refresh. */
  const keysEnded = (request: PendingRequest, other: KeysTold["other"] | null) => {
    if (other !== null) keys = { other, rules: keyReads.get(request)!.rules };
    keyReads.delete(request);
  };
  const ended = (read: Read, answer: Told | null) => {
    reads = reads.filter((one) => one !== read);
    if (read.load !== load) return;
    if (answer) told.push(answer);
    if (read.request !== newest) return;
    last = { ok: answer !== null, askedAt: read.askedAt };
    if (answer) unsure = false;
  };
  const event = async () => gate.event("proposal.approved", (ms) => vi.advanceTimersByTimeAsync(ms));

  const problem = (): string | null => {
    const prompt = gate.prompts.at(-1);
    const locked = attempt === "prompt" || attempt === "sent" || invite === "busy" || invite === "shown";
    const read = locked || !last ? null : last.ok ? "ok" : "failed";
    const page = findAll(gate.page, (one) => one.tagName === "SECTION" && one.getAttribute("class")?.includes("proposal-screen") === true)[0]!;
    const lines = [
      ...visibleText(page, { closed: true, buttons: false }).split("\n"),
      ...findAll(page, ({ tagName }) => tagName === "BUTTON").map((button) => button.textContent),
    ];
    if (!el(TEST_IDS.proposal)) {
      return lines.length <= 6 && !el(TEST_IDS.proposalState) && !el(TEST_IDS.keyConfirmation) && !/Remove|Change the rules|Let bob|Add dave|Add a key/.test(lines.join())
        ? null
        : `says something about a change that isn't loaded: ${lines.join(" | ")}`;
    }
    const details = findAll(page, (one) => one.tagName === "DETAILS" && one.textContent.startsWith("Technical details"))
      .map((one) => visibleText(one, { closed: true }))
      .join("\n");
    const known = (one: Told): Known => ({ reader, gate: model, invite, change: one.change, keys, full, now: Date.now(), attempt, read, details });
    const floor = Math.max(shownAtLeast, read === "ok" ? last!.askedAt : 0);
    const problems = told
      .filter(({ version }) => version >= floor)
      .map((one) => ({ one, wrong: falseLine(lines, known(one), values, met) }));
    const fits = problems.filter(({ wrong }) => wrong === null).map(({ one }) => one);
    if (fits.length === 0) {
      return problems.map(({ one, wrong }) => `against version ${one.version} (${one.change.status}): ${wrong}`).join("\n") || "shows an answer that is too old";
    }
    shownAtLeast = Math.min(...fits.map(({ version }) => version));
    const { change } = fits.at(-1)!;
    const isOpen = change.status === "pending" && !change.approvals.some(({ person_id }) => person_id === PERSON_ID);
    const count = lines.filter((line) => /^(?:alice \(You\)|bob|carol), \d/.test(line)).length;
    const readable = model.kind !== "policy.change" || full === "loaded";
    const rows: Array<[string, boolean]> = [
      ["the state is not the one of the box", el(TEST_IDS.proposalState)!.getAttribute("data-state") === change.status],
      [`${count} approvals are listed`, count === change.approvals.length],
      ["the page's button is wrong", (el(TEST_IDS.proposalApproveButton) !== null) === isOpen],
      ["the page's button works without all of the change", !enabled(TEST_IDS.proposalApproveButton) || (readable && !unsure)],
      ["the page's button is off for no reason", !isOpen || !readable || unsure || locked || read === null || enabled(TEST_IDS.proposalApproveButton)],
      ["the dialog can sign a closed change", !el(TEST_IDS.keyConfirmationConfirm) || (isOpen && readable)],
      ["the dialog can sign after a lost answer", !enabled(TEST_IDS.keyConfirmationConfirm) || !unsure],
      ["nothing says that the last read failed", read !== "failed" || el(TEST_IDS.staleNote) !== null || attempt !== "none"],
      ["the key signs something else", !prompt || prompt.digest === DIGEST],
    ];
    return rows.find(([, good]) => !good)?.[0] ?? null;
  };

  /** Everything that can happen next, by name. */
  const options = (): Record<string, () => Promise<unknown>> => {
    const can: Record<string, () => Promise<unknown>> = {};
    const prompt = gate.prompts.at(-1);
    if (enabled(TEST_IDS.proposalApproveButton) && !el(TEST_IDS.keyConfirmation)) {
      can.open = async () => {
        attempt = "none";
        await press(TEST_IDS.proposalApproveButton);
      };
    }
    if (enabled(TEST_IDS.keyConfirmationConfirm)) {
      can.sign = async () => {
        const asked = gate.prompts.length;
        await press(TEST_IDS.keyConfirmationConfirm);
        if (gate.prompts.length !== asked + 1) throw new Error("the confirmation asked for no key");
        attempt = "prompt";
      };
    }
    if (attempt === "prompt") {
      can["touch the key"] = async () => {
        attempt = "sent";
        await prompt!.touchKey();
      };
      can["cancel the key"] = async () => {
        attempt = "cancelled";
        await prompt!.cancel();
      };
      can["the key fails"] = async () => {
        attempt = "key error";
        await prompt!.fail("failed", "The key failed.");
      };
    } else if (prompt && gate.ignoreAbort && prompt.aborted) {
      can["touch a key prompt that was closed"] = () => prompt.touchKey();
    }
    if (el(TEST_IDS.keyConfirmation)) {
      can.close = async () => {
        if (attempt === "prompt") attempt = "none";
        await press(TEST_IDS.keyConfirmationClose);
      };
    }
    const refresh = buttonNamed(gate.page, "Refresh");
    if (refresh && !refresh.hasAttribute("disabled") && !el(TEST_IDS.keyConfirmation)) {
      can.refresh = async () => {
        load += 1;
        [told, last, shownAtLeast, unsure] = [[], null, 0, false];
        [keys, full, attempt, invite] = [{ other: "loading", rules: true }, "loading", "none", "none"];
        await gate.act(() => click(refresh));
      };
    }
    if (el(TEST_IDS.proposalRetryButton) && full === "failed") {
      can.retry = async () => {
        full = "loading";
        await press(TEST_IDS.proposalRetryButton);
      };
    }
    for (const read of reads) {
      const answer = async (one: Told) => {
        ended(read, one);
        await read.request.json(one.change);
      };
      const name = read.load === load ? "the change" : "the change, asked before a Refresh";
      if (read.late) {
        can[`${name}: a late answer`] = () => answer(read.late!);
      } else {
        can[`${name}: answered`] = () => answer(model.told());
        can[`${name}: read, answer late`] = async () => void (read.late = model.told());
      }
      can[`${name}: fails`] = async () => {
        ended(read, null);
        await fail(read.request);
      };
    }
    for (const [request, read] of keyReads) {
      const current = read.load === load;
      can["the keys: answered"] = async () => {
        keysEnded(request, current ? model.otherKey : null);
        await request.json({ items: [keyOf("K1"), keyOf("K2", model.otherKey)] });
      };
      can["the keys: fail"] = async () => {
        keysEnded(request, current ? "failed" : null);
        await fail(request);
      };
    }
    for (const request of gate.waiting(`${CHANGE}/policy`)) {
      const current = fullReads.get(request) === load;
      can["the full rules: answered"] = async () => {
        if (current) full = "loaded";
        await request.json(model.rules.full);
      };
      can["the full rules: fail"] = async () => {
        if (current) full = "failed";
        await fail(request);
      };
    }
    if (enabled(TEST_IDS.proposalInviteCreateButton)) {
      can["make the link"] = async () => {
        invite = "busy";
        await press(TEST_IDS.proposalInviteCreateButton);
      };
    }
    if (invite === "shown") {
      can["dismiss the link"] = async () => {
        invite = "none";
        await press(TEST_IDS.proposalInviteDismissButton);
      };
    }
    const asked = post("/enroll/invites");
    if (asked) {
      can["the link: answered"] = async () => {
        const status = model.makeLink();
        invite = status === 201 ? "shown" : status === 403 ? "refused" : "409";
        await (status === 201 ? asked.json(LINK, 201) : asked.problem(status, status === 403 ? "forbidden" : "invalid_state"));
      };
      can["the link: fails"] = async () => {
        if (chance(0.5)) model.makeLink();
        invite = "failed";
        await fail(asked);
      };
    }
    const sent = post(`${CHANGE}/approve`);
    if (sent) {
      if (JSON.stringify(sent.body) !== JSON.stringify({ assertion: { signed: DIGEST } })) {
        throw new Error("something else was sent than the signature of this change");
      }
      const settle = (how: Known["attempt"], end: () => Promise<void>) => async () => {
        attempt = how;
        unsure = how === "lost";
        await end();
      };
      const counts = () => model.approve(PERSON_ID);
      can["the signature counts"] = async () => {
        if (!counts()) return settle("invalid_state", () => sent.problem(409, "invalid_state"))();
        told.push(model.told());
        await settle("none", () => sent.json(model.change))();
      };
      can["the signature counts, answer lost"] = settle("lost", async () => {
        counts();
        await fail(sent);
      });
      can["the signature is lost"] = settle("lost", () => fail(sent));
      can["the signature is refused"] = settle("refused", () => sent.problem(403, "forbidden"));
      can["the signature was used before"] = settle("conflict", () => sent.problem(409, "conflict"));
      if (reader !== "listed admin") {
        delete can["the signature counts"];
        delete can["the signature was used before"];
      }
    }
    for (const [name, happen] of Object.entries(model.events())) {
      can[name] = async () => {
        happen();
        await event();
      };
      can[`${name}, no event`] = async () => happen();
    }
    can["time passes"] = () => gate.act(() => void vi.advanceTimersByTime(15_000));
    can["the gate restarts"] = async () => {
      for (const read of reads) ended(read, null);
      if (attempt === "sent") [attempt, unsure] = ["lost", true];
      if (invite === "busy") invite = "failed";
      for (const request of [...gate.pending]) {
        if (request.path === "/keys") keysEnded(request, keyReads.get(request)!.load === load ? "failed" : null);
        if (fullReads.get(request) === load) full = "failed";
        await request.drop();
      }
    };
    return can;
  };

  const step = async (name: string, run: () => Promise<unknown>) => {
    steps.push(name);
    await run();
    await look();
    const wrong = problem();
    if (wrong) {
      throw new Error(`seed ${seed}, step ${steps.length}: ${wrong}\n${steps.join(" > ")}`);
    }
  };

  try {
    await gate.open(CHANGE, { session: { ...SESSION, person: { ...SESSION.person, roles } } });
    await gate.feedOpen();
    await look();
    for (let count = 0; count < STEPS; count++) {
      await step(...pick(Object.entries(options())));
    }
    // Then all goes well, and the page must end up with what is true now.
    if (["prompt"].includes(attempt)) await step("close", options().close!);
    // After a Refresh that failed, only another one helps.
    if (!el(TEST_IDS.proposal) && reads.every((read) => read.load !== load)) await step("refresh", options().refresh!);
    if (invite === "busy") await step("the link: answered", options()["the link: answered"]!);
    if (invite === "shown") await step("dismiss the link", options()["dismiss the link"]!);
    await step("an event", event);
    for (let count = 0; count < 20; count++) {
      const [next] = Object.entries(options()).filter(([name]) => /^the (?!link).*: (?:answered|a late answer)$|^the signature counts$|^the signature is refused$/.test(name));
      if (!next) break;
      await step(...next);
    }
    // An answer that was asked for earlier can come last; the page drops it.
    if (Math.max(...told.map(({ version }) => version)) !== model.version) {
      throw new Error(`seed ${seed}: the page never learned the last state\n${steps.join(" > ")}`);
    }
    return steps;
  } finally {
    await gate.close();
  }
}

describe("S-367-2 random steps on the approval page", () => {
  it.each(withExtraSeeds(SEEDS))("say nothing that its row calls false: seed %i", async (seed) => {
    await walk(seed);
  });

  it("are the same for the same seed, and together reach every sentence", async () => {
    expect(await walk(7)).toEqual(await walk(7));
    expect(SENTENCES.map(([words]) => String(words)).filter((words) => !met.has(words))).toEqual([]);
  });
});
