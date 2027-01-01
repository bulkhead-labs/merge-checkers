/**
 * S-369-4: random walks through adding a key on My keys, against a small model
 * of the gate: keys, requests that need an approval, one step per session, a
 * second tab, gate restarts, and answers that are lost or late. After every step the page
 * is held against what the gate has. A failure prints the seed and its steps.
 */
import { byTestId, click, miniWindow, visibleText } from "./testing/miniDom";
import { FakeGate, type PendingRequest } from "./testing/gate";
import { describe, expect, it, vi } from "vitest";
import type { CredentialSummary } from "./api/client";
import { TEST_IDS } from "./testids";
import {
  beginAnswer,
  finished,
  fullRequest,
  KEY,
  MODEL_REFUSED,
  NEW_KEY,
  NOW,
  PENDING,
  request,
  RESTART,
  rules,
  WINDOW,
} from "./testing/addKeyFacts";
import { randomNumbers } from "./testing/releaseWalk";
import { withExtraSeeds } from "./testing/randomSteps";

// readers: one kind — the My keys page says nothing about who may release or deny

const SEEDS = Array.from({ length: 150 }, (_, index) => index + 1);
const STEPS = 60;
const NOT_ADDED = /(?<!earlier try: )No key was added/;
/** Said about the account, and not only about one try. */
const NONE_AT_ALL = /No key was added(?! this time| then)/;
const ADDED = /(?<!earlier try: )Your new key was added/;
const EARLIER_ADDED = /earlier try: Your new key was added/;
/** Every sentence about one key that was sent, except that it wasn't added. */
const ABOUT_A_KEY = /Your new key was added|couldn't check whether|couldn't confirm that your new key|Checking whether|Adding your new key/g;
/** The walks together must meet each of these. */
const SENTENCES = [
  NOT_ADDED,
  ADDED,
  EARLIER_ADDED,
  /earlier try: We couldn't check whether/,
  /earlier try: We couldn't confirm that/,
  /couldn't check whether/,
  /wasn't on your account/,
  /couldn't confirm that your signature/,
  /Checking whether/,
  /needs approval first/,
  /was approved/,
  /open until \d\d:\d\d UTC\. Choose/,
  /Step 2 of 2/,
];
/** The number of kinds of step in `steps` below. */
const KINDS_OF_STEP = 15;

type Answer = { status: number; body?: unknown; code?: string; detail?: string };
const problem = (status: number, code: string, detail: string): Answer => ({ status, code, detail });

/** What the server keeps, and nothing the page said. */
class GateModel {
  keys: CredentialSummary[] = [KEY];
  /** Each approval gives one key. */
  request: { id: number; status: "pending" | "applied"; used: boolean } | null = null;
  added = 0;
  approvals = 0;
  /** The open step of this session, in memory only. */
  step: { kind: "confirm" | "create"; request: number; digest: string } | null = null;
  refuseNextKey = false;
  private serial = 0;

  constructor(readonly soleAdmin: boolean) {}

  begin(): Answer {
    if (!this.request || this.request.used) {
      this.request = { id: ++this.serial, status: "pending", used: false };
    }
    const pending = this.request.status === "pending";
    const change = pending ? PENDING : {};
    if (pending && !this.soleAdmin) {
      this.step = null;
      return { status: 200, body: { proposal: request(change) } };
    }
    const digest = `Digest${++this.serial}`;
    this.step = { kind: "confirm", request: this.request.id, digest };
    const answer = beginAnswer({ ...change, digest });
    answer.confirm!.options.challenge = digest;
    return { status: 200, body: answer };
  }

  confirm(signed: string): Answer {
    const step = this.step;
    this.step = null;
    if (step?.kind !== "confirm") {
      return problem(409, "invalid_state", RESTART);
    }
    if (step.digest !== signed) {
      return problem(403, "forbidden", "caller is not allowed to perform this operation");
    }
    this.approve();
    this.step = { ...step, kind: "create", digest: `Challenge${++this.serial}` };
    return {
      status: 200,
      body: { ...WINDOW, options: { ...WINDOW.options, challenge: this.step.digest } },
    };
  }

  approve(): void {
    if (this.request?.status === "pending") {
      this.request.status = "applied";
      this.approvals += 1;
    }
  }

  finish(attestation: { credential_id: string; made: string }): Answer {
    if (this.step?.kind !== "create" || this.step.digest !== attestation.made || this.request?.used) {
      return problem(409, "invalid_state", RESTART);
    }
    if (this.refuseNextKey) {
      this.refuseNextKey = false;
      return problem(403, "forbidden", MODEL_REFUSED);
    }
    this.step = null;
    this.request!.used = true;
    this.added += 1;
    const credential = { ...NEW_KEY, credential_id: attestation.credential_id };
    this.keys = [...this.keys, credential];
    return { status: 201, body: finished(credential) };
  }

  handle({ method, path, body }: PendingRequest): Answer {
    if (method === "POST") {
      const sent = body as { assertion: { signed: string }; attestation: { credential_id: string; made: string } };
      return path.endsWith("begin")
        ? this.begin()
        : path.endsWith("confirm")
          ? this.confirm(sent.assertion.signed)
          : this.finish(sent.attestation);
    }
    if (path === "/keys") {
      return { status: 200, body: { items: this.keys } };
    }
    return path === "/policy"
      ? { status: 200, body: rules({ enrollment_delay_seconds: 0 }) }
      : { status: 200, body: fullRequest(this.request?.status === "pending" ? PENDING : {}) };
  }
}

/** Every kind of step and sentence the walks met, so that a dead step is noticed. */
const met = new Set<string>();

async function walk(seed: number): Promise<{ log: string[]; screens: string[] }> {
  const random = randomNumbers(seed);
  const model = new GateModel(random() < 0.6);
  const log: string[] = [];
  const screens: string[] = [];
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
  let gate = new FakeGate();
  /** Handled by the gate, but the page has no answer yet. */
  const held = new Map<PendingRequest, Answer>();
  /** The page lost the answer before the gate has even handled these. */
  const unhandled: PendingRequest[] = [];
  let newKeys = 0;
  /** The id of the key that the page's own sentence is about. */
  let sentKey: string | null = null;
  /** Every key sent since the page was loaded, until the page could tell what became of it. */
  let openKeys: string[] = [];
  let closedInPrompt = false;

  /** Keys whose 201 reached the page. */
  const answered = new Set<string>();
  const give = (sent: PendingRequest, answer: Answer) => {
    if (answer.status === 201) {
      answered.add((answer.body as { credential: CredentialSummary }).credential.credential_id);
    }
    return answer.status < 400
      ? sent.json(answer.body, answer.status)
      : sent.problem(answer.status, answer.code!, answer.detail);
  };
  const byId = (id: string) => byTestId(gate.page, id);
  const text = (id: string) => (byId(id) ? visibleText(byId(id)!) : "");
  const press = (id: string) => gate.act(() => click(byId(id)));

  const gateHas = (id: string) => model.keys.some((key) => key.credential_id === id);
  const times = (page: string, words: RegExp) => page.match(new RegExp(words, "g"))?.length ?? 0;

  const check = () => {
    const page = visibleText(gate.page);
    screens.push(page);
    for (const words of SENTENCES) {
      if (words.test(page)) {
        met.add(String(words));
      }
    }
    const has = sentKey !== null && gateHas(sentKey);
    if (ADDED.test(page)) {
      expect(has, "says that a key was added, which the gate doesn't have").toBe(true);
    }
    if (NOT_ADDED.test(page)) {
      expect(has, "says that no key was added, but the gate has it").toBe(false);
    }
    const added = openKeys.filter(gateHas);
    if (NONE_AT_ALL.test(page)) {
      expect(added, "says that no key was added at all, but the gate has one").toEqual([]);
    }
    expect(times(page, EARLIER_ADDED), "says that more earlier keys were added than the gate has").toBeLessThanOrEqual(
      added.filter((id) => id !== sentKey).length,
    );
    expect(times(page, ABOUT_A_KEY), `says nothing about a key that the gate has: ${added}`).toBeGreaterThanOrEqual(added.length);
    expect(model.added, "more keys than approvals").toBeLessThanOrEqual(model.approvals);
    if (closedInPrompt) {
      expect(gate.pending.filter((sent) => /confirm|finish/.test(sent.path) && !held.has(sent)), "sent after closing").toEqual([]);
    }
  };

  const steps: Record<string, () => (() => unknown) | null> = {
    add: () => {
      const button = byId(TEST_IDS.keysAddButton);
      return button && !button.hasAttribute("aria-disabled")
        ? () => {
            // The page knows a key once its list has it. Until then a new try must not drop it.
            const listed = (gate.page.textContent!.match(/New\d+/g) ?? []) as string[];
            openKeys = openKeys.filter((key) => !listed.includes(key) && !answered.has(key));
            sentKey = null;
            closedInPrompt = false;
            return press(TEST_IDS.keysAddButton);
          }
        : null;
    },
    "press the key button": () =>
      byId(TEST_IDS.keyConfirmationConfirm) || byId(TEST_IDS.addKeyCreate)
        ? () => press(byId(TEST_IDS.keyConfirmationConfirm) ? TEST_IDS.keyConfirmationConfirm : TEST_IDS.addKeyCreate)
        : null,
    "touch the key": () => {
      const prompt = gate.prompts.pop();
      return prompt ? () => prompt.touchKey() : null;
    },
    "touch the new key": () => {
      const prompt = gate.newKeyPrompts.pop();
      if (!prompt) {
        return null;
      }
      const id = `New${++newKeys}`;
      return () => {
        if (!prompt.aborted) {
          sentKey = id;
          openKeys.push(id);
        }
        return prompt.touchKey(id);
      };
    },
    "cancel the prompt": () => {
      const prompt = gate.newKeyPrompts.pop() ?? gate.prompts.pop();
      return prompt ? () => prompt.cancel() : null;
    },
    close: () => {
      const id = byId(TEST_IDS.keyConfirmationClose) ? TEST_IDS.keyConfirmationClose : TEST_IDS.addKeyClose;
      return byId(id)
        ? () => {
            closedInPrompt = /Waiting for your/.test(text(TEST_IDS.keyConfirmation) + text(TEST_IDS.addKeyDialog));
            return press(id);
          }
        : null;
    },
    refresh: () => (byId(TEST_IDS.keysRefreshButton)?.hasAttribute("disabled") === false ? () => press(TEST_IDS.keysRefreshButton) : null),
    "another admin approves": () => (model.request?.status === "pending" && !model.soleAdmin ? () => model.approve() : null),
    "another tab begins": () => () => model.begin(),
    "the gate restarts": () => () => {
      model.step = null;
    },
    "the gate handles a request late": () => {
      const sent = unhandled.shift();
      return sent ? () => model.handle(sent) : null;
    },
    "the gate will refuse the next key": () => () => {
      model.refuseNextKey = true;
    },
    "time passes": () => () => gate.act(() => vi.advanceTimersByTime(61_000)),
    "a step runs out": () =>
      gate.pending.length === 0
        ? async () => {
            await gate.act(() => vi.advanceTimersByTime(600_000));
            vi.setSystemTime(NOW);
          }
        : null,
    reload: () => async () => {
      await gate.close();
      held.clear();
      sentKey = null;
      openKeys = [];
      closedInPrompt = false;
      gate = new FakeGate();
      gate.ignoreAbort = true;
      await gate.open("/keys");
    },
  };
  /** The oldest or newest open request is answered, held, lost or failed. */
  const network = async () => {
    const sent = gate.pending[Math.floor(random() * gate.pending.length)]!;
    const roll = random();
    const name = `${sent.method} ${sent.path.replace(/prp_\w+/, "ID")}`;
    const answer = held.get(sent) ?? null;
    if (answer) {
      held.delete(sent);
      const lost = roll < 0.4;
      log.push(`${name}: the late answer ${lost ? "is lost" : "arrives"}`);
      await (lost ? sent.drop() : give(sent, answer));
    } else if (roll < 0.62) {
      log.push(`${name}: answered`);
      await give(sent, model.handle(sent));
    } else if (roll < 0.8) {
      log.push(`${name}: handled, answer late`);
      held.set(sent, model.handle(sent));
    } else if (roll < 0.9) {
      const late = sent.method === "POST" && random() < 0.6;
      log.push(`${name}: no answer${late ? ", handled later" : ", never arrives"}`);
      if (late) {
        unhandled.push(sent);
      }
      await sent.drop();
    } else {
      log.push(`${name}: 500`);
      await sent.problem(500, "internal");
    }
  };

  /** Some walks start from a key that the gate has while the page can't tell: that is rare by chance. */
  const loseAKey = async () => {
    log.push("starts with a key whose answer was lost");
    model.begin();
    model.approve();
    const answerAll = async () => {
      for (const sent of [...gate.pending]) {
        await give(sent, model.handle(sent));
      }
    };
    await answerAll();
    for (const name of ["add", "press the key button", "touch the key", "press the key button", "touch the new key"]) {
      await steps[name]!()!();
      if (name !== "touch the new key") {
        await answerAll();
      }
    }
    const finish = gate.request("/keys/add/finish", "POST");
    model.handle(finish);
    await finish.drop();
    await gate.request("/keys").drop();
    check();
  };

  try {
    gate.ignoreAbort = true;
    await gate.open("/keys");
    if (seed % 3 === 0) {
      await loseAKey();
    }
    for (let count = 0; count < STEPS; count++) {
      if (gate.pending.length > 0 && random() < 0.6) {
        await network();
      } else {
        // The way forward is likelier than what gets in its way.
        const names = Object.keys(steps);
        const name = random() < 0.65 ? names[Math.floor(random() * 4)]! : names[Math.floor(random() * names.length)]!;
        const action = steps[name]!();
        if (!action) {
          continue;
        }
        log.push(name);
        met.add(name);
        await action();
      }
      for (const sent of held.keys()) {
        if (!gate.pending.includes(sent)) {
          held.delete(sent); // The page gave up on it.
        }
      }
      check();
    }
    unhandled.forEach((sent) => model.handle(sent));
    // In the end a Refresh that works leaves only what the gate has.
    for (const sent of [...gate.pending]) {
      await give(sent, held.get(sent) ?? model.handle(sent));
      check();
    }
    while (gate.pending.length > 0) {
      await give(gate.pending[0]!, model.handle(gate.pending[0]!));
      check();
    }
    await press(TEST_IDS.keysRefreshButton);
    while (gate.pending.length > 0) {
      await give(gate.pending[0]!, model.handle(gate.pending[0]!));
    }
    log.push("refresh, all answered");
    check();
    expect(text(TEST_IDS.keysTable).match(/Usable now/g)).toHaveLength(model.keys.length);
    if (sentKey && !byId(TEST_IDS.addKeyDialog) && model.keys.some((key) => key.credential_id === sentKey)) {
      expect(text(TEST_IDS.addKeyStatus)).toMatch(ADDED);
    }
    expect(times(visibleText(gate.page), EARLIER_ADDED)).toBe(openKeys.filter((id) => gateHas(id) && id !== sentKey).length);
    return { log, screens };
  } catch (error) {
    throw new Error(`seed ${seed}, ${(error as Error).message}\nafter:\n  ${log.join("\n  ")}\npage:\n${visibleText(gate.page)}`);
  } finally {
    await gate.close();
    miniWindow.open("/");
    vi.useRealTimers();
  }
}

describe("random steps while adding a key", () => {
  it.each(withExtraSeeds(SEEDS))("S-369-4 random steps never contradict the gate: seed %i", async (seed) => {
    await walk(seed);
  });

  it("S-369-4 the walks repeat, and reach every step and sentence", async () => {
    const [first, again] = [await walk(7), await walk(7)];
    expect(again).toEqual(first);
    expect(SENTENCES.map(String).filter((words) => !met.has(words))).toEqual([]);
    expect(met.size - SENTENCES.length).toBe(KINDS_OF_STEP);
  });
});
