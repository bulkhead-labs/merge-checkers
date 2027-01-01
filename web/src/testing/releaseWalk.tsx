/**
 * One random walk over the pull request page, its key confirmation and its deny dialog: the real
 * App, a gate that changes meanwhile (releaseModel.ts), and answers that come in
 * any order, late, old or not at all. After each step no sentence in the state banner, the
 * decision box or the key confirmation may contradict what its row in releaseLines.ts says
 * makes it false. All other words on the page, in closed sections too, are checked against
 * what the answers said about the checks (wholePage.ts).
 *
 * There are two dialogs. `dialog` is the confirmation of a release, with `attempt` and
 * `started`; `deny` is the dialog for a deny, with `denyAttempt`. Only one is open at a time.
 * The second step of a deny is a key confirmation too, so TEST_IDS.keyConfirmation alone
 * doesn't say which it is. To add another dialog:
 * - Give `Context.place` a value for it, so that a sentence can say where it belongs.
 * - Its steps go into `readerSteps`, its POSTs into `options` (as `post` and `denyPost` do),
 *   and the reads it causes into `findNew`.
 * - What its answers say becomes a `Fact` in releaseModel.ts, by the server's code.
 * - Its sentences go into SENTENCES. The last test fails until the walks reach each one.
 */
import { byTestId, buttonNamed, click, typeInto, visibleText, type MiniElement } from "./miniDom";
import { vi } from "vitest";
import type { DenyBeginResponse, ExplainHold, PRContent, PRDetail, ReleaseRequest } from "../api/client";
import { decodeBase64Url } from "../lib/base64url";
import { TEST_IDS } from "../testids";
import { FakeGate, PERSON_ID, type PendingRequest } from "./gate";
import { ROWS_NOW } from "./readFactRows";
import { MAY, readerProblem, type ReaderName } from "./readers";
import { readLine, type Attempt, type Context, type DenyAttempt, type PageRead } from "./releaseLines";
import {
  BOB,
  CAROL,
  contentNumber,
  DENY_REASON,
  denyStart,
  GateModel,
  hintFact,
  prFact,
  requestFact,
  REQUEST_TTL,
  personOf,
  type DenyFact,
  type DenyStart,
  type Fact,
  type HintFact,
  type Refusal,
  type When,
} from "./releaseModel";

import { wholePageProblem } from "./wholePage";

const PR = "/prs/acme/app/7";
export const STEPS = 40;
/** The seeds that `make check` walks. The scripted cases reach the sentences that hardly ever come up. */
export const SEEDS = Array.from({ length: 250 }, (_, index) => index + 1);

/** mulberry32: the same seed gives the same numbers on every machine. */
export function randomNumbers(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** One read of the page: getPR, explainHold and, when asked for, the content. */
interface Batch {
  number: number;
  /** The first load or a Refresh, which only another load ends. */
  load: boolean;
  epoch: number;
  asked: number;
  detail?: { value: PRDetail; when: When } | Failure;
  hint?: { value: ExplainHold; when: When } | Failure;
  content?: PRContent | Failure;
  /** Its getPR failed, and it still waits for its explainHold. */
  alone?: boolean;
}
type Failure = "failed" | "chain_invalid";

/** One GET that the page sent, with what the gate would have said at that moment. */
interface Asked {
  name: string;
  asked: number;
  epoch: number;
  first: unknown;
  /** Null for a read that belongs to the confirmation alone. */
  batch: Batch | null;
  /** The confirmation it is for: "live" beside a page read, "lookup" after a failed signature. */
  dialog: number;
  part: "detail" | "hint" | "content" | "request" | "reason";
  lookup: boolean;
}

type Answer = "now" | "as asked" | "500" | "chain_invalid" | "no connection";
type Option = [name: string, weight: number, run: () => Promise<void>];

export interface WalkOptions {
  steps?: number;
  /** Step names to take instead of random ones. */
  script?: string[];
  signersNeeded?: number;
  deniesNeeded?: number;
  /** Who is reading the pull request page. Defaults to a reader on the release list. */
  reader?: ReaderName;
  /** Runs after the last step, while the page is still open. */
  inspect?: (walk: ReleaseWalk) => void;
}

/** What the walks have shown and done so far, to tell when they have become too shallow. */
export interface Coverage {
  sentences: Set<string>;
  steps: Set<string>;
}

const failed = (part: unknown): part is Failure => part === "failed" || part === "chain_invalid";
/** "getPR 3: now, no event" -> "getPR: now" */
export const stepKind = (name: string): string => name.replace(/ \d+:/, ":").replace(", no event", "");

export class ReleaseWalk {
  readonly log: string[] = [];
  /** All that was on screen after each step. */
  readonly screens: string[] = [];
  readonly gate = new FakeGate();
  readonly truth: GateModel;
  readonly reader: ReaderName;
  private readonly random: () => number;
  private readonly facts: Fact[] = [];
  private readonly refusals: Refusal[] = [];
  private readonly asked = new Map<PendingRequest, Asked>();
  private readonly scripted: boolean;
  /** A start was just refused, so the page loads itself again. */
  private refused = false;
  private batches = 0;
  private newest: Batch | null = null;
  private requestReads = 0;
  /** Raised by whatever makes the page drop the live answers in flight. */
  private epoch = 0;
  private locked = false;
  private page: PageRead | null = null;
  private dialog: { serial: number; id: string; openedOn: PageRead } | null = null;
  private dialogs = 0;
  private attempt: Attempt | null = null;
  private deny: { openedOn: PageRead; start: DenyStart | null } | null = null;
  private denyAttempt: DenyAttempt | null = null;
  /** The last lost deny, until a Refresh in which every read worked. */
  private lostDeny: string | null = null;
  private readonly recorded: DenyFact[] = [];
  private last: Context["last"] = { page: "ok", request: "ok" };
  private doubt = 0;
  /** The decision that the reader last tried to release. */
  private started: number | null = null;
  /** The attempt to deny whose line a Refresh ends, when every read in it works. */
  private reloaded: DenyAttempt | null = null;
  private starting: PendingRequest | null = null;
  /** What the gate did with a request whose answer is still on its way. */
  private readonly done = new Map<PendingRequest, (() => Promise<void>) & { fact?: ReleaseRequest }>();
  /** When the page sent each POST. */
  private readonly sent = new Map<PendingRequest, number>();
  /** Signatures whose answer was lost before the gate got them. */
  private readonly underway: string[] = [];
  private readonly deniesUnderway: string[] = [];

  constructor(
    readonly seed: number,
    private readonly coverage: Coverage,
    options: WalkOptions = {},
  ) {
    this.random = randomNumbers(seed);
    this.reader = options.reader ?? "on release list";
    this.truth = new GateModel(
      options.signersNeeded ?? (this.random() < 0.4 ? 1 : 2),
      options.deniesNeeded ?? (this.random() < 0.8 ? 1 : 2),
      this.reader,
    );
    this.scripted = options.script !== undefined;
  }

  // ---- What is on screen ----

  private byId(id: string): MiniElement | null {
    return byTestId(this.gate.page, id);
  }
  get banner(): MiniElement | null {
    return this.byId(TEST_IDS.prSummary);
  }
  get panel(): MiniElement | null {
    return this.byId(TEST_IDS.releasePanel);
  }
  /** The key confirmation of a release. */
  get confirmation(): MiniElement | null {
    return this.deny ? null : this.byId(TEST_IDS.keyConfirmation);
  }
  /** The deny dialog, in either step. */
  get denyDialog(): MiniElement | null {
    return this.byId(TEST_IDS.denyDialog) ?? (this.deny ? this.byId(TEST_IDS.keyConfirmation) : null);
  }
  private keyButton(): string {
    return this.byId(TEST_IDS.keyConfirmationConfirm)?.textContent ?? "";
  }
  private offersKey(): boolean {
    return ["Release with your key", "Overrule with your key"].includes(this.keyButton());
  }

  // ---- What the page has been told ----

  private when(asOf: number, asked: number): When {
    return { asOf, asked, read: this.truth.time, step: this.log.length };
  }

  /**
   * Whether the page may still use the answers of this read. It drops the others by
   * design: "only the newest request may change a page", none while the key prompt is
   * open or a signature is on its way, and none about a confirmation that has closed
   * (web-ui.md, Overlaps, the refresh gate and Signing pages).
   */
  private wanted(read: Asked): boolean {
    const { batch } = read;
    if (batch) {
      // Only the reads after a refused deny begin under the lock, and they end before it does.
      return batch === this.newest && (batch.load || batch.epoch === this.epoch);
    }
    return read.dialog === this.dialog?.serial && (read.lookup || (read.epoch === this.epoch && !this.locked));
  }

  private note(source: "page" | "request", found: "ok" | Failure | "partial"): void {
    if (found === "ok" || this.last[source] !== "chain_invalid") {
      this.last[source] = found === "partial" ? "ok" : found;
    }
  }

  /** Takes in what the page did in this step: gave up on reads, used one, sent new ones. */
  private async notice(answered: Batch | null = null, wantedAnswer = false): Promise<void> {
    /** The page reads that got an answer, and whether the page may use them. */
    const heard = new Map<Batch, boolean>();
    if (answered) {
      heard.set(answered, wantedAnswer);
    }
    const late = [...this.asked].filter(([request]) => !this.gate.pending.includes(request));
    // A live read that got no answer in time failed.
    for (const [request, read] of late) {
      const wanted = this.wanted(read);
      this.asked.delete(request);
      this.hear(read, "failed", this.truth.time, wanted);
      if (read.batch) {
        heard.set(read.batch, wanted);
      }
    }
    this.findNew(
      [...heard.keys()].filter(
        (batch) => batch.hint && batch.detail && !failed(batch.detail) && batch.content === undefined,
      ),
    );
    for (const [batch, wanted] of heard) {
      this.finish(batch, wanted);
    }
  }

  /** `ready`: the live page reads that may ask for the content next. */
  private findNew(ready: Batch[]): void {
    if (this.deny && !this.denyDialog) {
      this.deny = null;
    }
    if (!this.confirmation && this.dialog) {
      this.dialog = null;
    }
    const locked = this.keyButton().endsWith("…");
    if (locked !== this.locked) {
      this.locked = locked;
      this.epoch += 1;
    }
    for (const request of this.gate.pending) {
      if (request.method !== "GET" || this.asked.has(request)) {
        continue;
      }
      const at = { asked: this.truth.time, dialog: this.dialog?.serial ?? 0, lookup: this.locked };
      if (request.path === PR) {
        this.epoch += 1;
        this.batches += 1;
        const load = this.byId(TEST_IDS.prDetailLoading) !== null;
        if (load) {
          this.page = null;
          this.starting = null;
          if (!this.refused) {
            this.started = null;
          }
          this.reloaded = this.denyAttempt;
        }
        this.newest = { number: this.batches, load, epoch: this.epoch, asked: this.truth.time };
        this.ask(request, { ...at, name: `getPR ${this.batches}`, batch: this.newest, part: "detail" });
      } else if (request.path === `${PR}/explain`) {
        const batch = this.locked && !this.deny ? null : this.newest;
        this.ask(request, {
          ...at,
          name: batch ? `explainHold ${batch.number}` : "explainHold, for the reason",
          batch,
          part: batch ? "hint" : "reason",
        });
      } else if (request.path === `${PR}/content`) {
        // A live read asks for the content only after its own getPR and explainHold.
        const batch = ready.shift() ?? this.newest!;
        this.ask(request, { ...at, name: `getPRContent ${batch.number}`, batch, part: "content" });
      } else {
        this.requestReads += 1;
        this.ask(request, { ...at, name: `getReleaseRequest ${this.requestReads}`, batch: null, part: "request" });
      }
    }
  }

  private ask(request: PendingRequest, read: Omit<Asked, "first" | "epoch">): void {
    this.asked.set(request, { ...read, epoch: this.epoch, first: structuredClone(this.answerTo(request)) });
  }

  private answerTo({ path }: PendingRequest): unknown {
    return path === PR
      ? this.truth.detail()
      : path === `${PR}/explain`
        ? this.truth.explain()
        : path === `${PR}/content`
          ? this.truth.content()
          : this.truth.view(this.truth.request(path.split("/")[2]!));
  }

  /** Takes in one answer that the page got. */
  private hear(read: Asked, value: unknown, asOf: number, wanted: boolean): void {
    const when = this.when(asOf, read.asked);
    if (read.part === "request") {
      if (wanted && !failed(value)) {
        this.facts.push(requestFact(value as ReleaseRequest, when));
        if (this.attempt) {
          this.attempt.unconfirmed = false;
        }
      }
      if (wanted && !read.lookup) {
        this.note("request", failed(value) ? value : "ok");
      }
    } else if (read.part === "reason") {
      if (wanted && !failed(value)) {
        this.facts.push(hintFact(value as ExplainHold, when, true));
      }
    } else if (read.part === "content") {
      read.batch!.content = value as PRContent | Failure;
    } else {
      read.batch![read.part] = failed(value) ? value : { value: value as never, when };
    }
  }

  /** Once a page read has all its answers they count together, or not at all. */
  private finish(batch: Batch | null, wanted: boolean): void {
    if (!batch || !wanted) {
      return;
    }
    const { detail, hint, content, load } = batch;
    if (failed(detail) || (load && failed(content))) {
      if (!batch.alone) {
        this.note("page", failed(detail) ? detail : (content as Failure));
      }
      // What explainHold says beside it still counts, also when it answers later.
      if (!load && hint === undefined) {
        batch.alone = true;
        return;
      }
      if (!load && hint && !failed(hint)) {
        const heard = hintFact(hint.value, { ...hint.when, read: this.truth.time });
        this.facts.push(heard);
        this.page = { ...this.page!, hint: heard.n === this.page!.pr.n ? heard : null };
      }
      this.settled(batch);
      return;
    }
    const waits = [...this.asked.values()].some((read) => read.batch === batch);
    if (!detail || !hint || waits) {
      return;
    }
    this.settled(batch);
    const pr = prFact(detail.value, { ...detail.when, read: this.truth.time });
    this.facts.push(pr);
    let known: HintFact | null = null;
    if (!failed(hint)) {
      const heard = hintFact(hint.value, { ...hint.when, read: this.truth.time });
      this.facts.push(heard);
      known = heard.n === pr.n ? heard : null;
    }
    const before = this.page;
    this.page = {
      pr,
      hint: known,
      content: content && !failed(content) ? contentNumber(content) : (before?.content ?? -1),
      changed: !load && before !== null && (before.changed || before.pr.n !== pr.n),
    };
    const parts = [hint, content];
    const side = parts.includes("chain_invalid") ? "chain_invalid" : parts.includes("failed") ? "partial" : "ok";
    this.note("page", side);
    if (load && side === "ok") {
      this.note("request", "ok");
      if (this.reloaded === this.denyAttempt && this.lostDeny === this.denyAttempt?.id) {
        this.lostDeny = null;
      }
    }
  }

  /** The page may have begun the next read already. */
  private settled(batch: Batch): void {
    if (this.newest === batch) {
      this.newest = null;
    }
  }

  // ---- Steps ----

  private async answer(request: PendingRequest, how: Answer): Promise<void> {
    const read = this.asked.get(request)!;
    const wanted = this.wanted(read);
    const old = how === "as asked";
    const value = old ? read.first : how === "now" ? this.answerTo(request) : how === "chain_invalid" ? how : "failed";
    this.asked.delete(request);
    this.hear(read, value, old ? read.asked : this.truth.time, wanted);
    if (failed(value)) {
      await (how === "no connection" ? request.drop() : request.problem(500, how === "500" ? "internal" : how));
    } else {
      await request.json(value);
    }
    await this.notice(read.batch, wanted);
  }

  /** The gate handles a POST now; `deliver` tells the page, at once or later. */
  private handleStart(request: PendingRequest): () => Promise<void> {
    const made = this.truth.create((request.body as { decision_id: string }).decision_id);
    const asOf = this.truth.time;
    const asked = this.sent.get(request)!;
    const value = made ? structuredClone(this.truth.view(made)) : null;
    return async () => {
      if (!value) {
        this.refused = true;
        // A Refresh since the start makes the page drop the answer.
        if (request === this.starting) {
          this.refusals.push({ kind: "refusal", n: this.started!, request: null, code: "invalid_state", ...this.when(asOf, asked) });
        }
        return request.problem(409, "invalid_state");
      }
      const before = this.confirmation;
      await request.json(value, 201);
      if (this.confirmation && !before) {
        this.dialogs += 1;
        this.dialog = { serial: this.dialogs, id: value.release_request_id, openedOn: this.page! };
        this.attempt = null;
        this.started = null;
        this.facts.push(requestFact(value, this.when(asOf, asked)));
        this.note("request", this.last.request === "chain_invalid" ? "partial" : "ok");
      }
    };
  }

  private handleSignature(request: PendingRequest): () => Promise<void> {
    const wanted = this.truth.request(request.path.split("/")[2]!);
    const refused = this.truth.sign(wanted, PERSON_ID);
    const asOf = this.truth.time;
    const asked = this.sent.get(request)!;
    const value = refused ? null : structuredClone(this.truth.view(wanted));
    return async () => {
      if (refused === "forbidden") {
        this.fail(false);
        await request.problem(403, "forbidden");
        return;
      }
      if (value) {
        this.facts.push(requestFact(value, this.when(asOf, asked), true));
        await request.json(value);
      } else {
        this.fail(false);
        this.refusals.push({ kind: "refusal", n: wanted.n, request: wanted.id, code: refused!, ...this.when(asOf, asked) });
        await request.problem(409, refused!);
      }
    };
  }

  private fail(unconfirmed: boolean): void {
    this.doubt = this.truth.time;
    if (this.attempt) {
      this.attempt.failed = this.truth.time;
      this.attempt.unconfirmed = unconfirmed;
    }
  }

  private post(request: PendingRequest, name: "start" | "signature"): Option[] {
    const handle = () => (name === "start" ? this.handleStart(request) : this.handleSignature(request));
    const ready = this.done.get(request);
    const finish = async (deliver: () => Promise<void>) => {
      this.done.delete(request);
      await deliver();
    };
    const lose = async (how: "500" | "no connection") => {
      if (name === "signature") {
        this.fail(true);
      }
      await (how === "500" ? request.problem(500, "internal") : request.drop());
    };
    if (ready) {
      return [
        [`${name}: the late answer`, 3, () => finish(ready)],
        [`${name}: the late answer is lost`, 1, () => finish(() => lose("no connection"))],
      ];
    }
    const options: Option[] = [
      [`${name}: answered`, 5, () => finish(handle())],
      [`${name}: handled, answer late`, 2, async () => void this.done.set(request, handle())],
      [`${name}: 500`, 0.5, () => lose("500")],
      [
        `${name}: lost`,
        0.5,
        async () => {
          if (name === "signature") {
            this.underway.push(request.path.split("/")[2]!);
          }
          await lose("no connection");
        },
      ],
    ];
    // The gate looks at the key last, so it refuses one only for an open request.
    const signing = name === "signature" ? this.truth.request(request.path.split("/")[2]!) : null;
    if (signing && this.truth.status(signing) === "open" && !signing.signers.includes(PERSON_ID)) {
      options.push([
        "signature: 403",
        1,
        async () => {
          this.fail(false);
          await request.problem(403, "forbidden");
        },
      ]);
    }
    return options;
  }

  /** The gate handles beginDeny or finishDeny now, and `deliver` tells the page. */
  private handleDeny(request: PendingRequest, name: "deny start" | "deny signature"): () => Promise<void> {
    const asOf = () => this.when(at, asked);
    const at = this.truth.time;
    const asked = this.sent.get(request)!;
    const repeated = () =>
      request.problem(
        409,
        "invalid_state",
        "You had already denied this pull request, and that deny still stood for its latest commit.",
      );
    if (name === "deny start") {
      const answer = this.truth.beginDeny((request.body as { reason: string }).reason);
      return async () => {
        const step = this.byId(TEST_IDS.denyDialog);
        await (answer ? request.json(answer) : repeated());
        if (this.deny && step && !this.byId(TEST_IDS.denyDialog)) {
          this.deny.start = denyStart(answer as DenyBeginResponse, asOf());
        }
      };
    }
    const id = this.denyIdOf(request);
    const refused = this.truth.finishDeny(this.signedDeny(request));
    const recordedAt = new Date().toISOString();
    return async () => {
      if (!refused) {
        this.setDeny(id, "recorded");
        this.recorded.push({ ...asOf(), kind: "deny", id, n: 0 });
        return request.json({ deny_id: id, seq: 30, at: recordedAt });
      }
      this.setDeny(id, "refused");
      return refused === "repeated"
        ? repeated()
        : refused === "refused"
          ? request.problem(403, "forbidden", "caller is not allowed to perform this operation")
          : request.problem(
              409,
              "invalid_state",
              "The gate had no open deny of this pull request from this sign-in. It may have run out, been used or replaced, or the gate may have restarted. Start again.",
            );
    };
  }

  /** What the key signed. */
  private signedDeny({ body }: PendingRequest): string {
    return (body as { assertion: { signed: string } }).assertion.signed;
  }

  /** The deny that a finishDeny request is for: its signed challenge is the deny id. */
  private denyIdOf(request: PendingRequest): string {
    return Array.from(decodeBase64Url(this.signedDeny(request)), (byte) => byte.toString(16).padStart(2, "0")).join("");
  }

  private setDeny(id: string, state: DenyAttempt["state"]): void {
    if (this.denyAttempt?.id === id) {
      this.denyAttempt.state = state;
    }
    this.lostDeny = state === "lost" ? id : this.lostDeny === id ? null : this.lostDeny;
  }

  private denyPost(request: PendingRequest, name: "deny start" | "deny signature"): Option[] {
    const finish = async (deliver: () => Promise<void>) => {
      this.done.delete(request);
      await deliver();
    };
    const lose = async (how: "500" | "no connection") => {
      if (name === "deny signature") {
        this.setDeny(this.denyIdOf(request), "lost");
      }
      await (how === "500" ? request.problem(500, "internal") : request.drop());
    };
    const ready = this.done.get(request);
    if (ready) {
      return [
        [`${name}: the late answer`, 3, () => finish(ready)],
        [`${name}: the late answer is lost`, 1, () => finish(() => lose("no connection"))],
      ];
    }
    const options: Option[] = [
      [`${name}: answered`, 5, () => finish(this.handleDeny(request, name))],
      [`${name}: handled, answer late`, 1.5, async () => void this.done.set(request, this.handleDeny(request, name))],
      [`${name}: 500`, 0.4, () => lose("500")],
    ];
    if (name === "deny signature") {
      const lost = async () => {
        this.deniesUnderway.push(this.signedDeny(request));
        await lose("no connection");
      };
      const refused = async () => {
        this.truth.dropDeny();
        this.setDeny(this.denyIdOf(request), "refused");
        await request.problem(403, "forbidden", "caller is not allowed to perform this operation");
      };
      options.push([`${name}: lost`, 1, lost], [`${name}: 403`, 0.5, refused]);
    }
    return options;
  }

  /** What the reader can do in the deny dialog. */
  private denySteps(): Option[] {
    const press = (element: MiniElement | null) => this.gate.act(() => click(element));
    const options: Option[] = [];
    if (this.byId(TEST_IDS.denyDialog)) {
      const next = this.byId(TEST_IDS.denyContinue)!;
      if (next.textContent === "Continue") {
        options.push(["continue the deny", 5, () => press(next)]);
      }
      options.push(["close", 1, () => press(this.byId(TEST_IDS.denyClose))]);
      return options;
    }
    const prompt = this.gate.prompts.at(-1);
    const { id } = this.deny!.start!;
    if (this.keyButton() === "Deny with your key") {
      const sign = async () => {
        this.denyAttempt = { id, state: "prompt" };
        await press(this.byId(TEST_IDS.keyConfirmationConfirm));
      };
      options.push(["sign the deny", 6, sign]);
    }
    const asks = this.keyButton() === "Waiting for your key…";
    if (asks) {
      const touch = async () => {
        this.setDeny(id, "sent");
        await prompt!.touchKey();
      };
      const cancel = async () => {
        this.setDeny(id, "cancelled");
        await prompt!.cancel();
      };
      options.push(["touch the key", 6, touch], ["cancel the key prompt", 0.7, cancel]);
    }
    /** Ends the attempt at the prompt too. */
    const leave = (button: string) => async () => {
      if (asks) {
        this.setDeny(id, "cancelled");
      }
      await press(this.byId(button));
    };
    if (this.byId(TEST_IDS.keyConfirmationBack)) {
      const back = async () => {
        await leave(TEST_IDS.keyConfirmationBack)();
        this.deny!.start = null;
      };
      options.push(["back", 0.4, back]);
    }
    options.push(["close", 1, leave(TEST_IDS.keyConfirmationClose)]);
    return options;
  }

  private readerSteps(): Option[] {
    const options: Option[] = [];
    const press = (element: MiniElement | null) => this.gate.act(() => click(element));
    const prompt = this.gate.prompts.at(-1);
    if (this.deny) {
      return this.denySteps();
    }
    if (this.confirmation) {
      if (this.offersKey()) {
        const sign = async () => {
          this.denyAttempt = null;
          this.attempt = { n: this.truth.request(this.dialog!.id).n, failed: null, unconfirmed: false };
          await press(this.byId(TEST_IDS.keyConfirmationConfirm));
        };
        options.push(["sign", 5, sign]);
      }
      if (prompt && this.keyButton() === "Waiting for your key…") {
        const cancel = async () => {
          this.fail(false);
          await prompt.cancel();
        };
        options.push(["touch the key", 5, () => prompt.touchKey()], ["cancel the key prompt", 1, cancel]);
      }
      const close = async () => {
        // Closing at the key prompt ends the attempt, which then failed.
        if (this.last.page === "failed" || this.keyButton() === "Waiting for your key…") {
          this.doubt = this.truth.time;
        }
        await press(this.byId(TEST_IDS.keyConfirmationClose));
      };
      options.push(["close", 1.5, close]);
    } else {
      const start = this.byId(TEST_IDS.releaseStartButton);
      if (["Release", "Overrule and release"].includes(start?.textContent ?? "")) {
        const begin = async () => {
          this.started = this.page!.pr.n;
          await press(start);
          this.starting = this.gate.waiting("/release-requests", "POST").at(-1) ?? null;
        };
        options.push(["start", 5, begin]);
      }
      const deny = this.byId(TEST_IDS.denyStartButton);
      if (deny && !deny.hasAttribute("disabled")) {
        const begin = async () => {
          this.deny = { openedOn: this.page!, start: null };
          await press(deny);
          await this.gate.act(() => typeInto(this.byId(TEST_IDS.denyReason), DENY_REASON));
          await press(this.byId(TEST_IDS.denyContinue));
        };
        options.push(["start a deny", 0.6, begin]);
      }
      const reload = this.byId(TEST_IDS.releaseReloadButton);
      if (reload?.textContent === "Show the new version") {
        options.push(["show the new version", 3, () => press(reload)]);
      }
      options.push(["Refresh", this.panel ? 0.7 : 0.2, () => press(buttonNamed(this.gate.page, "Refresh"))]);
    }
    return options;
  }

  private answers(): Option[] {
    // The first load is mostly good, so that few walks end before they begin.
    const good = this.page ? 6 : 24;
    const waiting = [...this.asked];
    return waiting.flatMap(([request, read]) =>
      (
        [
          ["now", good],
          ...(JSON.stringify(read.first) === JSON.stringify(this.answerTo(request)) ? [] : [["as asked", 3]]),
          ["500", 0.6],
          ["no connection", 0.6],
          ["chain_invalid", 0.4],
        ] as Array<[Answer, number]>
      ).map(
        ([how, weight]): Option => [
          `${read.name}: ${how}`,
          weight / waiting.length,
          () => this.answer(request, how),
        ],
      ),
    );
  }

  private readonly event = (type: string) =>
    this.gate.event(type, (ms) => vi.advanceTimersByTimeAsync(ms));

  /** What happens at the gate, each with a live event or with one that is missed. */
  private gateSteps(live: boolean): Option[] {
    const { truth } = this;
    const options: Option[] = [];
    const add = (name: string, weight: number, change: () => void, type: string) => {
      if (live) {
        options.push([
          name,
          weight * 0.7,
          async () => {
            change();
            await this.event(type);
          },
        ]);
      }
      options.push([`${name}, no event`, live ? weight * 0.3 : weight, async () => change()]);
    };
    if (!truth.moved) {
      add("push", 0.5, () => void (truth.moved = true), "pr.snapshot");
    }
    if (truth.moved) {
      add("the change is taken back", 0.7, () => void (truth.moved = false), "policy.version");
    }
    if (truth.moved || !truth.decided) {
      add("checks held it", 2, () => truth.decide("held"), "decision.recorded");
      add("one check held it", 1, () => truth.decide("held early"), "decision.recorded");
      add("checks passed it", 0.3, () => truth.decide("passed"), "decision.recorded");
    }
    if (truth.moved) {
      add("checks are running", 0.5, () => truth.decide("running"), "decision.opened");
    }
    if (truth.missing.length > 0 && !truth.moved) {
      add("the next check finishes", 1.5, () => truth.finish(), "verdict.recorded");
    }
    const sign = (person: string) => () => void truth.sign(truth.create()!, person);
    if (truth.releasable()) {
      const signers = truth.open()?.signers ?? [];
      const other = [BOB, CAROL].find((person) => !signers.includes(person))!;
      add("someone else signs", 0.6, sign(other), "release.recorded");
      if (MAY[this.reader].release && !signers.includes(PERSON_ID)) {
        add("the reader signs in another tab", 0.4, sign(PERSON_ID), "release.recorded");
      }
    }
    const lost = MAY[this.reader].release ? this.underway[0] : undefined;
    if (lost) {
      const arrive = () => void truth.sign(truth.request(this.underway.shift()!), PERSON_ID);
      add("the lost signature arrives after all", 0.6, arrive, "release.recorded");
    }
    const other = [BOB, CAROL].find((person) => !truth.denies.some(({ id }) => personOf(id) === person));
    if (other) {
      add("someone denies it", 0.25, () => truth.deny(other), "deny.recorded");
    }
    if (truth.viewerDeny() === "can_deny") {
      add("the reader denies it in another browser", 0.1, () => truth.deny(PERSON_ID), "deny.recorded");
    }
    if (this.deniesUnderway.length > 0) {
      const arrive = () => void truth.finishDeny(this.deniesUnderway.shift()!);
      add("the lost deny arrives after all", 0.8, arrive, "deny.recorded");
    }
    if (!truth.moved && truth.decided && truth.recordedPass !== truth.passes()) {
      add("the gate records the result", 2, () => truth.record(), "decision.recorded");
    }
    if (truth.recordedPass && !truth.approved && !truth.settled) {
      add("GitHub is updated", 1, () => void (truth.settled = true), "signer.settled");
    }
    if (live) {
      options.push(["an event", 0.8, () => this.event("release.requested")]);
      // It is also what ends a deny that was started: the gate keeps that one for 5 minutes.
      if (truth.open() || this.deny?.start) {
        const expire = async () => {
          // The gate records what has counted long before that.
          truth.record();
          let over = false;
          setTimeout(() => void (over = true), REQUEST_TTL + 2000);
          // One timer at a time, so that a read that times out and the next one stay in order.
          while (!over) {
            await this.gate.act(() => void vi.advanceTimersToNextTimer());
            await this.notice();
          }
        };
        options.push(["the request expires", 0.3, expire]);
      }
    }
    return options;
  }

  private options(): Option[] {
    return [
      ...this.answers(),
      ...this.gate.waiting("/release-requests", "POST").flatMap((request) => this.post(request, "start")),
      ...this.signatures().flatMap((request) => this.post(request, "signature")),
      ...this.gate.waiting(`${PR}/deny/begin`, "POST").flatMap((request) => this.denyPost(request, "deny start")),
      ...this.gate.waiting(`${PR}/deny/finish`, "POST").flatMap((request) => this.denyPost(request, "deny signature")),
      ...this.readerSteps(),
      ...this.gateSteps(true),
    ];
  }
  private signatures(): PendingRequest[] {
    return this.gate.pending.filter(({ path }) => path.endsWith("/approve"));
  }

  private async take([name, , run]: Option): Promise<void> {
    this.log.push(name);
    this.coverage.steps.add(stepKind(name));
    this.truth.time += 1;
    this.refused = false;
    await run();
    for (const request of this.gate.pending) {
      if (request.method === "POST" && !this.sent.has(request)) {
        this.sent.set(request, this.truth.time);
      }
    }
    await this.notice();
  }

  private pick(options: Option[]): Option {
    let left = this.random() * options.reduce((sum, [, weight]) => sum + weight, 0);
    return options.find(([, weight]) => (left -= weight) <= 0) ?? options.at(-1)!;
  }

  // ---- The walk ----

  /** Opens the page, in some walks in the middle of things. */
  async open(before = this.random() < 0.4 ? Math.ceil(this.random() * 5) : 0): Promise<void> {
    for (let i = 0; i < before; i += 1) {
      await this.take(this.pick(this.gateSteps(false)));
    }
    this.log.push("open the page");
    this.truth.time += 1;
    await this.gate.open(PR);
    await this.notice();
  }

  /** Takes the step with this name, or a random one; says what is wrong after it. */
  async step(name?: string): Promise<string | null> {
    const options = this.options();
    const option = name === undefined ? this.pick(options) : options.find(([one]) => one === name);
    if (!option) {
      throw new Error(`no step "${name}" now; there are: ${options.map(([one]) => one).join(" · ")}`);
    }
    await this.take(option);
    return this.check();
  }

  /** Answers what was sent, closes the dialog, and then everything works. */
  async refresh(): Promise<string | null> {
    const steps = [
      () => (this.confirmation || this.deny ? "close" : undefined),
      () => {
        const names = this.options().map(([name]) => name);
        return names.find((name) => /^(start|signature|deny start|deny signature): (answered|the late answer)$/.test(name));
      },
    ];
    for (const next of [...steps, steps[0]!]) {
      for (let name = next(); name; name = next()) {
        const problem = await this.step(name);
        if (problem) {
          return problem;
        }
      }
    }
    // The gate may still have to record what has counted. Each sentence must hold then
    // too; the exact words below are those of the moment after.
    const unrecorded = this.truth.recordedPass !== this.truth.passes();
    for (let round = unrecorded ? 2 : 1; round > 0; round -= 1) {
      if (round === 1) {
        this.truth.record();
      }
      const problem = await this.step("Refresh");
      if (problem) {
        return problem;
      }
      for (let left = 40; this.asked.size > 0 && left > 0; left -= 1) {
        const wrong = await this.step(`${[...this.asked.values()][0]!.name}: now`);
        if (wrong) {
          return wrong;
        }
      }
    }
    for (const [where, part, truth] of [
      ["state banner", this.banner, this.truth.bannerAfterRefresh()],
      ["decision box", this.panel, this.truth.boxAfterRefresh()],
    ] as const) {
      const said = part ? visibleText(part) : "";
      if (said !== truth) {
        return this.failure(`after a Refresh in which every read worked, the ${where} says:\n${said}\nbut the truth is:\n${truth}`);
      }
    }
    // The box has a Deny button when the gate would take one: see `boxAfterRefresh`. In every
    // third walk that button has to lead to the key.
    if (this.seed % 3 === 0 && this.byId(TEST_IDS.denyStartButton)) {
      return this.deniable();
    }
    return this.truth.viewer() === "can_sign" ? this.offered() : null;
  }

  /** The gate would take the reader's deny now, so the page has to offer the key. */
  private async deniable(): Promise<string | null> {
    const problem = (await this.step("start a deny")) ?? (await this.step("deny start: answered"));
    return problem || this.keyButton() === "Deny with your key"
      ? problem
      : this.failure(`the gate would take the reader's deny, but the dialog says:\n${visibleText(this.denyDialog!)}`);
  }

  /** The gate would take the reader's signature now, so the page has to offer the key. */
  private async offered(): Promise<string | null> {
    const problem = (await this.step("start")) ?? (await this.step("start: answered"));
    return problem || this.offersKey()
      ? problem
      : this.failure(
          `the gate would take the reader's signature, but the key confirmation says:\n${visibleText(this.confirmation!)}`,
        );
  }

  private failure(what: string): string {
    return [
      `${this.scripted ? "" : `seed ${this.seed}, `}step ${this.log.length}: ${what}`,
      `Steps: ${this.log.map((name, index) => `${index + 1} ${name}`).join(" · ")}`,
      `Needs ${this.truth.signersNeeded} to sign and ${this.truth.deniesNeeded} to deny.`,
      ...(this.scripted ? [] : [`Run it again: MC_WALK_SEEDS=${this.seed}-${this.seed} npx vitest run src/s419_random_steps.test.tsx -t "seed ${this.seed}$"`]),
    ].join("\n");
  }

  /** What is wrong on screen now, or null. */
  check(): string | null {
    const { banner, panel, confirmation, denyDialog, page } = this;
    const [bannerText, panelText, dialogText, denyText] = [banner, panel, confirmation, denyDialog].map(
      (part) => part && visibleText(part),
    );
    const texts = { banner: bannerText, panel: panelText, dialog: dialogText, deny: denyText };
    this.screens.push(JSON.stringify(texts));
    if ((banner === null) !== (page === null) || (panel === null) !== (page === null) || (confirmation === null) !== (this.dialog === null) || (denyDialog === null) !== (this.deny === null)) {
      return this.failure("the walk has lost track of what the page has read, which is a fault in the walk");
    }
    if (!page) {
      return null;
    }
    const wrong = wholePageProblem(this.gate.page, this.facts, page.pr);
    if (wrong) {
      return this.failure(wrong);
    }
    const lost = this.lostDeny;
    const named = this.facts.some((fact) => fact.kind !== "request" && lost !== null && fact.denies.includes(lost));
    if (lost !== null && this.denyAttempt?.id === lost && !named && !panelText?.includes("We can't tell if that went through")) {
      return this.failure("the answer to the reader's deny was lost and nothing says what became of it, but the decision box doesn't say so");
    }
    const request = this.dialog && this.latestRequest(this.dialog.id);
    const reader = this.readerNow();
    const context: Omit<Context, "place" | "whole"> = {
      facts: this.facts,
      refusals: this.refusals,
      page,
      dialog: this.dialog && request ? { request, openedOn: this.dialog.openedOn } : null,
      deny: this.deny,
      attempt: this.attempt,
      denyAttempt: this.denyAttempt,
      recorded: this.recorded,
      last: this.last,
      doubt: this.doubt,
      started: this.started,
      waiting: {
        start: this.gate.waiting("/release-requests", "POST").length > 0,
        key: this.gate.prompts.at(-1)?.aborted === false,
        approve: this.signatures().map(({ path }) => this.truth.request(path.split("/")[2]!).n).at(-1) ?? null,
        lookup: [...this.asked.values()].some((read) => read.lookup && (this.deny || read.dialog === this.dialog?.serial)),
        denyStart: this.gate.waiting(`${PR}/deny/begin`, "POST").length > 0,
        denySignature: this.gate.waiting(`${PR}/deny/finish`, "POST").length > 0,
      },
      reader,
    };
    for (const [place, where] of [
      ["banner", "state banner"],
      ["panel", "decision box"],
      ["dialog", "key confirmation"],
      ["deny", "deny dialog"],
    ] as const) {
      for (const line of texts[place]?.split("\n") ?? []) {
        const claim = readerProblem(line, reader, "pullRequest");
        if (claim) {
          return this.failure(`the ${where}: ${claim}.`);
        }
        const { found, unknown } = readLine(line, place);
        if (unknown) {
          return this.failure(
            `Unknown line in the ${where}: "${unknown}". Add it to web/src/testing/releaseLines.ts, with what makes it false.`,
          );
        }
        for (const { sentence, said, value } of found) {
          this.coverage.sentences.add(`${place}: ${sentence.text}`);
          const reason = sentence.falseWhen?.({ ...context, place, whole: line }, value);
          if (reason) {
            return this.failure(`the ${where} says "${said}"\nbut ${reason}.`);
          }
        }
      }
    }
    return null;
  }

  /**
   * What the page has been told the reader may do. Once its getPR says that the reader
   * can deny again (their own deny was overruled), they are no longer a reader whose deny
   * already stands.
   */
  private readerNow(): ReaderName {
    return this.reader === "already denied" && this.page?.pr.viewerDeny === "can_deny" ? "on release list" : this.reader;
  }

  private latestRequest(id: string) {
    return this.facts.filter((fact) => fact.kind === "request" && fact.id === id).at(-1) as
      | Extract<Fact, { kind: "request" }>
      | undefined;
  }
}

/** Runs one walk to its end and gives the first problem, or null. */
export async function runWalk(
  seed: number,
  coverage: Coverage,
  options: WalkOptions = {},
): Promise<{ problem: string | null; walk: ReleaseWalk }> {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: ROWS_NOW });
  const walk = new ReleaseWalk(seed, coverage, options);
  try {
    await walk.open(options.script ? 0 : undefined);
    let problem = walk.check();
    const count = options.script?.length ?? options.steps ?? STEPS;
    for (let i = 0; i < count && !problem; i += 1) {
      problem = await walk.step(options.script?.[i]);
    }
    if (!options.script) {
      problem ??= await walk.refresh();
    }
    options.inspect?.(walk);
    return { problem, walk };
  } finally {
    await walk.gate.close();
    vi.useRealTimers();
  }
}
