/**
 * S-366 random walk over the one pull request list: a small model of the gate
 * takes random steps (new pull request, push, push back to an earlier commit, push to
 * another pull request's commit, checks starting, a check result, an advisory
 * objection, deny, second deny, release, overrule, new rules, restart). The
 * page does Refresh, Load more and live updates, and answers come early, late,
 * never or as a 500. After every step the rows must be what the model last
 * answered, no older than the newest answer delivered; nothing is listed twice;
 * and "Nothing needs a decision." is shown only when it was true, never beside
 * an error or a stale note. A failure prints the seed and its steps.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PolicyView, PRSummary } from "./api/client";
import { plain } from "./lib/decisionbox";
import { classifyRow, PR_BADGE_LABELS } from "./lib/prlist";
import { policyKinds, rowReason, rowTitle } from "./lib/prwords";
import { TEST_IDS } from "./testids";
import { FakeGate, PERSON_ID, type PendingRequest } from "./testing/gate";
import {
  byTestId,
  click,
  findAll,
  visibleText,
} from "./testing/miniDom";
import { prSummary } from "./testing/prSummary";
import { withExtraSeeds } from "./testing/randomSteps";

const HASH_A = "a".repeat(64);
const ALICE = PERSON_ID;
const BOB = "per_" + "b".repeat(32);
const NAMES: Record<string, string> = { [ALICE]: "alice" };
const SEEDS = Array.from({ length: 240 }, (_, index) => index + 1);
const STEPS = 24;

function randomNumbers(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function policyView(hash: string): PolicyView {
  return {
    policy_hash: hash,
    policy_seq: 1,
    policy: {
      checks: [
        { id: "ai-check", kind: "llm", mode: "required", weight: 1, class_weights: null },
        { id: "rule-check", mode: "required", weight: 1, class_weights: null },
      ],
      thresholds: {
        ordinary: { hold: 1, pass: 2 },
        sensitive: { hold: 1, pass: 2 },
        privileged: { hold: 1, pass: 4 },
      },
      class_paths: {},
      repos: [],
      governance: { admins: [ALICE], admin_quorum: 1 },
      release: {
        required: 1,
        approvers: [ALICE],
        allow_initiators: true,
        allow_synced_passkeys: true,
        aaguids: null,
      },
    },
  };
}

type Verdict = PRSummary["decision"]["verdicts"][number];
type Status = PRSummary["decision"]["status"];
type DenyState = PRSummary["decision"]["deny_state"];

interface MPR {
  number: number;
  title: string;
  head: string;
  base: string;
  baseRef: string;
  decisionHead: string;
  decisionBase: string;
  decisionBaseRef: string;
  decisionPolicy: string;
  openedSeq: number;
  status: Status;
  passes: boolean | null;
  recordedSeq: number | null;
  complete: boolean;
  valid: boolean;
  verdicts: Verdict[];
  denyState: DenyState;
  deniedPeople: string[];
  deniedNeeded: number;
  deniedReason: string | null;
  releasedBy: string[] | null;
  /** The decision each earlier commit got, by head. */
  earlier: Map<string, Decided>;
}

/** What belongs to a commit's decision and comes back with that commit. */
type Decided = Pick<
  MPR,
  | "decisionHead"
  | "decisionBase"
  | "decisionBaseRef"
  | "decisionPolicy"
  | "openedSeq"
  | "status"
  | "passes"
  | "recordedSeq"
  | "complete"
  | "valid"
  | "verdicts"
  | "denyState"
  | "deniedPeople"
  | "deniedNeeded"
  | "deniedReason"
  | "releasedBy"
>;

function decided(pr: MPR): Decided {
  const { number: _number, title: _title, head: _head, base: _base, baseRef: _baseRef, earlier: _earlier, ...rest } = pr;
  return { ...rest };
}

interface Snapshot {
  prs: PRSummary[];
  /** Worked out from each commit's own decision, never from the row sent. */
  waitsForPerson: string[];
  hasOwnDecision: string[];
  /** Whose current version was checked for another pull request, by title. */
  checkedFor: Map<string, number>;
  policyHash: string;
}

class ListModel {
  version = 0;
  policyHash = HASH_A;
  rulesBefore: string | null = null;
  rulesCount = 0;
  opened = 0;
  seq = 0;
  pushCount = 0;
  prs: MPR[] = [];
  /** The pull request that each commit was first checked for under each rules. It never changes. */
  owners = new Map<string, number>();
  snapshots = new Map<number, Snapshot>();

  constructor() {
    this.addPr();
    this.save();
  }

  private addPr(): MPR {
    const number = this.prs.length ? Math.max(...this.prs.map((p) => p.number)) + 1 : 1;
    const pr: MPR = {
      number,
      title: `PR ${number}`,
      head: `${number}h0`,
      base: "base0",
      baseRef: "main",
      decisionHead: `${number}h0`,
      decisionBase: "base0",
      decisionBaseRef: "main",
      decisionPolicy: this.policyHash,
      openedSeq: ++this.opened,
      status: "held",
      passes: false,
      recordedSeq: ++this.seq,
      complete: true,
      valid: true,
      verdicts: [{ check: "rule-check", kind: "deny" }],
      denyState: "none",
      deniedPeople: [],
      deniedNeeded: 0,
      deniedReason: null,
      releasedBy: null,
      earlier: new Map(),
    };
    this.prs.push(pr);
    this.claim(pr);
    return pr;
  }

  private owner(pr: MPR): number | undefined {
    return this.owners.get(`${pr.head}|${this.policyHash}`);
  }

  /** Whether pr gets the decision for its version: only the first one checked does. */
  private claim(pr: MPR): boolean {
    if (this.owner(pr) === undefined) {
      this.owners.set(`${pr.head}|${this.policyHash}`, pr.number);
    }
    return this.owner(pr) === pr.number;
  }

  /** The other pull request that holds the decision for pr's version, or null. */
  private elsewhere(pr: MPR): number | null {
    const owner = this.owner(pr);
    return owner === undefined || owner === pr.number ? null : owner;
  }

  private pick(random: () => number): MPR {
    return this.prs[Math.floor(random() * this.prs.length)]!;
  }

  private rowView(pr: MPR): PRSummary {
    const outdated =
      pr.head !== pr.decisionHead || pr.base !== pr.decisionBase || pr.baseRef !== pr.decisionBaseRef
        ? "pull_request"
        : pr.decisionPolicy !== this.policyHash
          ? "rules"
          : null;
    return prSummary({
      owner: "acme",
      repo: "app",
      number: pr.number,
      title: pr.title,
      passes: pr.passes,
      outdated_by: outdated,
      decided_in_pr: outdated === null ? null : this.elsewhere(pr),
      released_by: pr.releasedBy,
      denied_by:
        pr.denyState === "none"
          ? null
          : {
              people: [...pr.deniedPeople].sort(),
              needed: pr.deniedNeeded,
              reason: pr.deniedPeople.length === 1 ? pr.deniedReason : null,
            },
      decision: {
        decision_id: `${pr.number}`.padStart(64, "0"),
        head_sha: pr.decisionHead,
        base_sha: pr.decisionBase,
        base_ref: pr.decisionBaseRef,
        policy_hash: pr.decisionPolicy,
        class: "ordinary",
        status: pr.status,
        complete: pr.complete,
        valid: pr.valid,
        opened_seq: pr.openedSeq,
        recorded_seq: pr.recordedSeq,
        verdicts: pr.verdicts,
        deny_state: pr.denyState,
      },
    });
  }

  save(): void {
    const rows = this.prs
      .map((pr) => this.rowView(pr))
      .sort((a, b) => b.decision.opened_seq - a.decision.opened_seq);
    const own = this.prs.flatMap((pr) => {
      const decision = pr.decisionHead === pr.head ? decided(pr) : pr.earlier.get(pr.head);
      return decision ? [{ title: pr.title, decision }] : [];
    });
    this.snapshots.set(this.version, {
      prs: rows,
      policyHash: this.policyHash,
      hasOwnDecision: own.map(({ title }) => title),
      checkedFor: new Map(
        this.prs.flatMap((pr) => {
          const other = this.elsewhere(pr);
          return other === null ? [] : [[pr.title, other] as const];
        }),
      ),
      waitsForPerson: own
        .filter(
          ({ decision: d }) =>
            d.decisionPolicy === this.policyHash &&
            (d.status === "held" || d.status === "pending") &&
            d.passes === false &&
            (d.denyState === "none" || d.denyState === "below"),
        )
        .map(({ title }) => title),
    });
  }

  snapshot(version: number): Snapshot {
    return this.snapshots.get(version)!;
  }

  /** The gate opens a decision for pr's version, unless another one has it. */
  private start(pr: MPR): void {
    if (!this.claim(pr)) {
      return;
    }
    this.refreshDecision(pr);
    pr.status = "deciding";
    pr.passes = null;
    pr.recordedSeq = null;
    pr.complete = false;
    pr.verdicts = [];
    pr.denyState = "none";
    pr.deniedPeople = [];
    pr.releasedBy = null;
    pr.openedSeq = ++this.opened;
  }

  /** Which cases of a commit checked for another pull request the walks reach. */
  private noteElsewhere(): void {
    for (const pr of this.prs) {
      const other = this.prs.find((p) => p.number === this.elsewhere(pr));
      if (!other) {
        continue;
      }
      coverage.elsewhere.add(other.head === pr.head ? "other still there" : "other moved on");
      coverage.elsewhere.add(pr.decisionHead === pr.head ? "rules changed" : "pushed");
      if (other.decisionHead === pr.head && other.status === "deciding") {
        coverage.elsewhere.add("other's checks running");
      }
      if (pr.decisionHead === pr.head) {
        const own = pr.denyState === "stops" ? "denied" : pr.denyState === "overruled" ? "overruled" : pr.status;
        coverage.elsewhere.add(`own old decision ${own === "held" && pr.passes ? "released" : own}`);
      }
    }
  }

  private refreshDecision(pr: MPR): void {
    pr.decisionHead = pr.head;
    pr.decisionBase = pr.base;
    pr.decisionBaseRef = pr.baseRef;
    pr.decisionPolicy = this.policyHash;
  }

  /** A small change to a needs row while it stays a needs row. */
  mutateNeeds(): boolean {
    const pr = this.prs.find((p) => {
      const row = this.rowView(p);
      return classifyRow(row).part === "needs";
    });
    if (!pr) {
      return false;
    }
    this.refreshDecision(pr);
    const kinds: Verdict["kind"][] = ["deny", "grey", "error"];
    const kind = kinds[Math.floor(this.randomForMutate() * kinds.length)]!;
    pr.verdicts = [{ check: "rule-check", kind }];
    pr.status = pr.status === "pending" ? "held" : pr.status;
    pr.passes = false;
    pr.recordedSeq = ++this.seq;
    this.version += 1;
    this.save();
    return true;
  }

  private mutateRoll = 0.5;
  private randomForMutate(): number {
    return this.mutateRoll;
  }
  setRoll(value: number): void {
    this.mutateRoll = value;
  }

  step(random: () => number): string {
    const choices = [
      "new_pr",
      "push",
      "push_back",
      "same_commit",
      "same_commit",
      "start",
      "check",
      "advisory",
      "deny",
      "second_deny",
      "release",
      "overrule",
      "new_rules",
      "restart",
    ];
    let name = choices[Math.floor(random() * choices.length)]!;
    if (name === "new_pr" && this.prs.length >= 2) {
      name = "check";
    }
    if ((name === "second_deny" || name === "overrule") && !this.prs.some((p) => p.deniedPeople.length > 0)) {
      name = "deny";
    }
    if (name === "second_deny" && !this.prs.some((p) => p.deniedPeople.length === 1)) {
      name = "deny";
    }
    if (name === "push_back" && !this.prs.some((p) => [...p.earlier.keys()].some((head) => head !== p.head))) {
      name = "push";
    }
    if (name === "same_commit" && new Set(this.prs.map((p) => p.head)).size < 2) {
      name = "push";
    }
    switch (name) {
      case "new_pr":
        this.addPr();
        break;
      case "push": {
        const pr = this.pick(random);
        pr.earlier.set(pr.decisionHead, decided(pr));
        pr.head = `${pr.number}h${++this.pushCount}`;
        break;
      }
      case "push_back": {
        // The gate starts no checks for a commit it already decided: the list
        // shows that commit's own decision again.
        const pr = this.prs.find((p) => [...p.earlier.keys()].some((head) => head !== p.head))!;
        const heads = [...pr.earlier.keys()].filter((head) => head !== pr.head);
        const head = heads[Math.floor(random() * heads.length)]!;
        if (pr.decisionHead === pr.head) {
          coverage.backOverOwnDecision = true;
        }
        pr.earlier.set(pr.decisionHead, decided(pr));
        pr.head = head;
        Object.assign(pr, pr.earlier.get(head)!);
        break;
      }
      case "same_commit": {
        const pr = this.pick(random);
        const other = this.prs.find((p) => p.head !== pr.head)!;
        pr.earlier.set(pr.decisionHead, decided(pr));
        pr.head = other.head;
        Object.assign(pr, pr.earlier.get(pr.head) ?? {});
        break;
      }
      case "start": {
        this.start(this.pick(random));
        break;
      }
      case "check": {
        const pr = this.pick(random);
        if (!this.claim(pr)) {
          break;
        }
        this.refreshDecision(pr);
        pr.status = "held";
        pr.passes = false;
        pr.recordedSeq = ++this.seq;
        pr.complete = true;
        pr.valid = true;
        const kind = (["pass", "deny", "grey", "error"] as const)[Math.floor(random() * 4)]!;
        const check = random() < 0.5 ? "ai-check" : "rule-check";
        pr.verdicts = [{ check, kind }];
        if (kind === "pass") {
          pr.status = "approved";
          pr.passes = true;
          pr.verdicts = [{ check, kind: "pass" }];
        }
        if (random() < 0.08) {
          // A response shape the table calls "anything else": Unknown.
          pr.status = "approved";
          pr.passes = false;
          pr.verdicts = [];
        }
        pr.openedSeq = ++this.opened;
        break;
      }
      case "advisory": {
        const pr = this.pick(random);
        if (!this.claim(pr)) {
          break;
        }
        this.refreshDecision(pr);
        pr.status = "approved";
        pr.passes = true;
        pr.recordedSeq = ++this.seq;
        pr.complete = true;
        pr.valid = true;
        pr.verdicts = [{ check: "ai-check", kind: "deny" }];
        pr.denyState = "none";
        pr.deniedPeople = [];
        pr.releasedBy = null;
        pr.openedSeq = ++this.opened;
        break;
      }
      case "deny": {
        const pr = this.pick(random);
        const needed = random() < 0.5 ? 1 : 2;
        pr.denyState = 1 >= needed ? "stops" : "below";
        pr.deniedNeeded = needed;
        pr.deniedPeople = [ALICE];
        pr.deniedReason = "Hold on.";
        break;
      }
      case "second_deny": {
        const pr = this.prs.find((p) => p.deniedPeople.length === 1)!;
        pr.deniedNeeded = 2;
        pr.deniedPeople = [ALICE, BOB];
        pr.deniedReason = null;
        pr.denyState = "stops";
        break;
      }
      case "release": {
        const pr = this.pick(random);
        if (!this.claim(pr)) {
          break;
        }
        this.refreshDecision(pr);
        if (pr.denyState === "stops" || pr.denyState === "overruled") {
          pr.denyState = "overruled";
        }
        pr.status = "held";
        pr.passes = true;
        pr.recordedSeq = ++this.seq;
        pr.complete = true;
        pr.valid = true;
        pr.releasedBy = random() < 0.7 ? [ALICE] : [ALICE, BOB];
        break;
      }
      case "overrule": {
        const pr = this.prs.find((p) => p.deniedPeople.length > 0)!;
        if (!this.claim(pr)) {
          break;
        }
        this.refreshDecision(pr);
        pr.denyState = "overruled";
        pr.status = "held";
        pr.passes = true;
        pr.recordedSeq = ++this.seq;
        pr.complete = true;
        pr.valid = true;
        pr.releasedBy = [ALICE];
        break;
      }
      case "new_rules":
        // Mostly rules that no commit was checked under yet, sometimes the ones before.
        [this.policyHash, this.rulesBefore] = [
          this.rulesBefore !== null && random() < 0.3
            ? this.rulesBefore
            : (++this.rulesCount).toString(16).padStart(64, "b"),
          this.policyHash,
        ];
        // The gate checks everything again, one after the other; two that share a
        // commit race for its decision.
        if (new Set(this.prs.map((p) => p.head)).size < this.prs.length || random() < 0.5) {
          this.start(this.pick(random));
        }
        break;
      case "restart":
        break;
    }
    this.noteElsewhere();
    this.version += 1;
    this.save();
    return name;
  }
}

interface HeldLate {
  request: PendingRequest;
  version: number;
  body: unknown;
}

interface Outcome {
  kind: "early" | "late" | "500" | "drop";
  version: number;
  body: unknown;
}

const coverage = {
  parts: new Set<string>(),
  badges: new Set<string>(),
  failures: new Set<string>(),
  oldLateAfterNewer: false,
  stale: false,
  errorBanner: false,
  emptyClaim: false,
  noPrsClaim: false,
  backOverOwnDecision: false,
  heldAfterBack: false,
  elsewhere: new Set<string>(),
};

function display(sentence: string): string {
  return sentence.replace(/`([^`]+)`/g, "$1");
}

function expectedRows(snap: Snapshot, _model: ListModel): string[] {
  const kinds = policyKinds(policyView(snap.policyHash));
  const order: Record<string, number> = { needs: 0, waiting: 1, decided: 2 };
  return snap.prs
    .map((pr) => {
      const cls = classifyRow(pr);
      return {
        rank: order[cls.part]!,
        text: `${cls.part}|${rowTitle(pr)}|${PR_BADGE_LABELS[cls.badge]}|${display(plain(rowReason(pr, kinds, NAMES)))}`,
      };
    })
    .sort((a, b) => a.rank - b.rank)
    .map((entry) => entry.text);
}

let gate: FakeGate;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: Date.UTC(2026, 11, 28, 12) });
});
afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

async function walk(seed: number): Promise<void> {
  const random = randomNumbers(seed);
  const model = new ListModel();
  const log: string[] = [];
  const choose = (values: readonly string[]): string => values[Math.floor(random() * values.length)]!;
  gate = new FakeGate();
  const seen = new Set<PendingRequest>();
  const outcomes = new Map<PendingRequest, Outcome>();
  const heldLate: HeldLate[] = [];
  let maxDelivered = 0;

  const isListRead = (path: string): boolean => {
    const pathname = path.split("?")[0]!;
    return pathname === "/prs";
  };

  const bodyFor = (request: PendingRequest, version: number, noCursor: boolean): unknown => {
    const snap = model.snapshot(version);
    const query = request.path.includes("?") ? new URLSearchParams(request.path.split("?")[1]) : new URLSearchParams();
    const cursor = query.get("cursor");
    // Every answer carries the whole small world, so any successful read
    // replaces every row on screen with its moment; cursor answers do the same.
    const items = snap.prs;
    const next = cursor || noCursor || random() >= 0.35 ? null : "more";
    return { items, next_cursor: next };
  };

  const noteExpected = (snap: Snapshot): void => {
    for (const pr of snap.prs) {
      const cls = classifyRow(pr);
      coverage.parts.add(cls.part);
      coverage.badges.add(cls.badge);
    }
  };

  const pageRows = (): string[] => {
    const out: string[] = [];
    const parts: Array<[string, string]> = [
      ["needs", TEST_IDS.prsNeeds],
      ["waiting", TEST_IDS.prsWaiting],
      ["decided", TEST_IDS.prsDecided],
    ];
    for (const [part, id] of parts) {
      const section = byTestId(gate.page, id);
      if (!section) {
        continue;
      }
      for (const row of findAll(section, (el) => el.getAttribute("class") === "pr-row")) {
        const title =
          findAll(row, (el) => el.getAttribute("class") === "pr-row-name")[0]?.textContent?.trim() ?? "";
        const badge =
          findAll(row, (el) => el.getAttribute("class") === "status-badge-label")[0]?.textContent?.trim() ?? "";
        const reason = findAll(
          row,
          (el) => el.getAttribute("data-testid") === TEST_IDS.prRowReason,
        )[0];
        out.push(`${part}|${title}|${badge}|${reason ? visibleText(reason, { buttons: false }) : ""}`);
      }
    }
    return out;
  };

  const allText = () => visibleText(gate.page);

  const check = (where: string): void => {
    const message = `seed ${seed} after ${where}; log:\n${log.join("\n")}`;
    const snap = model.snapshot(maxDelivered);
    noteExpected(snap);
    const rows = pageRows();
    const titles = rows.map((row) => row.split("|")[1]);
    expect(new Set(titles).size, `${message}\nrows listed twice: ${rows.join("\n")}`).toBe(titles.length);
    expect(rows, `${message}\nexpected:\n${expectedRows(snap, model).join("\n")}`).toEqual(
      expectedRows(snap, model),
    );
    const text = allText();
    if (text.includes("Nothing needs a decision.")) {
      coverage.emptyClaim = true;
      expect(byTestId(gate.page, TEST_IDS.errorBanner), `${message}\nempty claim beside error`).toBeNull();
      expect(byTestId(gate.page, TEST_IDS.staleNote), `${message}\nempty claim beside stale`).toBeNull();
      const bad = snap.prs.some((pr) => {
        const cls = classifyRow(pr);
        return cls.part === "needs" || cls.incomplete;
      });
      expect(bad, `${message}\nnothing needs a decision was not true`).toBe(false);
      expect([...snap.checkedFor], `${message}\nthe page can't know what these need`).toEqual([]);
    }
    // What a person must do, from the commits' own decisions and not from the
    // rows: this holds even if the rows sent were the wrong ones.
    const needsRows = rows.filter((row) => row.startsWith("needs|")).map((row) => row.split("|")[1]);
    expect([...needsRows].sort(), `${message}\nrows that wait for a person`).toEqual([...snap.waitsForPerson].sort());
    for (const row of rows) {
      if (row.includes("Wait for the new checks.")) {
        expect(snap.hasOwnDecision, `${message}\nno new checks will come: ${row}`).not.toContain(row.split("|")[1]);
      }
    }
    // A version checked for another pull request: the row says for which, and claims
    // no result, whatever its own old decision was and wherever the other one is now.
    for (const row of rows) {
      const [part, title, badge, reason] = row.split("|") as [string, string, string, string];
      const other = snap.checkedFor.get(title);
      expect(/were started for pull request #(\d+),/.exec(reason)?.[1], `${message}\nwho was checked: ${row}`).toBe(
        other?.toString(),
      );
      if (other !== undefined) {
        expect(`${part}|${badge}`, `${message}\nclaims a result: ${row}`).toBe("waiting|Unknown");
        expect(reason, `${message}\nclaims a result: ${row}`).not.toMatch(
          /passed|Released|Denied|still running|Wait for|checked again|found a problem/,
        );
      }
    }
    if (rows.some((row) => row.startsWith("waiting|"))) {
      const heading = findAll(gate.page, (el) => el.getAttribute("id") === "prs-waiting-title")[0]?.textContent;
      expect(heading, `${message}\nheading over: ${rows.join("\n")}`).toBe(
        rows.some((row) => row.split("|")[2] === "Unknown") ? "Not decided yet, or unknown" : "Not decided yet",
      );
    }
    if (text.includes("No pull requests with a decision yet.")) {
      coverage.noPrsClaim = true;
      expect(snap.prs.length, `${message}\nempty list claim was not true`).toBe(0);
    }
    if (byTestId(gate.page, TEST_IDS.staleNote)) {
      coverage.stale = true;
    }
    if (byTestId(gate.page, TEST_IDS.errorBanner)) {
      coverage.errorBanner = true;
    }
  };

  const answerPolicy = async (): Promise<void> => {
    for (const request of [...gate.waiting("/policy")]) {
      await request.json(policyView(model.policyHash));
    }
  };

  interface DriveOptions {
    force?: "good" | "drop";
    allowInterleave?: boolean;
    noCursor?: boolean;
  }

  const drive = async (options: DriveOptions = {}): Promise<void> => {
    let listSeen = 0;
    let priorEarly = false;
    for (let guard = 0; guard < 60; guard++) {
      await answerPolicy();
      const next = gate.pending.find((request) => isListRead(request.path) && !seen.has(request));
      if (!next) {
        await answerPolicy();
        return;
      }
      if (options.allowInterleave && listSeen === 1 && random() < 0.6) {
        model.setRoll(random());
        if (model.mutateNeeds()) {
          log.push("  gate changed between the two reads");
        }
      }
      listSeen += 1;
      const version = model.version;
      let outcome = outcomes.get(next);
      if (!outcome) {
        // A second read after a first one that worked also works, so the pair
        // is one answer; a failed first read or single read may still fail.
        const roll =
          options.force === "good" || priorEarly
            ? 0
            : options.force === "drop"
              ? 1
              : random();
        const kind: Outcome["kind"] =
          roll < 0.35 ? "early" : roll < 0.5 ? "500" : roll < 0.65 ? "drop" : "late";
        outcome = {
          kind: options.force === "drop" ? "drop" : kind,
          version,
          body: bodyFor(next, version, Boolean(options.noCursor)),
        };
        outcomes.set(next, outcome);
      }
      seen.add(next);
      if (outcome.kind === "late") {
        heldLate.push({ request: next, version: outcome.version, body: outcome.body });
        log.push(`  held ${next.path} at v${outcome.version}`);
        priorEarly = false;
        continue;
      }
      if (outcome.kind === "500") {
        coverage.failures.add("500");
        log.push(`  500 ${next.path}`);
        priorEarly = false;
        await next.problem(500, "internal");
        continue;
      }
      if (outcome.kind === "drop") {
        coverage.failures.add("no connection");
        log.push(`  drop ${next.path}`);
        priorEarly = false;
        await next.drop();
        continue;
      }
      log.push(`  answer ${next.path} at v${outcome.version}`);
      const before = maxDelivered;
      await next.json(outcome.body);
      if (outcome.version < before) {
        coverage.oldLateAfterNewer = true;
      }
      maxDelivered = Math.max(maxDelivered, outcome.version);
      priorEarly = true;
    }
  };

  const deliverLate = async (held: HeldLate, where: string): Promise<void> => {
    log.push(`  late ${held.request.path} at v${held.version}`);
    const before = maxDelivered;
    await held.request.json(held.body);
    if (held.version < before) {
      coverage.oldLateAfterNewer = true;
    }
    maxDelivered = Math.max(maxDelivered, held.version);
    await drive({ force: "good" });
    check(where);
  };

  const clickRefresh = async (): Promise<boolean> => {
    const button = findAll(gate.page, (el) => el.tagName === "BUTTON").find(
      (el) => el.textContent === "Refresh",
    );
    if (!button || button.hasAttribute("disabled")) {
      return false;
    }
    await gate.act(() => click(button));
    return true;
  };

  const loadMoreButton = () => byTestId(gate.page, TEST_IDS.prsLoadMoreButton);

  // The first load is always good, so the walk starts from rows.
  await gate.open("/prs");
  await drive({ force: "good", noCursor: true });
  maxDelivered = Math.max(maxDelivered, model.version);
  log.push("open");
  check("open");

  for (let step = 0; step < STEPS; step++) {
    if (heldLate.length > 0 && random() < 0.5) {
      // Try a newer Refresh first, so the late answer is older than a newer one.
      const refreshButton = findAll(gate.page, (el) => el.tagName === "BUTTON").find(
        (el) => el.textContent === "Refresh",
      );
      let newer = false;
      if (refreshButton && !refreshButton.hasAttribute("disabled")) {
        model.step(random);
        const startVersion = model.version;
        log.push(`step ${step}: supersede held answer with Refresh at v${startVersion}`);
        await gate.act(() => click(refreshButton));
        const fresh = gate.pending.find((request) => isListRead(request.path) && !seen.has(request));
        if (fresh) {
          await drive({ force: "good" });
          newer = true;
        }
      }
      const index = newer ? 0 : Math.floor(random() * heldLate.length);
      const held = heldLate.splice(index, 1)[0]!;
      await deliverLate(held, `step ${step} late`);
      if (newer) {
        log.push(`  delivered older late v${held.version} after a newer answer`);
      }
      continue;
    }
    if (heldLate.length > 0) {
      const held = heldLate.splice(0, 1)[0]!;
      await deliverLate(held, `step ${step} late`);
      continue;
    }
    const action = model.step(random);
    log.push(`step ${step}: ${action}`);
    if (action === "push_back" && model.snapshot(model.version).waitsForPerson.length > 0) {
      coverage.heldAfterBack = true;
    }
    if (action === "new_rules") {
      if (await clickRefresh()) {
        await drive({ force: "good" });
      } else {
        await gate.event("decision.recorded", (ms) => vi.advanceTimersByTimeAsync(ms));
        await drive({ force: "good" });
      }
      check(`step ${step} ${action}`);
      continue;
    }
    if (action === "restart") {
      if (await clickRefresh()) {
        await drive({ force: "drop" });
      } else {
        await drive({ force: "drop" });
      }
      check(`step ${step} ${action}`);
      continue;
    }
    const choice = choose(["refresh", "loadmore", "live"]);
    if (choice === "refresh") {
      if (!(await clickRefresh())) {
        await deliverLate(heldLate.splice(0, 1)[0]!, `step ${step} refresh blocked`);
        continue;
      }
      await drive({ allowInterleave: random() < 0.5 });
    } else if (choice === "loadmore" && loadMoreButton() && !loadMoreButton()!.hasAttribute("disabled")) {
      await gate.act(() => click(loadMoreButton()));
      await drive({ allowInterleave: random() < 0.4 });
    } else {
      await gate.event("decision.recorded", (ms) => vi.advanceTimersByTimeAsync(ms));
      await drive({ allowInterleave: random() < 0.5 });
    }
    check(`step ${step} ${action} ${choice}`);
  }

  // Resolve anything still held, then a last good Refresh with all pages gives the model.
  for (const held of heldLate.splice(0)) {
    await deliverLate(held, "final held");
  }
  if (await clickRefresh()) {
    await drive({ force: "good", noCursor: true });
  } else {
    await gate.event("decision.recorded", (ms) => vi.advanceTimersByTimeAsync(ms));
    await drive({ force: "good", noCursor: true });
  }
  maxDelivered = Math.max(maxDelivered, model.version);
  log.push("final refresh");
  check("final");
  expect(pageRows(), `seed ${seed} final refresh:\n${log.join("\n")}`).toEqual(
    expectedRows(model.snapshot(model.version), model),
  );
}

describe("S-366 random steps", () => {
  it.each(withExtraSeeds(SEEDS))("S-366 random steps hold every answer against the model: seed %i", async (seed) => {
    await walk(seed);
    await gate.close();
    gate = new FakeGate();
  });

  it("the walks reach every part, badge, failure and row kind", async () => {
    for (const seed of SEEDS) {
      await walk(seed);
      await gate.close();
      gate = new FakeGate();
    }
    expect([...coverage.parts].sort()).toEqual(["decided", "needs", "waiting"]);
    expect([...coverage.badges].sort()).toEqual([
      "approved",
      "checking",
      "denied",
      "held",
      "released",
      "unknown",
    ]);
    expect([...coverage.failures].sort()).toEqual(["500", "no connection"]);
    expect(coverage.oldLateAfterNewer).toBe(true);
    expect(coverage.stale).toBe(true);
    expect(coverage.errorBanner).toBe(true);
    expect(coverage.emptyClaim).toBe(true);
    expect(coverage.backOverOwnDecision).toBe(true);
    expect(coverage.heldAfterBack).toBe(true);
    expect([...coverage.elsewhere].sort()).toEqual([
      "other moved on",
      "other still there",
      "other's checks running",
      "own old decision approved",
      "own old decision deciding",
      "own old decision denied",
      "own old decision held",
      "own old decision overruled",
      "own old decision released",
      "pushed",
      "rules changed",
    ]);
  }, 120_000);
});
