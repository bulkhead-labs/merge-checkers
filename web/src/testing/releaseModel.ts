/**
 * A small model of the gate for the random walks in releaseWalk.tsx: what is true
 * (GateModel), its answers, and what the page has read from them (Fact). It
 * follows the server's code and never the page's, so the two can disagree.
 */
import type { DenyBeginResponse, DenyView, ExplainHold, PRContent, PRDetail, ReleaseRequest } from "../api/client";
import { encodeBase64Url } from "../lib/base64url";
import { PERSON_ID } from "./gate";
import { CONTENT, DETAIL, EXPLAIN, RELEASE_REQUEST } from "./readFactRows";
import { MAY, type ReaderName } from "./readers";

export const BOB = "per_" + "b".repeat(32);
export const CAROL = "per_" + "c".repeat(32);
export const REQUEST_TTL = 600_000;
export const DENY_REASON = "It logs the token.";

const DIFF: PRContent["diff"] = {
  state: "ok",
  text: "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n-x\n+y\n",
  truncated: false,
};

const hex = (n: number, length = 64) => (n + 1).toString(16).padStart(length, "0");
/** What a key signs for a deny: its id, as the browser gets it. */
const challengeOf = (id: string) => encodeBase64Url(Uint8Array.from(id.match(/../g)!, (byte) => parseInt(byte, 16)));
const decisionNumber = (id: string) => parseInt(id, 16) - 1;
export const shortCommit = (n: number) => hex(n, 40).slice(0, 7);

interface Request {
  id: string;
  n: number;
  /** The denies it lists, fixed when it was made. */
  lists: string[];
  signers: string[];
  created: number;
  expires: number;
}

interface Deny {
  id: string;
  person: string;
  at: string;
  /** The commit that it was made on, as its decision's number. */
  n: number;
}

/** The deny that the reader started: one for each session, and only in memory. */
interface Begun {
  id: string;
  n: number;
  expires: number;
}

const FIRST_DENY = 0xd000;
const PEOPLE = [BOB, CAROL, PERSON_ID];
/** The id of a deny holds its number and who made it. */
const denyId = (number: number, person: string) => hex(FIRST_DENY + number * PEOPLE.length + PEOPLE.indexOf(person));
/** Who made a deny. */
export const personOf = (id: string): string => PEOPLE[(parseInt(id, 16) - 1 - FIRST_DENY) % PEOPLE.length]!;
/** How many different people made these denies. */
export const peopleIn = (ids: readonly string[]): number => new Set(ids.map(personOf)).size;

/** What is true at the gate. `time` counts every change, to say how new an answer is. */
export class GateModel {
  time = 0;
  /** The latest decision. */
  n = 0;
  /**
   * The pull request or the rules changed, and there is no decision for that yet. It can be
   * changed back: the old decision and its open request then count again.
   */
  moved = false;
  decided = true;
  /** One check held it before these had a verdict, so nobody can release it yet. */
  missing: string[] = [];
  /** The checks passed, so only a deny makes it need a release. */
  approved = false;
  /** What the decision record says, which follows a release or a deny a moment later. */
  recordedPass = false;
  /** GitHub's check says what the record says. */
  settled = false;
  /** Every deny covers each commit the pull request has pointed at. */
  denies: Deny[] = [];
  requests: Request[] = [];
  private begun: Begun | null = null;
  /** Counts the ids of denies, also of those that were only started. */
  private denyNumber = 0;

  constructor(
    readonly signersNeeded: number,
    readonly deniesNeeded: number,
    /** Who is reading: the server's answer for them (releaseViewer, loadDenyStanding). */
    readonly reader: ReaderName = "on release list",
  ) {
    // Their own deny still stands for the latest commit (loadDenyStanding, ErrDenyRepeated).
    if (reader === "already denied") {
      this.deny(PERSON_ID);
    }
  }

  /** engine.overrulesDenies, and enough people. A deny made later can undo it. */
  private counts(request: Request): boolean {
    const others = this.denies.filter((deny) => !request.lists.includes(deny.id)).map((deny) => deny.id);
    return request.signers.length >= this.signersNeeded && peopleIn(others) < this.deniesNeeded;
  }

  /** The request that released the latest decision, recorded or not. */
  released(): Request | null {
    return this.requests.find((request) => request.n === this.n && this.counts(request)) ?? null;
  }

  /** The order of `buildReleaseRequestView`. */
  status(request: Request): ReleaseRequest["status"] {
    const counted = this.counts(request);
    if (request.n !== this.n || this.moved || (!counted && request.lists.length !== this.denies.length)) {
      return "superseded";
    }
    return counted ? "released" : Math.floor(Date.now() / 1000) > request.expires ? "expired" : "open";
  }

  open(): Request | null {
    return this.requests.find((request) => this.status(request) === "open") ?? null;
  }

  private stopped(): boolean {
    return peopleIn(this.denies.map((deny) => deny.id)) >= this.deniesNeeded;
  }

  /** What the gate would record for the latest decision now. */
  passes(): boolean {
    return this.released() !== null || (this.approved && !this.stopped());
  }

  /** `releaseAllowed` in ExplainHold; CreateReleaseRequest refuses without it too. */
  releasable(): boolean {
    return !this.moved && this.decided && this.missing.length === 0 && !this.passes();
  }

  /** ExplainHold's `viewer`: absent unless a signature would be accepted, or names why not. */
  viewer(): "can_sign" | "already_signed" | "not_on_release_list" | "worked_on_pr" | undefined {
    if (!this.releasable()) {
      return undefined;
    }
    if (this.reader === "not on release list") {
      return "not_on_release_list";
    }
    if (this.reader === "worked on it") {
      return "worked_on_pr";
    }
    return this.open()?.signers.includes(PERSON_ID) ? "already_signed" : "can_sign";
  }

  /** CreateReleaseRequest: null is a 409. */
  create(decision = hex(this.n)): Request | null {
    if (!this.releasable() || decision !== hex(this.n)) {
      return null;
    }
    const open = this.open();
    if (open) {
      return open;
    }
    const now = Math.floor(Date.now() / 1000);
    const request: Request = {
      id: `rrq_${hex(this.requests.length, 32)}`,
      n: this.n,
      lists: this.denies.map((deny) => deny.id).sort(),
      signers: [],
      created: now,
      expires: now + REQUEST_TTL / 1000,
    };
    this.requests.push(request);
    return request;
  }

  request(id: string): Request {
    return this.requests.find((request) => request.id === id)!;
  }

  /** ApproveReleaseRequest: null when it counts, else the code of the 409, or 403 when the reader may not release. */
  sign(request: Request, person: string): "conflict" | "invalid_state" | "forbidden" | null {
    if (person === PERSON_ID && !MAY[this.reader].release) {
      return "forbidden";
    }
    if (request.signers.includes(person)) {
      return "conflict";
    }
    if (this.status(request) !== "open") {
      return "invalid_state";
    }
    request.signers.push(person);
    return null;
  }

  /** The number of the decision for the latest commit, also when there is none for it yet. */
  private latest(): number {
    return this.moved ? this.n + 1 : this.n;
  }

  deny(person: string, id = denyId(this.denyNumber++, person), n = this.latest()): void {
    this.denies.push({ id, person, at: new Date().toISOString(), n });
  }

  /** `loadDenyStanding` for the reader, who has a key that works. */
  viewerDeny(): "can_deny" | "already_denied" | "not_on_release_list" {
    // The list is checked before keys and own denies.
    if (this.reader === "not on release list") {
      return "not_on_release_list";
    }
    const over = this.moved ? [] : (this.released()?.lists ?? []);
    return this.denies.some((deny) => deny.person === PERSON_ID && !over.includes(deny.id)) ? "already_denied" : "can_deny";
  }

  /** beginDeny: null is a 409, because the reader's own deny still stands. */
  beginDeny(reason: string): DenyBeginResponse | null {
    if (this.viewerDeny() !== "can_deny") {
      return null;
    }
    const now = Math.floor(Date.now() / 1000);
    const begun: Begun = { id: denyId(this.denyNumber++, PERSON_ID), n: this.latest(), expires: now + 300 };
    this.begun = begun;
    const { org, repo, pr, base, base_ref, policy_hash } = RELEASE_REQUEST.action;
    return {
      deny_id: begun.id,
      action: {
        action: "deny",
        org,
        repo,
        pr,
        head: hex(begun.n, 40),
        base,
        base_ref,
        decision: hex(begun.n),
        policy_hash,
        reason,
        nonce: begun.id,
        expires: begun.expires,
      },
      display: `deny ${begun.id}`,
      needed: this.deniesNeeded,
      expires_at: new Date(begun.expires * 1000).toISOString(),
      options: {
        challenge: challengeOf(begun.id),
        rp_id: "gate.example.com",
        timeout_ms: 60_000,
        user_verification: "required",
        allow_credential_ids: ["AAAA", "BBBB"],
      },
    };
  }

  /**
   * finishDeny: the first attempt uses the deny up, right or wrong. Null when it is recorded,
   * else why not: "restart" there is none, "repeated" the reader's own stands, "refused" the
   * signature is for another one.
   */
  finishDeny(signed: string): "restart" | "repeated" | "refused" | null {
    const { begun } = this;
    this.begun = null;
    if (!begun || begun.expires <= Date.now() / 1000) {
      return "restart";
    }
    if (this.viewerDeny() !== "can_deny") {
      return "repeated";
    }
    if (challengeOf(begun.id) !== signed) {
      return "refused";
    }
    this.deny(PERSON_ID, begun.id, begun.n);
    return null;
  }

  /** The gate refused a signature: that uses the deny up too. */
  dropDeny(): void {
    this.begun = null;
  }

  /** "held early": an objection holds it at once, whatever the other checks say later. */
  decide(checks: "held" | "held early" | "passed" | "running"): void {
    if (this.moved) {
      this.n += 1;
      this.moved = false;
    }
    this.decided = checks !== "running";
    this.approved = checks === "passed";
    this.missing = checks === "held early" ? ["first-check", "license-check"] : [];
    this.record();
  }

  /** The next verdict of a decision that was held early. It writes no new record. */
  finish(): void {
    this.missing = this.missing.slice(1);
  }

  /** decision.combine: brings the record in line with the releases and denies. */
  record(): void {
    // It never records a decision that is no longer current.
    if (this.moved) {
      return;
    }
    const passes = this.decided && this.passes();
    this.settled = this.settled && passes === this.recordedPass;
    this.recordedPass = passes;
  }

  /** `latestCommit`: a commit without a decision can't have its denies overruled. */
  private denyView(latestCommit: boolean): DenyView {
    const released = latestCommit && this.moved ? null : this.released();
    return {
      state:
        this.denies.length === 0 ? "none" : !this.stopped() ? "below" : released ? "overruled" : "stops",
      needed: this.denies.length === 0 ? 0 : this.deniesNeeded,
      people: peopleIn(this.denies.map((deny) => deny.id)),
      items: this.denies.map((deny) => ({
        deny_id: deny.id,
        pr: 7,
        head_sha: hex(deny.n, 40),
        person_id: deny.person,
        reason: DENY_REASON,
        at: deny.at,
        overruled: released?.lists.includes(deny.id) ?? false,
      })),
    };
  }

  /** The latest decision and the older ones, the latest first. The walks read only which they are. */
  private history(): PRDetail["history"] {
    const { decision_id, head_sha, base_sha, base_ref, policy_hash, class: kind } = DETAIL.decision!;
    const row = { decision_id, head_sha, base_sha, base_ref, policy_hash, class: kind };
    return Array.from({ length: Math.min(this.n + 1, 20) }, (_, back) => this.n - back).map((n) => ({
      ...row,
      decision_id: hex(n),
      head_sha: hex(n, 40),
      status: n === this.n && !this.decided ? "deciding" : "held",
      complete: n !== this.n || (this.decided && this.missing.length === 0),
      valid: true,
      opened_seq: n + 1,
      recorded_seq: n === this.n && !this.decided ? null : n + 1,
      verdicts: [],
      deny_state: "none",
    }));
  }

  /**
   * What the checks said. Every second decision that passes has an advisory check that
   * objected: that never holds it, so it isn't a reason to say that every check passed.
   */
  private verdicts(): NonNullable<PRDetail["decision"]>["verdicts"] {
    const said = (check: string, kind: "pass" | "deny") => ({ check, kind, at: 1, seq: 3, run: null });
    return !this.decided
      ? []
      : [
          said("first-check", this.n % 2 === 0 ? "pass" : "deny"),
          said("license-check", "pass"),
          said("ci-workflow-edits", this.approved ? "pass" : "deny"),
        ].filter(({ check }) => !this.missing.includes(check));
  }

  private allPass(): boolean {
    return this.verdicts().every(({ kind }) => kind === "pass");
  }

  detail(): PRDetail {
    return {
      ...DETAIL,
      history: this.history(),
      denies: this.denyView(true),
      viewer_deny: { state: this.viewerDeny() },
      input: { input_hash: hex(this.n), readable: true, reasons: [] },
      current: !this.moved,
      decision: {
        ...DETAIL.decision!,
        denies: this.denyView(false),
        decision_id: hex(this.n),
        head_sha: hex(this.n, 40),
        input_hash: hex(this.n),
        verdicts: this.verdicts(),
        reasons: this.decided ? [{ code: this.approved ? "pass_threshold" : "deny_threshold" }] : null,
        status: !this.decided ? "deciding" : this.approved ? "approved" : "held",
        recorded_seq: this.decided ? 15 : null,
        complete: this.decided && this.missing.length === 0,
        passes: this.decided ? this.recordedPass : null,
        settlement: this.settled ? { check_run_id: 1, conclusion: "success", seq: 20 } : null,
      } as PRDetail["decision"],
    };
  }

  /** explainReleasedSummary and explainOverruledSummary. */
  private releasedSummary({ signers, created }: Request, person: (id: string) => string): string {
    const overruled = this.stopped() ? " and overruled a deny" : "";
    const at = new Date(created * 1000).toISOString().replace(".000Z", "Z");
    return `Released: a person released this decision with a key${overruled} (by ${[...signers].sort().map(person).join(", ")} at ${at}).`;
  }

  /** `passes` in ExplainHold: a release that isn't recorded yet counts only while the decision is current. */
  private explainPasses(): boolean {
    return this.decided && (this.recordedPass ? this.passes() : !this.moved && this.released() !== null);
  }

  explain(): ExplainHold {
    const released = this.released();
    const passes = this.explainPasses();
    return {
      ...EXPLAIN,
      decision_id: hex(this.n),
      outcome: !this.decided ? "deciding" : this.approved ? "approved" : "held",
      denies: this.denyView(false),
      passes,
      requires_person: this.decided && this.missing.length === 0 && !passes,
      reasons: this.verdicts().map(({ check, kind }) => ({ check_id: check, verdict: kind, weight: 1 })),
      pending_checks: !this.decided ? ["first-check", "license-check", "ci-workflow-edits"] : this.missing,
      release: {
        ...EXPLAIN.release,
        allowed: this.releasable(),
        required_approvals: this.signersNeeded,
        // Only a decision that can be released names its open request.
        ...(this.releasable() && this.open() ? { approve_url: `/release-requests/${this.open()!.id}` } : {}),
      },
      viewer: this.viewer(),
      summary: passes && released ? this.releasedSummary(released, (id) => id) : "Held.",
    };
  }

  content(): PRContent {
    return { ...CONTENT, input_hash: hex(this.n), head: hex(this.n, 40), title: `Change ${this.n}`, diff: DIFF };
  }

  /** buildReleaseRequestView. */
  view(request: Request): ReleaseRequest {
    const complete = this.counts(request);
    return {
      ...RELEASE_REQUEST,
      release_request_id: request.id,
      approve_url: `/release-requests/${request.id}`,
      action: {
        ...RELEASE_REQUEST.action,
        head: hex(request.n, 40),
        decision: hex(request.n),
        nonce: request.id,
        expires: request.expires,
        overrules: request.lists.join(","),
      },
      digest: request.id,
      display: `release ${request.id}`,
      created_at: new Date(request.created * 1000).toISOString(),
      expires_at: new Date(request.expires * 1000).toISOString(),
      status: this.status(request),
      overrules: this.denyView(false)
        .items.filter((deny) => request.lists.includes(deny.deny_id))
        .map(({ deny_id, pr, person_id, reason, at }) => ({ deny_id, pr, person_id, reason, at })),
      approvals: request.signers.map((person_id) => ({
        person_id,
        credential_id: "cred",
        signed_at: new Date(request.created * 1000).toISOString(),
        seq: 9,
      })),
      quorum: {
        required_people: this.signersNeeded,
        approved_people: request.signers.length,
        satisfied: complete,
      },
    };
  }

  /** A deny stops the latest commit, and no release overrules it. */
  private denied(): boolean {
    return this.stopped() && (this.moved || !this.released());
  }

  /** The release that let it through, when it needed one. */
  private showsRelease(): Request | null {
    const released = this.released();
    const needed = this.stopped() || (this.recordedPass && !this.approved);
    return released && needed && !this.denied() ? released : null;
  }

  /**
   * All that the decision box says after a Refresh in which every read worked, one block
   * a line. It is written out here and never asks the page's own decisionBox.
   */
  boxAfterRefresh(): string {
    const denied = this.denied();
    const lines = (...all: Array<string | false>) => all.filter(Boolean).join("\n");
    const waits = denied && "It can't be released until its checks finish.";
    const canDeny = !denied && this.viewerDeny() === "can_deny";
    // Buttons side by side are read as one line.
    const deny = canDeny && "Deny";
    if (this.moved) {
      return lines(
        denied ? "Denied" : "A newer version is waiting",
        "There's a newer commit, base or set of rules. Wait for the new checks.",
        waits,
      );
    }
    const released = this.showsRelease();
    if (released) {
      const mine = released.signers.every((person) => person === PERSON_ID);
      const at = new Date(released.created * 1000).toISOString().slice(0, 16).replace("T", " ");
      return lines(
        "Released",
        mine ? `Signed by alice at ${at} UTC.` : "Signed with a key.",
        !this.settled && "GitHub may not show it as passed.",
        canDeny && "You can still deny it.",
        deny,
      );
    }
    if (!denied && this.approved) {
      return lines("Passed", "The gate lets it merge.", canDeny && "You can still deny it.", deny);
    }
    if (!this.decided) {
      return lines(denied ? "Denied" : "Checking now", "There's nothing to decide yet.", waits);
    }
    if (this.missing.length > 0) {
      return lines(
        denied ? "Denied" : "Waiting for the other checks",
        `Still waiting for ${this.missing.join(" and ")}.`,
        "A release has to wait until every check finishes.",
        deny,
      );
    }
    if (this.viewer() === "already_signed") {
      return lines(
        "1 of 2 people released this",
        "You've signed. One more person on the release list has to.",
        `Open the request${deny || ""}`,
      );
    }
    if (this.viewer() === "not_on_release_list") {
      return lines("You can't release yet", "Ask an admin to add you on People.", "Open a request for someone else");
    }
    if (this.viewer() === "worked_on_pr") {
      return lines(
        "You can't release your own work",
        "You worked on this pull request. Someone else on the release list has to release it.",
        `Open a request for someone else${deny || ""}`,
      );
    }
    const both = this.signersNeeded === 2;
    const key = "You'll need your release key.";
    if (!denied) {
      const needs = both
        ? "2 people need to release it. You can be one of them."
        : "One person needs to release it. You can.";
      return lines("Your decision", needs, `Release${deny || ""}`, key);
    }
    if (this.denies.every((deny) => deny.n !== this.n)) {
      return lines(
        "Denied before, so a person decides",
        ...this.denies.slice(0, 3).map(({ person }) => `${nameOf(person)} denied an earlier version: “${DENY_REASON}”`),
        this.allPass() ? "Every check passes on this one." : "Not every check passes on this one.",
        both && "It takes 2 people to release it.",
        "Overrule and release",
        key,
      );
    }
    const what = this.denies.length > 1 ? "the denies" : "the deny";
    return lines(
      "Denied",
      both
        ? `It takes 2 people to overrule ${what} and release it. You can be one of them.`
        : `You can overrule ${what} and release it.`,
      "Overrule and release",
      key,
    );
  }

  /** The same for the banners at the top, which never say who can release it. */
  bannerAfterRefresh(): string {
    const released = this.showsRelease();
    const lines: string[] = [];
    const people = peopleIn(this.denies.map((deny) => deny.id));
    if (this.denied()) {
      const github = this.settled && !this.moved ? " GitHub may still show it as passed." : "";
      lines.push(
        people === 1 ? `Denied by ${nameOf(this.denies[0]!.person)}` : `Denied by ${people} people`,
        // The box quotes three at most.
        ...this.denies.slice(0, 3).map(() => `“${DENY_REASON}”`),
        `The gate won't let it merge. After a new push it is checked again, and still needs a person to release it.${github}`,
      );
      return lines.join("\n");
    }
    if (this.moved) {
      lines.push("A newer version is waiting");
    } else if (released) {
      const mine = released.signers.every((person) => person === PERSON_ID);
      const over = this.stopped() ? "This overruled the earlier deny. " : "";
      lines.push(
        mine ? "Released by alice" : "Released",
        `${over}The gate lets it merge into main. A new push is checked again.`,
      );
    } else {
      lines.push(this.approved ? "Passed" : this.decided ? "Held" : "Checking now");
    }
    // On a newer commit the release doesn't count, and every deny does.
    const open = this.denies.filter((deny) => this.moved || !released?.lists.includes(deny.id));
    if (peopleIn(open.map((deny) => deny.id)) === 1 && this.deniesNeeded === 2) {
      const until = this.moved || !this.decided
        ? ""
        : this.approved || released
          ? " Until then the gate still lets it merge."
          : " Until then it stays held.";
      lines.push(
        "1 of 2 denies",
        // One person can have denied it again after a release overruled the first one.
        ...open.slice(0, 3).map((deny) => `${nameOf(deny.person)} denied this: “${DENY_REASON}”`),
        `One more person has to deny it.${until}`,
      );
    }
    return lines.join("\n");
  }
}

/** The page knows no name but the reader's. */
const nameOf = (person: string): string => (person === PERSON_ID ? "alice" : `Unknown person (${person.slice(0, 8)}…)`);

/** When an answer was true (`asOf`), asked for and read, in GateModel's `time`. */
interface Read {
  asOf: number;
  asked: number;
  read: number;
  /** The step that read it, for the failure message. */
  step: number;
  /** The decision it is about. */
  n: number;
}

/** One getPR answer that the page used. */
export interface PRFact extends Read {
  kind: "pr";
  current: boolean;
  decided: boolean;
  /** Every check has a verdict. */
  complete: boolean;
  /** The checks with a verdict, and what each said. */
  verdicts: Record<string, string>;
  approved: boolean;
  /** Every check passed. */
  allPass: boolean;
  released: boolean;
  overruled: boolean;
  settled: boolean;
  /** A deny stops the decision. */
  denied: boolean;
  /** A deny stops the decision, or the newest commit. */
  stopped: boolean;
  denies: string[];
  /** Those of them that a release overrules. */
  overrules: string[];
  /** The decision on whose commit each deny was made. */
  madeOn: Record<string, number>;
  /** Whether the reader could deny it. */
  viewerDeny: string | null;
}

/** One explainHold answer that the page used. */
export interface HintFact extends Read {
  kind: "hint";
  viewer: string | null;
  denied: boolean;
  overruled: boolean;
  denies: string[];
  overrules: string[];
  madeOn: Record<string, number>;
  /** How many people have to sign a release. */
  needed: number;
  summary: string;
  /** A release or the checks let it pass, recorded or not. */
  passes: boolean;
  /** Someone's release lets it pass, recorded or not. */
  released: boolean;
  /** There is a result. */
  decided: boolean;
  /** Every check has a verdict. */
  complete: boolean;
  /** The checks with a verdict, and what each said. */
  verdicts: Record<string, string>;
  /** The checks that it names as still running. */
  waitsFor: string[];
  /** It needs a release and can't have one: there is a newer commit, base or policy. */
  stale: boolean;
  /** A release can start, so the decision is the current one. */
  allowed: boolean;
  /** The open request that the hint is about. */
  request: string | null;
  /** Only looked up for the reason of a refusal. */
  reason: boolean;
}

/** One release request that the page or the confirmation used. */
export interface RequestFact extends Read {
  kind: "request";
  id: string;
  status: ReleaseRequest["status"];
  signers: string[];
  needed: number;
  complete: boolean;
  /** The denies it lists. */
  denies: string[];
  /** It is the gate's answer to the reader's signature. */
  signature: boolean;
}

export type Fact = PRFact | HintFact | RequestFact;

/**
 * A 409 to a start or a signature: at that moment this decision had no release to start,
 * or this request took no signature from the reader. A change that is taken back can end either.
 */
export interface Refusal extends Read {
  kind: "refusal";
  /** The request that was signed; null for a start. */
  request: string | null;
  /** "conflict": this key had signed it before. */
  code: "conflict" | "invalid_state";
}

/** The gate recorded a deny by the reader, and the page got that answer. It doesn't say what it did. */
export interface DenyFact extends Read {
  kind: "deny";
  id: string;
}

/** The gate's answer to starting a deny: what the key signs, and how many people it takes. */
export interface DenyStart extends Read {
  kind: "deny start";
  id: string;
  needed: number;
}

export type When = Omit<Read, "n">;

const denyIds = (view: DenyView) => view.items.map((deny) => deny.deny_id);
const overruledIn = (view: DenyView) => denyIds({ ...view, items: view.items.filter((deny) => deny.overruled) });
const madeOn = (...views: DenyView[]) =>
  Object.fromEntries(views.flatMap(({ items }) => items.map((deny) => [deny.deny_id, decisionNumber(deny.head_sha)])));
export function prFact(detail: PRDetail, when: When): PRFact {
  const decision = detail.decision!;
  const overruled = decision.denies.state === "overruled";
  const denied = decision.denies.state === "stops";
  return {
    ...when,
    kind: "pr",
    n: decisionNumber(decision.decision_id),
    current: detail.current,
    decided: decision.recorded_seq !== null,
    complete: decision.complete,
    verdicts: Object.fromEntries(decision.verdicts.map(({ check, kind }) => [check, kind])),
    approved: decision.status === "approved",
    allPass: decision.verdicts.length > 0 && decision.verdicts.every(({ kind }) => kind === "pass"),
    released: overruled || (!denied && decision.status === "held" && decision.passes === true),
    overruled,
    settled: decision.settlement !== null,
    denied,
    stopped: denied || detail.denies.state === "stops",
    denies: [...new Set([...denyIds(detail.denies), ...denyIds(decision.denies)])],
    overrules: overruledIn(decision.denies),
    madeOn: madeOn(detail.denies, decision.denies),
    viewerDeny: detail.viewer_deny?.state ?? null,
  };
}

export function hintFact(explain: ExplainHold, when: When, reason = false): HintFact {
  const overruled = explain.denies.state === "overruled";
  const decided = explain.outcome !== "deciding";
  return {
    ...when,
    kind: "hint",
    n: decisionNumber(explain.decision_id),
    viewer: explain.viewer ?? null,
    denied: explain.denies.state === "stops",
    overruled,
    denies: denyIds(explain.denies),
    overrules: overruledIn(explain.denies),
    madeOn: madeOn(explain.denies),
    needed: explain.release.required_approvals,
    summary: explain.summary,
    passes: explain.passes,
    released: overruled || (explain.passes && explain.summary.startsWith("Released")),
    decided,
    complete: decided && explain.pending_checks.length === 0,
    verdicts: Object.fromEntries(explain.reasons.map((reason) => [reason.check_id, reason.verdict])),
    waitsFor: explain.pending_checks,
    stale: decided && explain.pending_checks.length === 0 && !explain.passes && !explain.release.allowed,
    allowed: explain.release.allowed,
    request: explain.release.approve_url?.split("/").pop() ?? null,
    reason,
  };
}

export function requestFact(request: ReleaseRequest, when: When, signature = false): RequestFact {
  return {
    ...when,
    kind: "request",
    id: request.release_request_id,
    n: decisionNumber(request.action.decision),
    status: request.status,
    signers: request.approvals.map((approval) => approval.person_id),
    needed: request.quorum.required_people,
    complete: request.quorum.satisfied,
    denies: request.action.overrules ? request.action.overrules.split(",") : [],
    signature,
  };
}

export const denyStart = (answer: DenyBeginResponse, when: When): DenyStart => ({
  ...when,
  kind: "deny start",
  id: answer.deny_id,
  n: decisionNumber(answer.action.decision),
  needed: answer.needed,
});

export const contentNumber = (content: PRContent) => decisionNumber(content.input_hash);
