/**
 * A small model of the gate for the random walks in releaseWalk.tsx: what is true
 * (GateModel), its answers, and what the page has read from them (Fact). It
 * follows the server's code and never the page's, so the two can disagree.
 */
import type { DenyView, ExplainHold, PRContent, PRDetail, ReleaseRequest } from "../api/client";
import { PERSON_ID } from "./gate";
import { CONTENT, DETAIL, EXPLAIN, RELEASE_REQUEST } from "./readFactRows";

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
}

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
  /** The checks passed, so only a deny makes it need a release. */
  approved = false;
  /** What the decision record says, which follows a release or a deny a moment later. */
  recordedPass = false;
  /** GitHub's check says what the record says. */
  settled = false;
  /** Every deny covers each commit the pull request has pointed at. */
  denies: Deny[] = [];
  requests: Request[] = [];

  constructor(
    readonly signersNeeded: number,
    readonly deniesNeeded: number,
  ) {}

  /** engine.overrulesDenies, and enough people. A deny made later can undo it. */
  private counts(request: Request): boolean {
    const others = this.denies.filter((deny) => !request.lists.includes(deny.id)).length;
    return request.signers.length >= this.signersNeeded && others < this.deniesNeeded;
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
    return this.denies.length >= this.deniesNeeded;
  }

  /** What the gate would record for the latest decision now. */
  passes(): boolean {
    return this.released() !== null || (this.approved && !this.stopped());
  }

  /** `releaseAllowed` in ExplainHold; CreateReleaseRequest refuses without it too. */
  releasable(): boolean {
    return !this.moved && this.decided && !this.passes();
  }

  /** ExplainHold's `viewer`: absent unless a signature would be accepted. */
  viewer(): "can_sign" | "already_signed" | undefined {
    if (!this.releasable()) {
      return undefined;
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

  /** ApproveReleaseRequest: null when it counts, else the code of the 409. */
  sign(request: Request, person: string): "conflict" | "invalid_state" | null {
    if (request.signers.includes(person)) {
      return "conflict";
    }
    if (this.status(request) !== "open") {
      return "invalid_state";
    }
    request.signers.push(person);
    return null;
  }

  deny(person: string): void {
    const id = hex(this.denies.length + 0xd000);
    this.denies.push({ id, person, at: new Date().toISOString() });
  }

  decide(checks: "held" | "passed" | "running"): void {
    if (this.moved) {
      this.n += 1;
      this.moved = false;
    }
    this.decided = checks !== "running";
    this.approved = checks === "passed";
    this.record();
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
      people: this.denies.length,
      items: this.denies.map((deny) => ({
        deny_id: deny.id,
        pr: 7,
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
      status: "held",
      complete: true,
      valid: true,
      opened_seq: n + 1,
      recorded_seq: n + 1,
      verdicts: [],
      deny_state: "none",
    }));
  }

  detail(): PRDetail {
    return {
      ...DETAIL,
      history: this.history(),
      denies: this.denyView(true),
      input: { input_hash: hex(this.n), readable: true, reasons: [] },
      current: !this.moved,
      decision: {
        ...DETAIL.decision!,
        denies: this.denyView(false),
        decision_id: hex(this.n),
        head_sha: hex(this.n, 40),
        input_hash: hex(this.n),
        status: !this.decided ? "deciding" : this.approved ? "approved" : "held",
        recorded_seq: this.decided ? 15 : null,
        complete: this.decided,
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
      requires_person: this.decided && !passes,
      release: {
        ...EXPLAIN.release,
        allowed: this.releasable(),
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

  /**
   * All that the panel says after a Refresh in which every read worked, one block a
   * line. It is written out here and never asks the page's own releasePanelState.
   */
  panelAfterRefresh(): string {
    const released = this.released();
    const stops = this.stopped() && (this.moved || !released);
    const many = this.denies.length > 1;
    const panel = (text: string, button?: string) => {
      const denied = stops ? `Denied by ${many ? `${this.denies.length} people` : "a person"}. ` : "";
      const overrules = stops && button ? `Releasing it overrules ${many ? "the denies" : "the deny"}. ` : "";
      return ["Release", denied + overrules + text, ...(button ? [button] : [])].join("\n");
    };
    if (!stops && released && (this.stopped() || (this.recordedPass && !this.approved))) {
      const text = this.stopped() ? "Released for this commit, overruling a deny." : "Released for this commit.";
      const mine = released.signers.every((person) => person === PERSON_ID);
      const by = mine ? this.releasedSummary(released, () => "alice") : "Released with a key.";
      return `${panel(this.settled ? text : `${text} GitHub hasn't been updated yet.`)}\n${by}`;
    }
    if (!stops && this.approved) {
      return panel("Passed its checks. Nothing to release.");
    }
    if (!this.decided) {
      return panel(stops ? "It can't be released until its checks finish." : "Checks are still running.");
    }
    if (this.moved) {
      return panel("There's a newer commit, base or policy. Wait for the new checks.");
    }
    return this.viewer() === "already_signed"
      ? panel("You've signed. Waiting for someone else.", "Open the request")
      : panel("You can release it.", "Review and release");
  }
}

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
  approved: boolean;
  released: boolean;
  overruled: boolean;
  settled: boolean;
  /** A deny stops the decision. */
  denied: boolean;
  /** A deny stops the decision, or the newest commit. */
  stopped: boolean;
  denies: string[];
}

/** One explainHold answer that the page used. */
export interface HintFact extends Read {
  kind: "hint";
  viewer: string | null;
  denied: boolean;
  overruled: boolean;
  denies: string[];
  summary: string;
  /** A release or the checks let it pass, recorded or not. */
  passes: boolean;
  /** Someone's release lets it pass, recorded or not. */
  released: boolean;
  /** The checks have finished. */
  decided: boolean;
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

export type When = Omit<Read, "n">;

const denyIds = (view: DenyView) => view.items.map((deny) => deny.deny_id);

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
    approved: decision.status === "approved",
    released: overruled || (!denied && decision.status === "held" && decision.passes === true),
    overruled,
    settled: decision.settlement !== null,
    denied,
    stopped: denied || detail.denies.state === "stops",
    denies: [...new Set([...denyIds(detail.denies), ...denyIds(decision.denies)])],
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
    summary: explain.summary,
    passes: explain.passes,
    released: overruled || (explain.passes && explain.summary.startsWith("Released")),
    decided,
    stale: decided && !explain.passes && !explain.release.allowed,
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

export const contentNumber = (content: PRContent) => decisionNumber(content.input_hash);
