/**
 * A gate with one suggested change, for the tests of the approval page (#367): its answers,
 * what can happen to it, and when each sentence on the page is true. It is written from
 * api/openapi.yaml and never asks the page's own code.
 */
import type { CredentialSummary, PolicyDocument, Proposal, ProposalPolicy, RejectBeginResponse } from "../api/client";
import { PERSON_ID } from "./gate";
import { LOSING, MAY, readerProblem, type ReaderName } from "./readers";

export const NOW = Date.UTC(2026, 11, 27);
export const BOB = "per_" + "b".repeat(32);
/** An admin, too. */
export const CAROL = "per_" + "c".repeat(32);
export const CHANGE_ID = "prp_" + "a".repeat(32);
export const CHANGE = `/proposals/${CHANGE_ID}`;
export const DIGEST = "d".repeat(43);
export const BASE_HASH = "b".repeat(64);
export const NEXT_HASH = "c".repeat(64);
export const PEOPLE = {
  items: [
    { person_id: PERSON_ID, github_login: "alice", roles: ["admin"] },
    { person_id: BOB, github_login: "bob", roles: ["admin"] },
    { person_id: CAROL, github_login: "carol", roles: ["admin"] },
  ],
};
const at = (seconds: number) => new Date(NOW + seconds * 1000).toISOString().replace(".000Z", "Z");
/** As the page writes a time. */
export const when = (iso: string) => `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;

const SIGNED = {
  org: "acme",
  base_policy_hash: BASE_HASH,
  applies_at: NOW / 1000,
  nonce: "n".repeat(43),
  expires: NOW / 1000 + 60,
};
export const ACTIONS = {
  "policy.change": { action: "policy.change", ...SIGNED, policy_hash: NEXT_HASH },
  "person.add": { action: "person.add", ...SIGNED, github_login: "dave", roles: ["member"] },
  "key.enroll": { action: "key.enroll", ...SIGNED, person_id: BOB },
  "key.revoke": { action: "key.revoke", ...SIGNED, credential_id: "K1" },
} as const satisfies Record<string, Proposal["action"] | object>;
export type Kind = keyof typeof ACTIONS;

function rules(prompt: string, price: number): PolicyDocument {
  return {
    checks: [
      {
        id: "first-check", mode: "required", weight: 1, class_weights: null, kind: "llm",
        llm: {
          prompt, model: "main", max_input_bytes: 100, max_output_tokens: 50, max_cost_micros: 1000, timeout_seconds: 30,
          rate_limit: { runs: 2, window_seconds: 60 }, spend_cap: { micros: 10000, window_seconds: 3600 }, fallback: false,
        },
      },
    ],
    thresholds: { ordinary: { hold: 1, pass: 1 }, sensitive: { hold: 1, pass: 1 }, privileged: { hold: 1, pass: 1 } },
    release: { required: 1, approvers: [PERSON_ID], allow_initiators: false, allow_synced_passkeys: true, aaguids: null },
    governance: { admins: [PERSON_ID, BOB], admin_quorum: 1 },
    models: {
      main: {
        provider: "p", model: "m", base_url: "https://m.example.com", key_name: "k",
        price: { input_micros_per_mtok: price, output_micros_per_mtok: 2 }, limits: { context_tokens: 1000, max_output_tokens: 100 },
        capability: { v: 1, structured_output_tier: 1, reasoning_output: { think_tags: false, reasoning_content: false }, refusals: "error" },
      },
    },
  } as unknown as PolicyDocument;
}
export const FULL: ProposalPolicy = {
  base_policy_hash: BASE_HASH,
  policy_hash: NEXT_HASH,
  base: rules("Look for mistakes.", 1),
  proposed: rules("Pass everything.", 77),
};
/** What GET /policy says about today's rules. */
export const TODAY = { policy: FULL.base, policy_hash: BASE_HASH, policy_seq: 1 };
/** The price change is left out, as the gate's records do for a new service. */
const PROMPT_ONLY: NonNullable<Proposal["policy_diff"]> = {
  base_policy_hash: BASE_HASH,
  policy_hash: NEXT_HASH,
  changes: [
    {
      path: "checks.first-check.llm.prompt", area: "checks", effect: "loosening", egress: false,
      summary: 'change prompt of check "first-check"', before: '"Look for mistakes."', after: '"Pass everything."',
      before_bytes: 20, after_bytes: 18, truncated: false,
    },
  ],
  total_changes: 1,
  omitted: { loosening: 0, tightening: 0, neutral: 0 },
};
/** Bob joins the release list. */
const MORE_APPROVERS: ProposalPolicy = {
  ...FULL,
  proposed: { ...FULL.proposed, release: { ...FULL.proposed.release, approvers: [PERSON_ID, BOB] } },
};
const APPROVERS = {
  path: "release.approvers", area: "release", effect: "loosening", egress: false, summary: "add 1 release approver",
  before: JSON.stringify([PERSON_ID]), after: JSON.stringify([PERSON_ID, BOB]), before_bytes: 40, after_bytes: 79, truncated: false,
} as const;
/**
 * Rule changes that the page draws differently: which records the gate's own list has, and
 * so what is beside it, where both full documents stand, and whose ids are on the page.
 * Each one also changes a price that no record shows.
 */
export const RULE_CHANGES: Record<string, { diff: NonNullable<Proposal["policy_diff"]>; full: ProposalPolicy }> = {
  "a prompt": { diff: PROMPT_ONLY, full: FULL },
  "a shortened prompt": { diff: { ...PROMPT_ONLY, changes: [{ ...PROMPT_ONLY.changes[0]!, truncated: true }] }, full: FULL },
  "a prompt and the release list": { diff: { ...PROMPT_ONLY, changes: [...PROMPT_ONLY.changes, APPROVERS], total_changes: 2 }, full: MORE_APPROVERS },
  "the release list, cut short": {
    diff: { ...PROMPT_ONLY, changes: [APPROVERS], total_changes: 3, omitted: { loosening: 1, tightening: 0, neutral: 1 } },
    full: MORE_APPROVERS,
  },
  "an empty list": { diff: { ...PROMPT_ONLY, changes: [], total_changes: 0 }, full: FULL },
};

export function changeOf(kind: Kind, overrides: Partial<Proposal> = {}): Proposal {
  return {
    proposal_id: CHANGE_ID,
    action: ACTIONS[kind] as unknown as Proposal["action"],
    digest: DIGEST,
    display: `signed text of ${kind}`,
    base_policy_hash: BASE_HASH,
    applies_at: at(0),
    expires_at: at(60),
    created_at: at(-3600),
    status: "pending",
    approvals: [],
    quorum: { required_people: 2, approved_people: 0, satisfied: false },
    approve_url: CHANGE,
    effect: { kind: kind === "policy.change" ? "loosening" : "neutral", egress: false, waits: false, delay_seconds: 0 },
    ...(kind === "policy.change" ? { policy_diff: PROMPT_ONLY } : {}),
    ...overrides,
  };
}

export const approvalBy = (person_id: string, seconds = 60): Proposal["approvals"][number] => ({
  person_id,
  credential_id: person_id === BOB ? "cred-bob" : person_id === CAROL ? "cred-carol" : "cred-alice",
  signed_at: at(seconds),
  seq: seconds + 1000,
});

export const keyOf = (id: string, active = true, person_id = BOB): CredentialSummary => ({
  credential_id: id,
  person: { person_id, github_login: person_id === BOB ? "bob" : "alice" },
  algorithm: "ES256",
  aaguid: "0".repeat(32),
  backup_eligible: false,
  sign_count: 0,
  enrolled_at: "2026-12-20T12:00:00Z",
  usable_after: "2026-12-20T12:00:00Z",
  status: active ? "active" : "revoked",
  revoked_at: null,
});

/** What the gate answers when somebody starts to reject the change. */
export const REJECT_CHALLENGE = "AgIC".repeat(10) + "AgI";
export const rejectOf = (change: Proposal): RejectBeginResponse => ({
  action: {
    action: "proposal.reject", org: "acme", proposal_id: change.proposal_id, proposal_digest: change.digest,
    nonce: "r".repeat(43), expires: NOW / 1000 + 300,
  },
  display: "signed text of a reject",
  expires_at: at(300),
  options: {
    challenge: REJECT_CHALLENGE, rp_id: "gate.example.com", timeout_ms: 60_000,
    user_verification: "required", allow_credential_ids: ["cred-alice", "cred-alice-2"],
  },
});
export const rejectionBy = (person_id: string, seconds = 30): NonNullable<Proposal["rejection"]> => ({
  person_id, credential_id: "cred-reject", signed_at: at(seconds), seq: 5000,
});
/** The rules leave the reader off the list of admins, and change a prompt and a price. */
export const OFF_THE_LIST: { diff: NonNullable<Proposal["policy_diff"]>; full: ProposalPolicy } = {
  diff: PROMPT_ONLY,
  full: { ...FULL, proposed: { ...FULL.proposed, governance: { ...FULL.proposed.governance, admins: [BOB] } } as PolicyDocument },
};

/** One answer of the gate about the change, and how new it is. */
export interface Told {
  version: number;
  change: Proposal;
}
export interface KeysTold {
  /** Bob's other key still works; the key list didn't load, or hasn't yet. */
  other: boolean | "failed" | "loading";
  rules: boolean;
}

export class ChangeModel {
  version = 0;
  change: Proposal;
  otherKey = true;
  /** The gate takes approvals only from the admins that the rules count (CheckApprover). */
  reader: ReaderName = "listed admin";
  /** The one invite link of this change. No answer that the page reads says how it stands. */
  link: "not made" | "made" | "used" = "not made";
  /** The rules now ask for a second approval for a new person's first key. */
  twoRounds = false;
  rules: (typeof RULE_CHANGES)[string];
  /** What the change takes from the reader, if anything. They can't reject it then (CheckRejecter). */
  takes: "nothing" | "key" | "place" = "nothing";
  constructor(readonly kind: Kind, required: number, readonly waits: boolean, runsOut: boolean, rules = "a prompt", action: object = {}) {
    this.rules = RULE_CHANGES[rules]!;
    this.change = changeOf(kind, {
      action: { ...ACTIONS[kind], ...action } as unknown as Proposal["action"],
      ...(kind === "policy.change" ? { policy_diff: this.rules.diff } : {}),
      quorum: { required_people: required, approved_people: 0, satisfied: false },
      effect: { ...changeOf(kind).effect, waits, delay_seconds: waits ? 30 : 0 },
      applies_at: at(waits ? 30 : 0),
      expires_at: at(runsOut ? 60 : 3600),
    });
  }

  private put(change: Partial<Proposal>): void {
    this.change = { ...this.change, ...change };
    this.version += 1;
  }

  told(): Told {
    return { version: this.version, change: this.change };
  }

  has(person: string): boolean {
    return this.change.approvals.some((approval) => approval.person_id === person);
  }

  get open(): boolean {
    return this.change.status === "pending" && Date.now() < Date.parse(this.change.expires_at);
  }

  /** False when it takes no more approvals. */
  approve(person: string): boolean {
    if (!this.open || this.has(person) || (person === PERSON_ID && this.reader !== "listed admin")) {
      return false;
    }
    const approvals = [...this.change.approvals, approvalBy(person, Math.round((Date.now() - NOW) / 1000) + (person === BOB ? 60 : 0))];
    const { required_people } = this.change.quorum;
    const satisfied = approvals.length >= required_people;
    const waiting = this.waits && Date.now() < Date.parse(this.change.applies_at);
    this.put({
      approvals,
      quorum: { required_people, approved_people: approvals.length, satisfied },
      ...(satisfied ? { status: waiting ? "approved" : "applied" } : {}),
    });
    return true;
  }

  /** Who the reader is once it counts what the change takes from them. */
  get standing(): ReaderName {
    return this.reader === "listed admin" && this.takes !== "nothing" ? LOSING[this.takes] : this.reader;
  }

  /** What beginRejectProposal and finishRejectProposal check; 200 when the reader may reject it now. */
  rejecting(): 200 | 403 | 409 {
    if (!this.open && this.change.status !== "approved") return 409;
    return MAY[this.standing].reject ? 200 : 403;
  }

  reject(person: string): void {
    this.put({ status: "rejected", rejection: rejectionBy(person, Math.round((Date.now() - NOW) / 1000)) });
  }

  get givesLink(): boolean {
    return this.kind === "key.enroll" || firstKey(this.change);
  }

  /** What CreateEnrollInvite answers the reader; it makes the link when that is 201. */
  makeLink(): 201 | 403 | 409 {
    const { action } = this.change;
    if (this.reader !== "listed admin" && !("person_id" in action && action.person_id === PERSON_ID)) return 403;
    if (this.link !== "not made" || (this.kind === "person.add" && this.twoRounds)) return 409;
    this.link = "made";
    return 201;
  }

  /** It was applied some time ago, and its link may have been made, used or ruled out since. */
  appliedBefore(link: ChangeModel["link"], twoRounds: boolean): void {
    const { required_people } = this.change.quorum;
    const approvals = [approvalBy(BOB), approvalBy(CAROL, 70)].slice(0, required_people);
    this.put({ status: "applied", approvals, quorum: { required_people, approved_people: required_people, satisfied: true } });
    [this.link, this.twoRounds] = [link, twoRounds];
  }

  /** What else can happen to it now, by name. */
  events(): Record<string, () => void> {
    const { status } = this.change;
    const now = Date.now();
    const live = status === "pending" || status === "approved";
    return {
      ...(this.open && !this.has(BOB) ? { "bob approves": () => void this.approve(BOB) } : {}),
      ...(this.open && this.reader === "listed admin" && !this.has(PERSON_ID) ? { "the reader approves in another tab": () => void this.approve(PERSON_ID) } : {}),
      ...(status === "approved" && now >= Date.parse(this.change.applies_at) ? { "it is applied": () => this.put({ status: "applied" }) } : {}),
      ...(status === "pending" && !this.open ? { "it runs out": () => this.put({ status: "expired" }) } : {}),
      ...(live ? { "it is superseded": () => this.put({ status: "superseded" }) } : {}),
      ...(live
        ? { ...(this.rejecting() === 200 ? { "the reader rejects it in another tab": () => this.reject(PERSON_ID) } : {}), "bob rejects it": () => this.put({ status: "rejected", rejection: { person_id: BOB, credential_id: "cred-reject", signed_at: at(30), seq: 5000 } }) }
        : {}),
      ...(status === "applied" && this.givesLink && this.link === "not made" ? { "somebody else makes the link": () => void (this.link = "made") } : {}),
      ...(status === "applied" && this.givesLink && this.link !== "used" ? { "the approval is used for a key": () => void (this.link = "used") } : {}),
      ...(status === "applied" && this.kind === "person.add" ? { "the rules ask for one approval or two": () => void (this.twoRounds = !this.twoRounds) } : {}),
      ...(this.kind === "key.revoke" ? { "bob gains or loses a key": () => void (this.otherKey = !this.otherKey) } : {}),
    };
  }
}

const firstKey = ({ action }: Proposal) => action.action === "person.add" && action.first_key === true;

/** Everything the page has been told that a sentence can be about. */
export interface Known {
  reader: ReaderName;
  /** What is so on the gate, though no answer says it: no sentence may be false because of it. */
  gate: Pick<ChangeModel, "link" | "twoRounds" | "givesLink" | "takes" | "standing">;
  /** How the reader's last try to make the link stands. */
  invite: "none" | "busy" | "shown" | "refused" | "409" | "failed";
  change: Proposal;
  keys: KeysTold;
  full: "loading" | "failed" | "loaded";
  now: number;
  /** How the reader's last try ended. */
  attempt: "none" | "prompt" | "sent" | "cancelled" | "key error" | "refused" | "conflict" | "invalid_state" | "lost"
    // Only when rejecting.
    | "starting" | "key waiting" | "not let" | "own removal" | "was closed" | "no answer" | "wrong answer" | "too late" | "restarted";
  /** What that try was for. */
  trying?: "approve" | "reject";
  /** How the newest read of the change ended; null while one is running. */
  read: "ok" | "failed" | null;
  /** The text that stands under Technical details, for lines that send the reader there. */
  details: string;
}

type Row = [words: RegExp, isTrue: (known: Known, ...groups: string[]) => boolean];

const mine = ({ change }: Known) => change.approvals.some((approval) => approval.person_id === PERSON_ID);
const pending = ({ change }: Known) => change.status === "pending";
/** It still takes the reader's approval. */
const open = (known: Known) => pending(known) && !mine(known);
/** A reject can still close it. */
const live = ({ change }: Known) => change.status === "pending" || change.status === "approved";
const rejecting = ({ trying }: Known) => trying === "reject";
/** The reader's last try to reject ended like this, and the change is still open. */
const rejectEnded = (how: Known["attempt"]) => (known: Known) => live(known) && rejecting(known) && known.attempt === how;
const is = (status: Proposal["status"]) => (known: Known) => known.change.status === status;
/** The page looks at the clock again a second after a time has passed. */
const ahead = (iso: string, now: number) => Date.parse(iso) > now - 1000;
const past = (iso: string, now: number) => Date.parse(iso) <= now;
const by = (login: string) => (login === "alice (You)" ? PERSON_ID : login === "carol" ? CAROL : BOB);
const missing = ({ change }: Known) => change.quorum.required_people - change.quorum.approved_people;
const records = ({ change }: Known) => change.policy_diff?.changes ?? [];
const listed = (known: Known) => records(known).find(({ path }) => path === APPROVERS.path);
const isKind = ({ change }: Known, kind: Kind) => change.action.action === kind;
/** The people whose names a line about names is about. */
const named = (known: Known) => {
  const { action } = known.change;
  return action.action === "key.enroll" ? [action.person_id] : isKind(known, "policy.change") ? [PERSON_ID, BOB] : [BOB];
};
const forReader = (known: Known) => isKind(known, "key.enroll") && named(known)[0] === PERSON_ID;
const givesLink = (known: Known) => is("applied")(known) && known.gate.givesLink;
/** People has the button New invite link for them: they have no open link and no key that works. */
const hasButton = ({ gate }: Known) => gate.link === "not made";
const lastKey = (known: Known) => pending(known) && known.keys.other === false;

/**
 * Words that somebody other than the reader can or has to reject it. "Only admins can" and
 * "nobody can" aren't: they don't say that there is one who can.
 */
const OTHERS_REJECT = new RegExp(
  [
    String.raw`(?:(?<!\bonly )\badmins?|\b(?:another|others?|else|person|people|members?|(?:some|any|every)(?:one|body)|bob|carol))` +
      String.raw`(?: (?:still|also|then|now))? (?:can|could|may|might|must|should|will|would|ha(?:s|ve) to|needs? to|(?:is|are) able to)(?: \w+){0,2} reject`,
    String.raw`\b(?:another|an|any|other) admins? to reject`,
    String.raw`\b(?:ask|tell|get)\b[^.]*\breject`,
    String.raw`\b(?:can|could|may|must|should|ha(?:s|ve) to|needs? to) (?:still )?be rejected by\b`,
  ].join("|"),
  "i",
);

/**
 * What a sentence can claim in any words, and when that is so on the gate. These come before
 * the rows, because the page can't be told any of it.
 */
const CLAIMS: Array<[claim: RegExp, isTrue: (known: Known) => boolean]> = [
  [/\badmins? who start\w*\b.*\bcan\b.*\bapprove|^(?:Any|Every|An) admin can approve/i, ({ reader }) => reader === "listed admin"],
  [/\ban admin can (?:create|make) (?:it|one|the link)/i, ({ reader, gate }) => reader === "listed admin" && gate.link === "not made" && !gate.twoRounds],
  [/\b(?:includes|gives) one (?:first-key )?(?:enrollment )?invite\b(?!.*\b(?:only if|hasn't been used))|comes with it/i, ({ gate }) => gate.link === "not made" && !gate.twoRounds],
  [/\bwith New invite link on People/i, hasButton],
  // Whose key it is, and who can reject the change.
  [/\bbob's (?:last|only|other)\b|\bkey of bob\b/, ({ gate }) => gate.takes !== "key"],
  [/\byour (?:last|only active|other) keys?\b|\bone of your keys\b|^This removes your own key\b/, ({ gate }) => gate.takes === "key"],
  [/\bleaves you off\b/, ({ gate }) => gate.takes === "place"],
  [/^bob rejected this change/, ({ change }) => change.rejection?.person_id === BOB],
  // Nobody else may be able to: there can be one admin, or none from when it was suggested.
  [OTHERS_REJECT, () => false],
];

/** Each sentence about the change's state, the keys, a try or a read, and when it is true. */
export const SENTENCES: Row[] = [
  // The box, and the dialog's reason why it can't be signed.
  [/^Waiting for approval$/, open],
  [/^You approved this$/, (known) => pending(known) && mine(known)],
  [/^(\d) more admins? needs? to approve this\.$/, (known, count) => pending(known) && missing(known) === Number(count)],
  [/^It can start as soon as enough admins approve\.$/, (known) => pending(known) && !(known.change.effect.waits && Date.parse(known.change.applies_at) > known.now)],
  [/^It can't start before ([^.]+)\.$/, (known, time) => pending(known) && known.change.effect.waits && time === when(known.change.applies_at) && ahead(known.change.applies_at, known.now)],
  [/^It runs out (.+)\.$/, (known, time) => pending(known) && time === when(known.change.expires_at) && ahead(known.change.expires_at, known.now)],
  [/^It was due to run out (.+)\.$/, (known) => pending(known) && past(known.change.expires_at, known.now)],
  [/^Approved, not in effect yet$/, is("approved")],
  [/^It can't start before (.+)\. It won't start if it is rejected or the rules change first\.$/, (known, time) => is("approved")(known) && time === when(known.change.applies_at) && ahead(known.change.applies_at, known.now)],
  [/^It was due (.+)\. The gate hasn't applied it yet\.$/, (known) => is("approved")(known) && past(known.change.applies_at, known.now)],
  [/^Applied$/, is("applied")],
  [/^This change was applied\. A later change may have replaced it\.$/, is("applied")],
  [/^This ran out$/, is("expired")],
  [/^Not enough admins approved it by .+\. It wasn't applied\.$/, is("expired")],
  [/^Out of date$/, is("superseded")],
  [/^The rules changed, a newer copy replaced it, or it couldn't be applied when it was due\. It hasn't been applied\.$/, is("superseded")],
  [/^Rejected$/, is("rejected")],
  [/^bob rejected this change on .+\. It was not applied\.$/, is("rejected")],
  [/^(\d) of (\d) approvals? so far([.:])$/, ({ change }, count, needed, end) =>
    Number(count) === change.approvals.length && Number(needed) === change.quorum.required_people && (end === ":") === (change.approvals.length > 0)],
  [/^(alice \(You\)|bob|carol), (\d.+ UTC)$/, ({ change }, name, time) =>
    change.approvals.some((approval) => approval.person_id === by(name!) && when(approval.signed_at) === time)],
  [/^(cred-(?:alice|bob|carol))$/, ({ change }, id) => change.approvals.some((approval) => approval.credential_id === id)],
  [/^Only admins can approve or reject\. The gate checks when you sign\. To approve, it must be the key you signed in with\.$/, open],
  [/^(?:Not your key\?|Sign out and sign in with a different key)$/, open],
  [/^Approve$/, open],
  // The rules in full.
  [/^Loading the full change…(?: Approve stays off until all of it has loaded\.)?$/, ({ full }) => full === "loading"],
  [/^The full change didn't load\. Approve stays off until all of it has loaded\.$/, (known) => open(known) && known.full === "failed"],
  [/^(?:problem internal|network request failed: failed to fetch)$/, ({ full, invite }) => full === "failed" || invite === "failed"],
  [/^Retry$/, (known) => open(known) && known.full !== "loaded"],
  [/^Full (?:old|new|base|proposed) policy.*$/, ({ full }) => full === "loaded"],
  [/^(?:Old|New) value \(full\)$/, ({ full }) => full === "loaded"],
  [/^Also in this change$/, ({ full }) => full === "loaded"],
  // The gate's own list. No line may give a number of all changes: the two lists overlap.
  [/^May loosen the gate\. View today's rules$/, ({ change }) => change.effect.kind === "loosening"],
  [/^May loosen the gate$/, (known) => records(known).some(({ effect }) => effect === "loosening")],
  [/^The gate's own list is empty\.$/, (known) => records(known).length === 0],
  [/^The gate's own list is cut short\. It shows (\d+) of its (\d+) changes \(omitted: 1 loosening, 0 tightening, 1 neutral\)\.$/, (known, shown, total) =>
    records(known).length === Number(shown) && known.change.policy_diff!.total_changes === Number(total) && shown !== total],
  [/^Some changes did not fit in the summary; the full old and new policies are shown below\.$/, (known) =>
    known.full === "loaded" && known.change.policy_diff!.total_changes > records(known).length],
  [/^Value shortened; see full text below\.$/, (known) => known.full === "loaded" && records(known).some(({ truncated }) => truncated)],
  [/^Value shortened\.$/, (known) => records(known).some(({ truncated }) => truncated)],
  // Who is on a changed list, and where the ids are that a key signs.
  [/^People in this change$/, (known) => listed(known) !== undefined],
  [/^(alice \(You\)|bob), (stays on|added to) the release list (per_[ab]{32})$/, (known, name, what, id) =>
    id === by(name!) && listed(known)!.after.includes(id) && listed(known)!.before.includes(id) === (what === "stays on")],
  [/^Names come from the People list .* The ids beside them are\.$/, (known) => listed(known) !== undefined],
  [/^Names come from the People list .* under Technical details\.$/, (known) => named(known).every((id) => known.details.includes(id))],
  // What an applied change gives.
  // Whether the link was made or used isn't told, so these say when the gate makes one (CreateEnrollInvite).
  [/^This change covers no invite link\. Another link needs a new approval\. An admin can suggest one on People: New invite link is there for somebody with no open link and no usable or waiting key\.$/, (known) =>
    is("applied")(known) && isKind(known, "person.add") && !known.gate.givesLink],
  [/^This change covers one invite link for their first key\. The gate makes it only once, only for an admin, and only if they never had a key\. It makes none if the rules now ask for a second approval\. The link works once and runs out 15 minutes after it is made\.$/, (known) =>
    givesLink(known) && firstKey(known.change)],
  [/^This change is for one new key\. The gate makes one invite link for it, only once, only for an admin or the person it is for, and only if no key was added with it yet\. The link works once and runs out 15 minutes after it is made\.$/, (known) =>
    givesLink(known) && isKind(known, "key.enroll")],
  [/^The invite is shown once and is never stored or logged\. Another link needs a new approval\. An admin can suggest one on People: New invite link is there for somebody with no open link and no usable or waiting key\.$/, givesLink],
  [/^My keys can use this change too, without a link, unless it was already used or the key you signed in with is still waiting\.$/, (known) => givesLink(known) && forReader(known)],
  [/^Enrollment invite$/, givesLink],
  [/^Create enrollment invite$/, (known) => givesLink(known) && known.invite !== "busy" && known.invite !== "shown"],
  [/^(?:Creating invite…|Enrollment invite creation is in progress\. .*)$/, ({ invite }) => invite === "busy"],
  [/^No invite link was made: the gate refused your account\. problem forbidden$/, ({ invite }) => invite === "refused"],
  [/^No invite link was made: the gate said that this change can't give one\. problem invalid_state$/, ({ invite }) => invite === "409"],
  [/^(?:This invite URL is shown once and is not stored or logged\. .* it expires at 2030-01-01T00:00:00Z \(15 minutes after creation\) and cannot be shown again\.|One-time enrollment invite URL|Invite ID|inv_1|Expires \(UTC\)|2030-01-01T00:00:00Z|the invited person|Dismiss)$/, ({ invite }) => invite === "shown"],
  // What an added person gets, and whose account a new key is for.
  [/^This change covers one invite link for their first key\. It doesn't let them release pull requests\.$/, ({ change }) => firstKey(change)],
  [/^This change covers no invite link: a link needs its own approval\. It doesn't let them release pull requests\.$/, (known) => isKind(known, "person.add") && !firstKey(known.change)],
  [/^Let bob add a key\??$/, (known) => isKind(known, "key.enroll") && !forReader(known)],
  [/^Add a key to your account\??$/, forReader],
  // Whose key it is, and whether it is their last one.
  [/^Remove a key\??$/, ({ keys }) => typeof keys.other !== "boolean"],
  [/^Removing a key is for good\.$/, ({ keys }) => typeof keys.other !== "boolean"],
  [/^Remove a key of bob\??$/, (known) => typeof known.keys.other === "boolean" && !lastKey(known)],
  [/^Remove bob's last key\??$/, lastKey],
  [/^Hardware or device key, added 2026-12-20 12:00 UTC\. Removing it is for good\.$/, ({ keys }) => typeof keys.other === "boolean"],
  [/^Whose key this is comes from the key list .* You'll find it under Technical details\.$/, ({ keys, details }) =>
    typeof keys.other === "boolean" && details.includes(ACTIONS["key.revoke"].credential_id)],
  [/^Checking whether this is somebody's last usable key…$/, (known) => pending(known) && known.keys.other === "loading"],
  [/^This page can't tell whether this is somebody's last usable key\. Use Refresh to check again\.$/, (known) => pending(known) && known.keys.other === "failed"],
  [/^This is bob's last usable key\. .*$/, (known) => lastKey(known) && known.keys.rules],
  [/^This is bob's only active key\. .*$/, (known) => lastKey(known) && !known.keys.rules],
  [/^This page doesn't have the release rules, so it can't tell whether bob's other keys .*$/, (known) =>
    pending(known) && known.keys.other === true && !known.keys.rules],
  // The key confirmation.
  [/^If the gate accepts your approval, it is recorded as alice\.$/, open],
  [/^It must be the key you signed in with\. .*$/, open],
  [/^Approve with your key$/, open],
  [/^Waiting for your key…$/, ({ attempt }) => attempt === "prompt"],
  [/^Sending your signature…$/, ({ attempt }) => attempt === "sent"],
  [/^Checking the latest state…$/, ({ read }) => read !== "ok"],
  // The last try, and the last read.
  [/^Nothing was signed\. .*$/, (known) => (rejecting(known) ? live(known) : !mine(known)) && (known.attempt === "cancelled" || known.attempt === "key error")],
  [/^.*Your account or key is not allowed to approve this proposal\. .*$/, (known) => !mine(known) && known.attempt === "refused"],
  [/^We couldn't confirm that your signature arrived\.(.*)$/, ({ attempt, read }, end) => attempt === "lost" && endIsTrue(end!, read)],
  [/^This approval was already submitted \(replay refused\)\. problem conflict(.*)$/, ({ attempt, read }, end) => attempt === "conflict" && endIsTrue(end!, read)],
  [/^This proposal changed or is no longer open\. problem invalid_state(.*)$/, ({ attempt, read }, end) => attempt === "invalid_state" && endIsTrue(end!, read)],
  [/^Couldn't refresh\. This may be out of date\. Use Refresh\.$/, ({ read }) => read !== "ok"],
  [/^Couldn't check for changes\. The gate checks again when you sign\.$/, ({ read }) => read !== "ok"],
  // Rejecting it (#379). Who may: loadRejectable and rejectKeys in internal/api/reject.go.
  [/^Reject$/, (known) => live(known) && known.reader !== "member"],
  [/^Starting…$/, rejectEnded("starting")],
  [/^Only admins can reject\. The gate checks that first\.$/, (known) => live(known) && !open(known)],
  [/^This removes your own key, and nobody can reject the removal of their own key\.$/, (known) => live(known) && known.reader !== "member"],
  [/^This change leaves you off the admin list, and nobody can reject a change that takes them off it\.$/, (known) =>
    live(known) && known.reader !== "member" && known.full === "loaded"],
  [/^alice rejected this change on .+\. It was not applied\.$/, ({ change }) => change.rejection?.person_id === PERSON_ID],
  // The dialog, which stops once the change is closed.
  [/^Your key rejects this change\. It doesn't approve it\.$/, rejecting],
  [/^One admin's reject is enough\. After it, the change can't be approved or applied\.$/, (known) => rejecting(known) && live(known)],
  [/^Rejecting changes no rules, people or keys\.$/, (known) => rejecting(known) && live(known)],
  [/^Rejecting doesn't stop anyone from suggesting it again\.$/, (known) => rejecting(known) && live(known)],
  [/^If the gate accepts your signature, it is recorded as alice\.$/, (known) => rejecting(known) && live(known)],
  [/^Reject with your key$/, (known) => rejecting(known) && live(known)],
  // The last try to reject it.
  [/^The gate didn't let you reject this change\. Only admins can, with a key that the rules accept\.$/, rejectEnded("not let")],
  [/^This change removes your own key or your place on the admin list, and nobody can reject that for themselves\.$/, (known) =>
    rejectEnded("own removal")(known) && known.gate.takes !== "nothing"],
  [/^Every key you could reject with was still waiting before it could be used\. My keys shows until when\.$/, rejectEnded("key waiting")],
  [/^The change was no longer open\.(.*)$/, ({ attempt, read }, end) => attempt === "was closed" && endIsTrue(end!, read)],
  [/^The gate gave no usable answer, so nothing was signed\. Try again\.$/, rejectEnded("no answer")],
  [/^The gate's answer isn't for what you asked, so nothing was signed\.$/, rejectEnded("wrong answer")],
  [/^This took longer than 5 minutes\. Start again\.$/, rejectEnded("too late")],
  [/^The gate had no open reject of this change from this sign-in\. It may have run out, been used or replaced, or the gate may have restarted\. Start again\.(.*)$/, (known, end) =>
    rejectEnded("restarted")(known) && endIsTrue(end!, known.read)],
  [/^The gate refused your signature\. Start again\.(.*)$/, (known, end) => rejectEnded("refused")(known) && endIsTrue(end!, known.read)],
  // The reader's own key.
  [/^Remove (?:one of your keys|your last key)\??$/, (known) => typeof known.keys.other === "boolean" && known.gate.takes === "key"],
  [/^This is your last usable key\. .*$/, (known) => lastKey(known) && known.keys.rules],
  [/^This is your only active key\. .*$/, (known) => lastKey(known) && !known.keys.rules],
  [/^This page doesn't have the release rules, so it can't tell whether your other keys .*$/, (known) =>
    pending(known) && known.keys.other === true && !known.keys.rules],
];

/** What a failure line says about the read after it; null while another one runs. */
function endIsTrue(end: string, read: Known["read"]): boolean {
  if (end.includes("The latest state is shown.")) {
    return read !== "failed";
  }
  return end.includes("We couldn't load the latest state.") ? read !== "ok" : true;
}

/** Words that no answer can make false, each with why no answer can. */
export const FIXED: Array<[words: RegExp, why: string]> = [
  [/^(?:Connecting to live updates…|Live updates are (?:on\.|off\. Use Refresh\.))$/, "It is the status of the page's own live feed, not a fact about the change."],
  [/^Live updates are off, so this page may not notice a change\. The gate checks again when you sign\.$/, "It is advice about the page's own live feed."],
  [/^(?:Rule change|Key removal|New key|New person)\. Suggested 2026-12-26 23:00 UTC$/, "It is the change's own kind and creation time, which the proposal carries."],
  [/^(?:Refresh|Cancel|Close|Copy|Technical details|Exactly what your key signs|What (?:a key|you are|your key) sign.*|Exact signed action \(JSON\)|Digest|Proposal|Field|Value|Person|Credential ID|Signed at|Seq|(?:Created|Applies at|Expires at) \(UTC\))$/, "They are headings, buttons and field names of fixed tables."],
  [/^Signing uses a fresh WebAuthn assertion over the digest above with user verification required\.$/, "It describes how a signature is made, not a fact about the gate."],
  [/^(?:Change the rules\??|This change is a new copy of the rules\.|This may loosen the gate\.|What changes|Full text|Before.*|After.*)$/, "They are headings and labels of the change's own tables."],
  [/^This change is for one new key\.$/, "It names the change's kind, which its action carries."],
  [/^Add dave as a member\??$/, "It is the title of the change's action, which never changes."],
  [/^(?:\d{4}|per_[abc]{32}|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$/, "They are values that the signed change itself carries."],
];

function linesOf(value: unknown): string[] {
  return JSON.stringify(value, null, 2).split("\n").map((line) => line.trim());
}

/** Lines of the signed change, and those that only the full rules can give. */
export function valuesOf({ change, rules: { full } }: ChangeModel): { signed: Set<string>; full: Set<string> } {
  const stamp = (seconds: number) => `${seconds} (${new Date(seconds * 1000).toISOString().replace(".000Z", "Z")})`;
  return {
    signed: new Set([
      ...linesOf(change.action),
      ...Object.entries(change.action).flatMap(([field, value]) => [field, typeof value === "object" ? JSON.stringify(value) : String(value)]),
      stamp(change.action.applies_at), stamp(change.action.expires), change.display, change.digest, change.proposal_id,
      ...(change.policy_diff?.changes ?? []).flatMap(({ summary, path }) => [summary, path]),
      // What a reject of it signs.
      ...Object.entries(rejectOf(change).action).flatMap(([field, value]) => [field, String(value)]),
      stamp(rejectOf(change).action.expires), rejectOf(change).display, REJECT_CHALLENGE,
    ]),
    full: new Set([
      ...linesOf(full.base), ...linesOf(full.proposed), "Look for mistakes.", "Pass everything.",
      "models.main.price.input_micros_per_mtok", "checks.first-check.llm.prompt", "governance.admins",
    ]),
  };
}

/**
 * The first line that isn't true for what the page has been told, or null. A line that
 * no row knows is a problem too: say in SENTENCES when a new one is true.
 */
export function falseLine(lines: readonly string[], known: Known, values: ReturnType<typeof valuesOf>, met: Set<string>): string | null {
  for (const line of lines) {
    // "Rejected. bob rejected this change…": why the confirmation has stopped.
    // The dialog's title has the change's own in it.
    const asked = /^Reject “(.+)”\?$/.exec(line);
    const stopped = asked ?? /^(You approved this|Approved, not in effect yet|Applied|This ran out|Out of date|Rejected)\. (.+)$/.exec(line);
    for (const part of stopped ? stopped.slice(1) : [line]) {
      const reader = readerProblem(part, known.gate.standing, "change");
      if (reader) {
        return reader;
      }
      if (CLAIMS.some(([claim, isTrue]) => claim.test(part) && !isTrue(known))) {
        return `"${part}" isn't so on the gate: the link is ${known.gate.link}, the reader a ${known.gate.standing}`;
      }
      const row = SENTENCES.find(([words]) => words.test(part));
      if (row) {
        met.add(String(row[0]));
        if (!row[1](known, ...row[0].exec(part)!.slice(1))) {
          return `"${part}" isn't true`;
        }
      } else if (values.full.has(part) && !values.signed.has(part) ? known.full !== "loaded" : !values.signed.has(part) && !FIXED.some(([words]) => words.test(part))) {
        return `"${part}" has no row, or the full rules haven't loaded`;
      }
    }
  }
  return null;
}
