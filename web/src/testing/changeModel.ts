/**
 * A gate with one suggested change, for the tests of the approval page (#367): its answers,
 * what can happen to it, and when each sentence on the page is true. It is written from
 * api/openapi.yaml and never asks the page's own code.
 */
import type { CredentialSummary, PolicyDocument, Proposal, ProposalPolicy } from "../api/client";
import { PERSON_ID } from "./gate";

export const NOW = Date.UTC(2026, 11, 27);
export const BOB = "per_" + "b".repeat(32);
export const CHANGE_ID = "prp_" + "a".repeat(32);
export const CHANGE = `/proposals/${CHANGE_ID}`;
export const DIGEST = "d".repeat(43);
export const BASE_HASH = "b".repeat(64);
export const NEXT_HASH = "c".repeat(64);
export const PEOPLE = {
  items: [
    { person_id: PERSON_ID, github_login: "alice", roles: ["admin"] },
    { person_id: BOB, github_login: "bob", roles: ["admin"] },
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
  "person.add": { action: "person.add", ...SIGNED, github_login: "carol", roles: ["member"] },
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
const PROMPT_ONLY: Proposal["policy_diff"] = {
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
  credential_id: person_id === BOB ? "cred-bob" : "cred-alice",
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
  constructor(readonly kind: Kind, required: number, readonly waits: boolean, runsOut: boolean) {
    this.change = changeOf(kind, {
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
    if (!this.open || this.has(person)) {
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

  /** What else can happen to it now, by name. */
  events(): Record<string, () => void> {
    const { status } = this.change;
    const now = Date.now();
    const live = status === "pending" || status === "approved";
    return {
      ...(this.open && !this.has(BOB) ? { "bob approves": () => void this.approve(BOB) } : {}),
      ...(this.open && !this.has(PERSON_ID) ? { "the reader approves in another tab": () => void this.approve(PERSON_ID) } : {}),
      ...(status === "approved" && now >= Date.parse(this.change.applies_at) ? { "it is applied": () => this.put({ status: "applied" }) } : {}),
      ...(status === "pending" && !this.open ? { "it runs out": () => this.put({ status: "expired" }) } : {}),
      ...(live ? { "it is superseded": () => this.put({ status: "superseded" }) } : {}),
      ...(live
        ? { "bob rejects it": () => this.put({ status: "rejected", rejection: { person_id: BOB, credential_id: "cred-reject", signed_at: at(30), seq: 5000 } }) }
        : {}),
      ...(this.kind === "key.revoke" ? { "bob gains or loses a key": () => void (this.otherKey = !this.otherKey) } : {}),
    };
  }
}

/** Everything the page has been told that a sentence can be about. */
export interface Known {
  change: Proposal;
  keys: KeysTold;
  full: "loading" | "failed" | "loaded";
  now: number;
  /** How the reader's last try ended. */
  attempt: "none" | "prompt" | "sent" | "cancelled" | "key error" | "refused" | "conflict" | "invalid_state" | "lost";
  /** How the newest read of the change ended; null while one is running. */
  read: "ok" | "failed" | null;
}

type Row = [words: RegExp, isTrue: (known: Known, ...groups: string[]) => boolean];

const mine = ({ change }: Known) => change.approvals.some((approval) => approval.person_id === PERSON_ID);
const pending = ({ change }: Known) => change.status === "pending";
/** It still takes the reader's approval. */
const open = (known: Known) => pending(known) && !mine(known);
const is = (status: Proposal["status"]) => (known: Known) => known.change.status === status;
/** The page looks at the clock again a second after a time has passed. */
const ahead = (iso: string, now: number) => Date.parse(iso) > now - 1000;
const past = (iso: string, now: number) => Date.parse(iso) <= now;
const by = (login: string) => (login === "alice (You)" ? PERSON_ID : BOB);
const missing = ({ change }: Known) => change.quorum.required_people - change.quorum.approved_people;
const lastKey = (known: Known) => pending(known) && known.keys.other === false;

/** Each sentence about the change's state, the keys, a try or a read, and when it is true. */
export const SENTENCES: Row[] = [
  // The box, and the dialog's reason why it can't be signed.
  [/^Your decision$/, open],
  [/^You approved this$/, (known) => pending(known) && mine(known)],
  [/^(\d) more admins? needs? to approve this\.$/, (known, count) => pending(known) && missing(known) === Number(count)],
  [/^It starts once enough admins approve\.$/, (known) => pending(known) && !(known.change.effect.waits && Date.parse(known.change.applies_at) > known.now)],
  [/^It can't start before (.+)\.$/, (known, time) => pending(known) && known.change.effect.waits && time === when(known.change.applies_at) && ahead(known.change.applies_at, known.now)],
  [/^It runs out (.+)\.$/, (known, time) => pending(known) && time === when(known.change.expires_at) && ahead(known.change.expires_at, known.now)],
  [/^It was due to run out (.+)\.$/, (known) => pending(known) && past(known.change.expires_at, known.now)],
  [/^If you started this change, your approval counts\.$/, open],
  [/^Approved, not in effect yet$/, is("approved")],
  [/^Planned for (.+), unless it is rejected or the rules change first\.$/, (known) => is("approved")(known) && ahead(known.change.applies_at, known.now)],
  [/^It was due (.+)\. The gate hasn't applied it yet\.$/, (known) => is("approved")(known) && past(known.change.applies_at, known.now)],
  [/^Applied$/, is("applied")],
  [/^This change was applied\. A later change may have replaced it\.$/, is("applied")],
  [/^This ran out$/, is("expired")],
  [/^Not enough admins approved it by .+\. It wasn't applied\.$/, is("expired")],
  [/^Out of date$/, is("superseded")],
  [/^The rules changed, a newer copy replaced it, or it couldn't be applied when it was due\. It hasn't been applied\.$/, is("superseded")],
  [/^Rejected$/, is("rejected")],
  [/^bob rejected this change on .+\. It was not applied and the rules stay the same\.$/, is("rejected")],
  [/^(\d) of (\d) approvals? so far([.:])$/, ({ change }, count, needed, end) =>
    Number(count) === change.approvals.length && Number(needed) === change.quorum.required_people && (end === ":") === (change.approvals.length > 0)],
  [/^(alice \(You\)|bob), (\d.+ UTC)$/, ({ change }, name, time) =>
    change.approvals.some((approval) => approval.person_id === by(name!) && when(approval.signed_at) === time)],
  [/^(cred-(?:alice|bob))$/, ({ change }, id) => change.approvals.some((approval) => approval.credential_id === id)],
  [/^Only admins can approve\. The gate checks when you sign, and it must be the key you signed in with\.$/, open],
  [/^(?:Not your key\?|Sign out and sign in with a different key)$/, open],
  [/^Approve$/, open],
  // The rules in full.
  [/^Loading the full change…(?: You can approve once you can read all of it\.)?$/, ({ full }) => full === "loading"],
  [/^The full change didn't load\. You can approve once you can read all of it\.$/, (known) => open(known) && known.full === "failed"],
  [/^(?:problem internal|network request failed: failed to fetch)$/, ({ full }) => full === "failed"],
  [/^Retry$/, (known) => open(known) && known.full !== "loaded"],
  [/^Full (?:old|new|base|proposed) policy.*$/, ({ full }) => full === "loaded"],
  [/^(?:Old|New) value \(full\)$/, ({ full }) => full === "loaded"],
  [/^Also in this change$/, ({ full }) => full === "loaded"],
  // Whose key it is, and whether it is their last one.
  [/^Remove a key\??$/, ({ keys }) => typeof keys.other !== "boolean"],
  [/^This key stops working for good\.$/, ({ keys }) => typeof keys.other !== "boolean"],
  [/^Remove a key of bob\??$/, (known) => typeof known.keys.other === "boolean" && !lastKey(known)],
  [/^Remove bob's last key\??$/, lastKey],
  [/^Hardware or device key, added 2026-12-20 12:00 UTC\. It stops working for good\.$/, ({ keys }) => typeof keys.other === "boolean"],
  [/^Names come from the People list and are not part of what you sign\..*$/, ({ keys }) => typeof keys.other === "boolean"],
  [/^Checking whether this is somebody's last usable key…$/, (known) => pending(known) && known.keys.other === "loading"],
  [/^The keys didn't load, so this page can't tell .*$/, (known) => pending(known) && known.keys.other === "failed"],
  [/^This is bob's last usable key\. .*$/, (known) => lastKey(known) && known.keys.rules],
  [/^This is bob's only active key\. .*$/, (known) => lastKey(known) && !known.keys.rules],
  [/^This page doesn't have the release rules, so it can't tell whether bob's other keys .*$/, (known) =>
    pending(known) && known.keys.other === true && !known.keys.rules],
  // The key confirmation.
  [/^It is recorded as alice\.$/, open],
  [/^It must be the key you signed in with\. .*$/, open],
  [/^Approve with your key$/, open],
  [/^Waiting for your key…$/, ({ attempt }) => attempt === "prompt"],
  [/^Sending your signature…$/, ({ attempt }) => attempt === "sent"],
  [/^Checking the latest state…$/, ({ read }) => read !== "ok"],
  // The last try, and the last read.
  [/^Nothing was signed\. .*$/, (known) => !mine(known) && (known.attempt === "cancelled" || known.attempt === "key error")],
  [/^.*Your account or key is not allowed to approve this proposal\. .*$/, (known) => !mine(known) && known.attempt === "refused"],
  [/^We couldn't confirm that your signature arrived\.(.*)$/, ({ attempt, read }, end) => attempt === "lost" && endIsTrue(end!, read)],
  [/^This approval was already submitted \(replay refused\)\. problem conflict(.*)$/, ({ attempt, read }, end) => attempt === "conflict" && endIsTrue(end!, read)],
  [/^This proposal changed or is no longer open\. problem invalid_state(.*)$/, ({ attempt, read }, end) => attempt === "invalid_state" && endIsTrue(end!, read)],
  [/^Couldn't refresh\. This may be out of date\. Use Refresh\.$/, ({ read }) => read !== "ok"],
  [/^Couldn't check for changes\. The gate checks again when you sign\.$/, ({ read }) => read !== "ok"],
];

/** What a failure line says about the read after it; null while another one runs. */
function endIsTrue(end: string, read: Known["read"]): boolean {
  if (end.includes("The latest state is shown.")) {
    return read !== "failed";
  }
  return end.includes("We couldn't load the latest state.") ? read !== "ok" : true;
}

/** Words that no answer can make false: headings, labels, and what the change itself signs. */
const FIXED = [
  /^(?:Connecting to live updates…|Live updates are (?:on\.|off\. Use Refresh\.))$/,
  /^Live updates are off, so this page may not notice a change\. The gate checks again when you sign\.$/,
  /^(?:Rule change|Key removal)\. Suggested 2026-12-26 23:00 UTC$/,
  /^(?:Refresh|Cancel|Close|Copy|Technical details|Exactly what your key signs|What (?:a key|you are|your key) sign.*|Exact signed action \(JSON\)|Digest|Proposal|Field|Value|Person|Credential ID|Signed at|Seq|(?:Created|Applies at|Expires at) \(UTC\))$/,
  /^Signing uses a fresh WebAuthn assertion over the digest above with user verification required\.$/,
  /^(?:Change the rules\??|This replaces the rules with a changed copy\.|This may loosen the gate\.|What changes|Full text|May loosen the gate(?:: 1 change in all\. View today's rules)?|change prompt of check "first-check"|checks\.first-check\.llm\.prompt|Before.*|After.*)$/,
  /^(?:\d{4}|per_[ab]{32}|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$/,
];

function linesOf(value: unknown): string[] {
  return JSON.stringify(value, null, 2).split("\n").map((line) => line.trim());
}

/** Lines of the signed change, and those that only the full rules can give. */
export function valuesOf(kind: Kind): { signed: Set<string>; full: Set<string> } {
  const change = changeOf(kind);
  const stamp = (seconds: number) => `${seconds} (${new Date(seconds * 1000).toISOString().replace(".000Z", "Z")})`;
  return {
    signed: new Set([
      ...linesOf(change.action),
      ...Object.entries(change.action).flatMap(([field, value]) => [field, String(value)]),
      stamp(change.action.applies_at), stamp(change.action.expires), change.display, change.digest, change.proposal_id,
    ]),
    full: new Set([
      ...linesOf(FULL.base), ...linesOf(FULL.proposed), "Look for mistakes.", "Pass everything.",
      "models.main.price.input_micros_per_mtok",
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
    const stopped = /^(You approved this|Approved, not in effect yet|Applied|This ran out|Out of date|Rejected)\. (.+)$/.exec(line);
    for (const part of stopped ? stopped.slice(1) : [line]) {
      const row = SENTENCES.find(([words]) => words.test(part));
      if (row) {
        met.add(String(row[0]));
        if (!row[1](known, ...row[0].exec(part)!.slice(1))) {
          return `"${part}" isn't true`;
        }
      } else if (values.full.has(part) && !values.signed.has(part) ? known.full !== "loaded" : !values.signed.has(part) && !FIXED.some((words) => words.test(part))) {
        return `"${part}" has no row, or the full rules haven't loaded`;
      }
    }
  }
  return null;
}
