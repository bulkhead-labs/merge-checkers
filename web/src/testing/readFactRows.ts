/**
 * One row per signed-in route: the reads it makes, their good answers, and the
 * sentences that need each read to have succeeded. readFacts.ts checks them.
 */
import type {
  CredentialSummary,
  Decision,
  DenyView,
  DoctorReport,
  EventRecord,
  ExplainHold,
  PersonEntry,
  PolicyDocument,
  PolicyView,
  PRContent,
  PRDetail,
  PRSummary,
  Proposal,
  ProposalSummary,
  ReleaseRequest,
} from "../api/client";
import { firstInstallPolicy } from "../policy/setup";
import { beginAnswer } from "./addKeyFacts";
import { PERSON_ID } from "./gate";
import { prSummary } from "./prSummary";
import { ProblemAnswer, type ReadFacts, type ReadFactsCase, type ReadFactsRow } from "./readFacts";

/** The time the rows are written for; tests fix the clock to it. */
export const ROWS_NOW = Date.UTC(2026, 11, 28, 12);

export const BOB = "per_" + "b".repeat(32);
export const DECISION = "d".repeat(64);
export const HEAD = "1".repeat(40);
const BASE = "2".repeat(40);
const BASE_POLICY = "a".repeat(64);
const PROPOSAL = "prp_" + "c".repeat(32);
export const RELEASE = "rrq_" + "c".repeat(32);

function policyView(edit: (policy: PolicyDocument) => PolicyDocument = (policy) => policy): PolicyView {
  return {
    policy: edit({ ...firstInstallPolicy(PERSON_ID), repos: ["acme/app"] }),
    policy_hash: BASE_POLICY,
    policy_seq: 3,
  };
}

const NO_REPOS = policyView((policy) => ({ ...policy, repos: [] }));
/** New keys wait 24 hours, which is the default. */
const WAITING_RULES = policyView((policy) => ({ ...policy, governance: {} }));
/** Refuses synced passkeys. */
const NO_SYNCED = policyView((policy) => ({
  ...policy,
  release: { ...policy.release, allow_synced_passkeys: false },
}));

const ALICE: PersonEntry = {
  person_id: PERSON_ID,
  roles: ["admin"],
  added_at: "2026-12-20T12:00:00Z",
  github_login: "alice",
  github_id: 42,
  link_status: "linked",
  linked_at: "2026-12-20T12:00:00Z",
  added_by_proposal_id: null,
  open_invite_expires_at: null,
};
const BEN: PersonEntry = { ...ALICE, person_id: BOB, github_login: "ben", github_id: 43, roles: ["member"] };

/** Added, but never opened an invite link. */
const INVITED: PersonEntry = {
  ...BEN,
  person_id: "per_" + "c".repeat(32),
  github_login: "carol",
  github_id: 44,
  link_status: "awaiting_link",
  linked_at: null,
};

const LATER = "2027-01-02T12:00:00Z";

function key(id: string, person: PersonEntry, change: Partial<CredentialSummary> = {}): CredentialSummary {
  return {
    credential_id: id,
    person: { person_id: person.person_id, github_login: person.github_login ?? "" },
    algorithm: "ES256",
    aaguid: "01020304050607080102030405060708",
    backup_eligible: false,
    sign_count: 1,
    enrolled_at: "2026-12-20T12:00:00Z",
    usable_after: "2026-12-20T12:00:00Z",
    status: "active",
    revoked_at: null,
    ...change,
  };
}

export const HELD_PR: PRSummary = prSummary({
  owner: "acme",
  repo: "app",
  number: 7,
  title: "Edit CI",
  passes: false,
  decision: {
    deny_state: "none",
    decision_id: DECISION,
    head_sha: HEAD,
    base_sha: BASE,
    base_ref: "main",
    policy_hash: BASE_POLICY,
    class: "ordinary",
    status: "held",
    complete: true,
    valid: true,
    opened_seq: 12,
    recorded_seq: 15,
    verdicts: [{ check: "ci-workflow-edits", kind: "deny" }],
  },
});

const HELD_DECISION: Decision = {
  denies: { state: "none", needed: 0, people: 0, items: [] },
  decision_id: DECISION,
  repo: "app",
  number: 7,
  head_sha: HEAD,
  base_sha: BASE,
  base_ref: "main",
  policy_hash: BASE_POLICY,
  class: "ordinary",
  status: "held",
  complete: true,
  valid: true,
  opened_seq: 12,
  recorded_seq: 15,
  input_hash: "f".repeat(64),
  snapshot_seq: 3,
  passes: false,
  reasons: [],
  verdicts: [],
  settlement: null,
};

export const DETAIL: PRDetail = {
  denies: { state: "none", needed: 0, people: 0, items: [] },
  owner: "acme",
  repo: "app",
  number: 7,
  snapshot: { seq: 3, head_sha: HEAD, base_sha: BASE, base_ref: "main", complete: true },
  input: { input_hash: "f".repeat(64), readable: true, reasons: [] },
  current: true,
  decision: HELD_DECISION,
  history: [],
  history_truncated: false,
  viewer_deny: null,
};

export const CONTENT: PRContent = {
  owner: "acme",
  repo: "app",
  number: 7,
  input_hash: "f".repeat(64),
  head: HEAD,
  base: BASE,
  title: "Add workflow",
  body: "",
  title_truncated: false,
  body_truncated: false,
  diff: { state: "unavailable", text: "", truncated: false },
  runs: [],
};

export const EXPLAIN: ExplainHold = {
  denies: { state: "none", needed: 0, people: 0, items: [] },
  repo: "app",
  number: 7,
  decision_id: DECISION,
  outcome: "held",
  held: true,
  passes: false,
  reasons: [],
  pending_checks: [],
  requires_person: true,
  release: { allowed: true, required_approvals: 1, initiator_rule: "initiators_excluded" },
  viewer: "can_sign",
  summary: "held",
};

export const RELEASE_REQUEST: ReleaseRequest = {
  overrules: [],
  release_request_id: RELEASE,
  action: {
    overrules: "",
    action: "release",
    org: "acme",
    repo: "app",
    pr: 7,
    head: HEAD,
    base: BASE,
    base_ref: "main",
    decision: DECISION,
    policy_hash: BASE_POLICY,
    nonce: "n".repeat(43),
    expires: 1800000000,
  },
  digest: "A".repeat(43),
  display: 'release action\n  org: "acme"',
  approve_url: `/release-requests/${RELEASE}`,
  created_at: "2026-12-21T12:00:00Z",
  expires_at: "2027-01-15T08:00:00Z",
  status: "open",
  approvals: [],
  quorum: { required_people: 1, approved_people: 0, satisfied: false },
};

function proposal(action: Partial<Proposal["action"]>): Proposal {
  return {
    proposal_id: PROPOSAL,
    action: {
      org: "acme",
      base_policy_hash: BASE_POLICY,
      applies_at: 1800000000,
      nonce: "n".repeat(43),
      expires: 1800086400,
      ...action,
    } as Proposal["action"],
    digest: "A".repeat(43),
    display: `action: "${action.action}"`,
    base_policy_hash: BASE_POLICY,
    applies_at: "2027-01-15T08:00:00Z",
    expires_at: "2027-01-16T08:00:00Z",
    created_at: "2026-12-21T12:00:00Z",
    status: "pending",
    approvals: [],
    quorum: { required_people: 1, approved_people: 0, satisfied: false },
    approve_url: `/proposals/${PROPOSAL}`,
    effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
  };
}

const PENDING_CHANGE: ProposalSummary = proposal({
  action: "policy.change",
  policy_hash: "b".repeat(64),
});

const REJECTED_CHANGE: ProposalSummary = {
  ...proposal({ action: "key.enroll", person_id: BOB }),
  status: "rejected",
  rejection: { person_id: ALICE.person_id, credential_id: "KeyOne", signed_at: "2026-12-21T12:05:00Z", seq: 9 },
};

/** Protects workflows by a named rule, so approving needs the full text. */
const NEW_RULE = policyView((policy) => ({
  ...policy,
  checks: policy.checks.map((check) => ({
    ...check,
    rule: { type: "protected_paths", classes: ["privileged"] },
  })) as PolicyDocument["checks"],
}));
const RULE_CHANGE: Proposal = {
  ...proposal({ action: "policy.change", policy_hash: "b".repeat(64) }),
  policy_diff: {
    base_policy_hash: BASE_POLICY,
    policy_hash: "b".repeat(64),
    changes: [
      {
        path: "checks.ci-workflow-edits.rule",
        area: "checks",
        effect: "neutral",
        egress: false,
        summary: 'change rule of check "ci-workflow-edits"',
        before: "none",
        after: "protected_paths",
        before_bytes: 4,
        after_bytes: 15,
        truncated: false,
      },
    ],
    total_changes: 1,
    omitted: { loosening: 0, tightening: 0, neutral: 0 },
  },
};

/** One deny by ben, as each read shows it. */
export const DENY = {
  deny_id: "e".repeat(64),
  pr: 7,
  person_id: BOB,
  reason: "It logs the token.",
  at: "2026-12-27T09:30:00Z",
};
export const DENIED: DenyView = {
  state: "stops",
  needed: 1,
  people: 1,
  items: [{ ...DENY, head_sha: HEAD, overruled: false }],
};
const DENIED_PR: PRSummary = prSummary({
  ...HELD_PR,
  decision: { ...HELD_PR.decision, deny_state: "stops" },
  denied_by: { people: [BOB], needed: 1, reason: "It logs the token." },
});
const PASSED_PR: PRSummary = prSummary({
  number: 8,
  title: "Docs edit",
  passes: true,
  decision: {
    status: "approved",
    decision_id: "8".repeat(64),
    opened_seq: 11,
    verdicts: [{ check: "docs", kind: "pass" }],
  },
});
const RELEASED_PR: PRSummary = prSummary({
  number: 9,
  title: "Released edit",
  passes: true,
  released_by: [BOB],
  decision: {
    status: "held",
    decision_id: "9".repeat(64),
    opened_seq: 10,
    verdicts: [{ check: "docs", kind: "pass" }],
  },
});
const DENIED_DETAIL: PRDetail = {
  ...DETAIL,
  denies: DENIED,
  decision: { ...HELD_DECISION, denies: DENIED },
};
/** Passed, and the reader can deny it. */
const PASSED_DETAIL: PRDetail = {
  ...DETAIL,
  decision: { ...HELD_DECISION, status: "approved", passes: true },
  viewer_deny: { state: "can_deny" },
};
/** What a release that overrules that deny asks a key for. */
export const OVERRULING: ReleaseRequest = {
  ...RELEASE_REQUEST,
  action: { ...RELEASE_REQUEST.action, overrules: DENY.deny_id },
  overrules: [DENY],
};

const DOCTOR_OK: DoctorReport = {
  schema: "mc-doctor-report-v1",
  findings: ["001", "002", "003", "004", "005", "010", "011", "012", "013", "014"].map((id) => ({
    id: `MC-D-${id}`,
    scope: id === "012" ? "org" : "repo",
    target: id === "012" ? "acme" : id < "010" ? "acme/app@main" : "acme/app",
    severity: "high",
    status: "ok",
    evidence: "",
    expected: "",
    fix: "",
    person_only: false,
  })),
};

function event(seq: number): EventRecord {
  return {
    v: 1,
    org: "acme",
    seq,
    at: "2026-12-23T00:00:00Z",
    type: "policy.version",
    actor: `person:${PERSON_ID}`,
    subject: "policy",
    writer: "mc_app",
    payload: {},
    prev_hash: (seq - 1).toString(16).padStart(64, "0"),
    hash: seq.toString(16).padStart(64, "0"),
  };
}

const events = (count: number) => ({
  events: Array.from({ length: count }, (_, index) => event(index + 1)),
  head: count,
  next_after: count,
});
const NO_EVENTS = { events: [], head: 0, next_after: 0 };
const list = (...items: unknown[]) => ({ items, next_cursor: null });

/** Names beside ids only; web-ui.md keeps an unreadable name as its id. */
const names: ReadFacts = {
  answer: list(),
  needs: [],
  quiet: "web-ui.md: reads that only add names are silent when they fail",
};

/** How the page names the listed person when the names are gone. */
const UNNAMED = "Unknown person (per_aaaa…)";

const UNNAMED_BOB = "Unknown person (per_bbbb…)";

/** The live feed's first read, made by every live screen. */
const feed: ReadFacts = {
  answer: NO_EVENTS,
  needs: [],
  noNeeds: "\"Live updates are on.\" waits for the stream to open, which FakeGate never reports",
  refresh: { none: "the feed retries by itself; Refresh reads the page's own data" },
};

/** The rules, on the list and on Home. */
const listRules: ReadFacts = {
  answer: policyView(),
  needs: [],
  quiet: "web-ui.md: a failed policy read never fails the page; the row then says \"Check\"",
};

/** A held pull request's row, which stays beside the error or without the rules. */
const HELD_ROW = ["Edit CI", "app #7", "Held", "Rule ci-workflow-edits found a problem.", "Review"];
const HELD_SENTENCE = "Rule ci-workflow-edits found a problem.";
const HELD_ROW_WITHOUT_RULES = "Check ci-workflow-edits found a problem.";
const DENIED_WORD = "Denied by ben: “It logs the token.”";
const DENIED_ROW_WITHOUT_NAMES = "Denied by 1 person: “It logs the token.”";
const RELEASED_ROW = ["Released edit", "app #9", "Released", "Released by ben."];
const CLOSED_NOTE =
  "The gate can't tell yet when a pull request was closed on GitHub, so a closed one may still be listed. A pull request isn't listed until checks were started for it.";
const NO_NEEDS = "Nothing needs a decision.";
const NO_PRS = "No pull requests with a decision yet.";

const PR_EMPTY = ["No check objected.", "No checks passed yet.", "History (0)"];
const NO_DIFF = "The diff was unavailable when this input was recorded.";

const HELD_URL = "/prs?status=needs_release&limit=100";
const CHANGES_URL = "/proposals?status=pending&limit=100";

const FEED_STOPPED = "web-ui.md: chain_invalid stops the live feed, whose warning stays until a reload";
const NOTHING_NEEDS_YOU = "Nothing needs you.";
const NO_ACTIVITY = "No activity yet.";
const ALONE = "No one else yet";
const ONE_KEY = "1 active key";
/** The setup steps that only the policy decides. */
const ALL_DONE = "5 of 5 done.";
const TWO_LEFT = ["3 of 5 done.", "Connect a repo to check this"];
/** The hint comes from its own read, and names the row it belongs to. */
const CAN_RELEASE = "You can release it.";
const ONE_HELD = "1 pull request needs a decision";
const COUNTS = "1 pull request needs a decision, 1 change needs approval";

const NO_APPROVALS = "No approvals recorded yet.";
const NOBODY_YET = "0 / 1 people approved";
const NO_EFFECT = "No proven gate effect.";
const LAST_KEY = "This is your last usable key.";
/** How a pending change stands: only the change's own answer says so. */
const CHANGE_STATE = [
  "0 of 1 approval so far.",
  "1 more admin needs to approve this.",
  "It can start as soon as enough admins approve.",
  "It runs out 2027-01-16 08:00 UTC.",
];
const NEW_ADMIN = [
  "Add dana as an admin",
  "This change covers no invite link: a link needs its own approval.",
  "This lets one more person approve changes.",
];
const NEW_KEY = [`Let ${UNNAMED_BOB} add a key`, "This change is for one new key."];
const UNSIGNED_NAMES =
  "Names come from the People list and are not part of what a key signs. The person's id is. You'll find it under Technical details.";
/** Which key it is and whose come from the key list. */
const WHOSE_KEY = [
  "Hardware or device key, added 2026-12-20 12:00 UTC. Removing it is for good.",
  "Whose key this is comes from the key list and is not part of what a key signs. The key's id is. You'll find it under Technical details.",
];

const ONLY_YOU = "It's only you so far";
/** The People table's headings, and the help below it. "Status" is in the menu too. */
const PEOPLE_TABLE = ["GitHub login", "Role", "Keys", "Can release"];
const PEOPLE_HELP = [
  "Every change here is signed on the next page. Allowing someone to release changes the rules, so open pull requests are checked again under the new ones.",
  "People can't be removed and roles can't be changed yet. To stop someone, revoke their keys. An open invite link can't be cancelled and works until it is used or runs out.",
];

/** The heading of the closed section; it says nothing about what is in it. */
const TECHNICAL = "Technical details";

const NO_KEYS = "No keys are enrolled for your account yet.";
/** My keys' headings, without "Status", which is in the menu too, and what an old row may still say: nothing about using the key. */
const KEY_TABLE = [
  "Key type", "Enrolled", "Usable after", "Revoked", "Action", TECHNICAL,
];
const KEY_ROW = [
  "active", "Hardware or device key", "2026-12-20T12:00:00Z", "Not revoked",
];

const WAITS = `Not yet usable until ${LATER}`;
const REFUSED = "Refused by the release rules";
/** The hint about adding a key. Its first part needs the key list, its last the rules. */
const TWO_KEYS = "Keep at least two keys, so losing one doesn't lock you out.";
const NEW_KEY_WAITS = "With the current rules, a new key can't release or approve until 24 hours after you add it.";

const RULES_TEXT = ["Workflow edits are held.", "No model endpoints configured."];
const NO_RULES = "No rules have been recorded for this organization yet";
const NO_STATUS = "so there is no status to show";
const NO_CHANGES = "No proposals recorded yet.";
/** When a rejected change was rejected, after the name of who did. */
const REJECTED_AT = "2026-12-21 12:05 UTC";
const OWN_KEY = "This removes your own key, and nobody can reject the removal of their own key.";
/** Three events' rows. Event 1 starts the log whatever comes later. */
const EVENT_ROWS = [
  ...[3, 2, 1].flatMap((seq) => [
    `2026-12-23T00:00:00Z#${seq}New rules took effect`,
    `Raw JSON of event ${seq}`,
  ]),
  "That's the start of the log.",
];
const EDITOR = "Reload policy";
const NO_EDITOR = "there are no rules to edit, so the page shows neither people nor keys";
const SETUP_RETRY = "Setup has no retry for this read; #372 redraws the page";

/** Lines of the key confirmation that come from the request it opened with. */
const CONFIRMED = [
  "This covers commit 1111111 only. If the code or the rules change, it is checked again.",
  "It is recorded as alice.",
  "Exactly what your key signs",
];

/** What only the denies in the pull request's own answer say. */
const DENIED_PAGE = [`${UNNAMED_BOB} denied this at 2026-12-27 09:30 UTC`, "It logs the token."];
/** The same deny in the key confirmation, from the request it opened with. */
const OVERRULED = `${UNNAMED_BOB} denied it at 2026-12-27 09:30 UTC: “It logs the token.”`;

/** What the decision box says, and offers, once explainHold has answered. */
const MAY_RELEASE = "One person needs to release it. You can.";
const MAY_OVERRULE = "You can overrule the deny and release it.";

/** Passed: everything that the page says about it, and that the reader can deny it, is getPR's. */
const passedReads = (): Record<string, ReadFacts> => {
  const reads = prReads([]);
  const explain = reads["/prs/acme/app/7/explain"]!;
  return {
    ...reads,
    "/prs/acme/app/7": {
      answer: PASSED_DETAIL,
      needs: [...PR_EMPTY, "The gate lets it merge.", "You can still deny it."],
    },
    "/prs/acme/app/7/explain": {
      answer: { ...EXPLAIN, outcome: "approved", held: false, passes: true, requires_person: false, viewer: undefined, summary: "Passed." },
      needs: [],
      noNeeds: "on a pull request that passed, it adds nothing to getPR",
      stands: [
        ...explain.stands!.filter((line) => !["held", "Held", "You'll need your release key."].includes(line)),
        ...["approved", "Passed", "The gate lets it merge.", "You can still deny it."],
      ],
      quiet: "web-ui.md: explainHold only adds who can release it",
    },
  };
};

/** The pull request page's reads; `dialog` is what stands on it from its own request. */
const prReads = (dialog: string[], detail = DETAIL): Record<string, ReadFacts> => ({
  "/prs/acme/app/7": {
    answer: detail,
    needs: detail === DETAIL ? PR_EMPTY : [...PR_EMPTY, ...DENIED_PAGE],
  },
  "/prs/acme/app/7/content": {
    answer: CONTENT,
    needs: [NO_DIFF],
  },
  "/prs/acme/app/7/explain": {
    answer: { ...EXPLAIN, denies: detail.denies },
    needs: [detail === DETAIL ? MAY_RELEASE : MAY_OVERRULE],
    // The page waits for this read, then shows everything else without it.
    stands: [
      ...PR_EMPTY,
      NO_DIFF,
      "Add workflow",
      "app #7",
      ...(detail === DETAIL
        ? ["held", "Held", "What the checks found"]
        : [
            "denied",
            ...DENIED_PAGE,
            `Denied by ${UNNAMED_BOB}`,
            "The gate won't let it merge. After a new push it is checked again, and still needs a person to release it.",
            "What held it",
          ]),
      // Someone may still try, whoever can: the gate decides.
      "You'll need your release key.",
      "What changed",
      "Commit 1111111",
      "Author's description",
      "Author's description (untrusted)",
      "Passed checks",
      "History",
      TECHNICAL,
      ...dialog,
    ],
  },
  "/people": names,
  "/events": {
    ...feed,
    refresh: {
      none: "the feed retries by itself; Refresh reads the page's own data",
      after: "500 chain_invalid",
    },
  },
});

/** My keys with one usable key. */
const MY_ONE_KEY: ReadFactsCase["reads"] = {
  "/keys": {
    answer: list(key("KeyOne", ALICE)),
    needs: ["Usable now", TWO_KEYS],
    stands: [...KEY_TABLE, ...KEY_ROW, NEW_KEY_WAITS],
  },
  "/policy": { answer: WAITING_RULES, needs: ["Usable now", NEW_KEY_WAITS], stands: [TWO_KEYS] },
  "/people": names,
};

export const READ_FACT_ROWS: Record<string, ReadFactsRow> = {
  home: {
    screen: "Home",
    path: "/",
    screenId: "overview",
    cases: [
      {
        name: "empty",
        reads: {
          [HELD_URL]: {
            answer: list(),
            needs: [NOTHING_NEEDS_YOU],
            stands: [ALL_DONE, "Healthy", "Optional left", NO_ACTIVITY],
          },
          [CHANGES_URL]: {
            answer: list(),
            needs: [NOTHING_NEEDS_YOU],
            stands: [ALL_DONE, "Healthy", "Optional left", NO_ACTIVITY],
          },
          "/policy": {
            answer: policyView(),
            needs: [ALL_DONE, "Healthy"],
            stands: [NOTHING_NEEDS_YOU, NO_ACTIVITY, ALONE, ONE_KEY],
          },
          "/people": {
            answer: list(ALICE),
            needs: ["Optional left"],
            stands: [NOTHING_NEEDS_YOU, ALL_DONE, "Healthy", NO_ACTIVITY, ONE_KEY],
          },
          "/keys": {
            answer: list(key("KeyOne", ALICE)),
            needs: ["Optional left"],
            stands: [NOTHING_NEEDS_YOU, ALL_DONE, "Healthy", NO_ACTIVITY, ALONE],
          },
          "/events": {
            answer: NO_EVENTS,
            needs: [NO_ACTIVITY, "Healthy"],
            stands: [NOTHING_NEEDS_YOU, ALL_DONE, "Optional left"],
            warningStays: FEED_STOPPED,
          },
          "/doctor": {
            answer: DOCTOR_OK,
            needs: [ALL_DONE, "Healthy"],
            stands: [NOTHING_NEEDS_YOU, NO_ACTIVITY, ALONE, ONE_KEY],
          },
        },
      },
      {
        name: "loaded",
        reads: {
          [HELD_URL]: {
            answer: list(HELD_PR),
            needs: [],
            stands: [ALL_DONE, "Healthy", COUNTS, ...HELD_ROW, CAN_RELEASE],
          },
          [CHANGES_URL]: { answer: list(PENDING_CHANGE),
            needs: [],
            stands: [
              ALL_DONE,
              "Healthy",
              CAN_RELEASE,
              COUNTS,
              "Rules change: No proven gate effect.",
              "0 of 1 people approved",
              "Review change",
            ] },
          "/policy": {
            answer: policyView(),
            needs: [ALL_DONE, "Healthy"],
            stands: [CAN_RELEASE, HELD_SENTENCE],
          },
          "/people": { answer: list(ALICE, BEN), needs: [], stands: [ALL_DONE, "Healthy", CAN_RELEASE] },
          "/keys": {
            answer: list(key("KeyOne", ALICE), key("KeyTwo", ALICE), key("KeyBen", BEN)),
            needs: [],
            stands: [ALL_DONE, "Healthy", CAN_RELEASE],
          },
          "/events": {
            answer: events(2),
            needs: ["Healthy"],
            stands: [ALL_DONE, CAN_RELEASE, "2026-12-23 00:00 UTC New rules took effect"],
            warningStays: FEED_STOPPED,
          },
          "/doctor": { answer: DOCTOR_OK, needs: [ALL_DONE, "Healthy"], stands: [CAN_RELEASE] },
          "/prs/acme/app/7/explain": {
            answer: EXPLAIN,
            needs: [CAN_RELEASE],
            stands: [ALL_DONE, "Healthy"],
            quiet: "web-ui.md: a failed hint is dropped instead of keeping old advice",
          },
        },
      },
      {
        name: "denied row leaves Home",
        reads: {
          [HELD_URL]: {
            answer: list(DENIED_PR),
            needs: [NOTHING_NEEDS_YOU],
            stands: [ALL_DONE, "Healthy", NO_ACTIVITY, "See all"],
          },
          [CHANGES_URL]: {
            answer: list(),
            needs: [NOTHING_NEEDS_YOU],
            stands: [ALL_DONE, "Healthy", NO_ACTIVITY],
          },
          "/policy": { answer: policyView(), needs: [ALL_DONE, "Healthy"], stands: [NOTHING_NEEDS_YOU, NO_ACTIVITY] },
          "/people": {
            answer: list(ALICE, BEN),
            needs: [],
            stands: [ALL_DONE, "Healthy", NOTHING_NEEDS_YOU, NO_ACTIVITY],
          },
          "/keys": {
            answer: list(key("KeyOne", ALICE), key("KeyTwo", ALICE), key("KeyBen", BEN)),
            needs: [],
            stands: [ALL_DONE, "Healthy", NOTHING_NEEDS_YOU, NO_ACTIVITY],
          },
          "/events": {
            answer: NO_EVENTS,
            needs: [NO_ACTIVITY, "Healthy"],
            stands: [ALL_DONE, NOTHING_NEEDS_YOU],
            warningStays: FEED_STOPPED,
          },
          "/doctor": { answer: DOCTOR_OK, needs: [ALL_DONE, "Healthy"], stands: [NOTHING_NEEDS_YOU, NO_ACTIVITY] },
        },
      },
      {
        name: "no repo connected",
        reads: {
          [HELD_URL]: {
            answer: list(),
            needs: [NOTHING_NEEDS_YOU],
            stands: [NO_ACTIVITY, ...TWO_LEFT, ALONE, ONE_KEY],
          },
          [CHANGES_URL]: {
            answer: list(),
            needs: [NOTHING_NEEDS_YOU],
            stands: [NO_ACTIVITY, ...TWO_LEFT, ALONE, ONE_KEY],
          },
          "/policy": { answer: NO_REPOS, needs: TWO_LEFT,
            stands: [
              NOTHING_NEEDS_YOU,
              NO_ACTIVITY,
              ALONE,
              ONE_KEY,
              "Create your organization (completed)",
              "Sign in with GitHub (completed)",
              "Create your key (completed)",
              "5Require the check on GitHub",
            ] },
          "/people": {
            answer: list(ALICE),
            needs: [ALONE],
            stands: [NOTHING_NEEDS_YOU, NO_ACTIVITY, ...TWO_LEFT, ONE_KEY],
          },
          "/keys": {
            answer: list(key("KeyOne", ALICE)),
            needs: [ONE_KEY],
            stands: [NOTHING_NEEDS_YOU, NO_ACTIVITY, ...TWO_LEFT, ALONE],
          },
          "/events": {
            answer: NO_EVENTS,
            needs: [NO_ACTIVITY],
            stands: [NOTHING_NEEDS_YOU, ...TWO_LEFT, ALONE, ONE_KEY],
          },
        },
      },
    ],
  },
  prs: {
    screen: "Pull requests",
    path: "/prs",
    screenId: "prs",
    cases: [
      {
        name: "empty",
        reads: {
          "/prs": { answer: list(), needs: [NO_PRS] },
          "/prs?status=needs_release": { answer: list(), needs: [NO_PRS] },
          "/policy": { ...listRules, stands: [] },
          "/people": { ...names, answer: list(ALICE, BEN) },
          "/events": feed,
        },
      },
      {
        name: "loaded",
        reads: {
          "/prs": {
            answer: list(HELD_PR, PASSED_PR, RELEASED_PR),
            needs: [],
            stands: [
              "Needs a decision",
              ...HELD_ROW,
              "Docs edit",
              "app #8",
              "Passed",
              "Every check passed.",
              ...RELEASED_ROW,
              "Decided",
              CLOSED_NOTE,
            ],
          },
          "/prs?status=needs_release": {
            answer: list(HELD_PR),
            needs: [],
            stands: [
              "Needs a decision",
              ...HELD_ROW,
              "Docs edit",
              "app #8",
              "Passed",
              "Every check passed.",
              ...RELEASED_ROW,
              "Decided",
              CLOSED_NOTE,
            ],
          },
          "/policy": {
            ...listRules,
            stands: [HELD_SENTENCE],
          },
          "/people": {
            ...names,
            answer: list(ALICE, BEN),
            stands: ["Released by ben."],
          },
          "/events": feed,
        },
      },
      {
        name: "denied",
        reads: {
          "/prs": {
            answer: list(DENIED_PR),
            needs: [NO_NEEDS],
            stands: ["Needs a decision", "Edit CI", "app #7", "Denied", DENIED_WORD, "Decided", CLOSED_NOTE],
          },
          "/prs?status=needs_release": {
            answer: list(),
            needs: [NO_NEEDS],
            stands: ["Needs a decision", "Edit CI", "app #7", "Denied", DENIED_WORD, "Decided", CLOSED_NOTE],
          },
          "/policy": {
            ...listRules,
            stands: [],
          },
          "/people": {
            ...names,
            answer: list(ALICE, BEN),
            stands: [DENIED_WORD],
          },
          "/events": feed,
        },
      },
    ],
  },
  pr: {
    screen: "PR page",
    path: "/prs/acme/app/7",
    screenId: "prDetail",
    cases: [
      { name: "held", reads: prReads([]) },
      {
        name: "release confirmation open",
        opens: { button: "Release", answer: RELEASE_REQUEST },
        reads: prReads([
          "Release “Add workflow”?",
          "You're letting acme/app #7 merge into main.",
          ...CONFIRMED,
        ]),
      },
      {
        name: "confirmation, one of two has signed",
        opens: {
          button: "Release",
          answer: {
            ...RELEASE_REQUEST,
            approvals: [{ person_id: BOB, credential_id: "K", signed_at: "2026-12-28T11:00:00Z", seq: 9 }],
            quorum: { required_people: 2, approved_people: 1, satisfied: false },
          },
        },
        reads: prReads([
          "Release “Add workflow”?",
          "You're letting acme/app #7 merge into main.",
          "1 of 2 people have signed: Unknown person (per_bbbb…)",
          ...CONFIRMED,
        ]),
      },
      { name: "passed, and the reader can deny it", reads: passedReads() },
      { name: "denied", reads: prReads([], DENIED_DETAIL) },
      {
        name: "denied, release confirmation open",
        opens: { button: "Overrule and release", answer: OVERRULING },
        reads: prReads(
          [
            "Release “Add workflow” and overrule the deny?",
            "You're letting acme/app #7 merge into main. This overrules 1 deny.",
            "Both decisions stay in the activity log.",
            ...CONFIRMED,
          ],
          DENIED_DETAIL,
        ),
      },
    ],
  },
  "release-request": {
    screen: "Release confirmation",
    path: `/release-requests/${RELEASE}`,
    screenId: "releaseRequest",
    cases: [
      {
        name: "open",
        reads: {
          [`/release-requests/${RELEASE}`]: {
            answer: RELEASE_REQUEST,
            needs: [NO_APPROVALS, NOBODY_YET],
          },
          "/people": names,
          "/events": feed,
        },
      },
      {
        name: "overrules a deny",
        reads: {
          [`/release-requests/${RELEASE}`]: {
            answer: OVERRULING,
            needs: [NO_APPROVALS, NOBODY_YET, "It overrules 1 deny:", OVERRULED],
          },
          "/people": names,
          "/events": feed,
        },
      },
    ],
  },
  proposal: {
    screen: "Approve a change",
    path: `/proposals/${PROPOSAL}`,
    screenId: "proposal",
    cases: [
      {
        name: "policy change",
        reads: {
          [`/proposals/${PROPOSAL}`]: { answer: RULE_CHANGE, needs: [...CHANGE_STATE, "Change the rules", NO_EFFECT] },
          [`/proposals/${PROPOSAL}/policy`]: {
            answer: {
              base_policy_hash: BASE_POLICY,
              policy_hash: "b".repeat(64),
              base: policyView().policy,
              proposed: NEW_RULE.policy,
            },
            needs: ["Old value (full)"],
            stands: [...CHANGE_STATE, "Change the rules", NO_EFFECT],
          },
          "/people": { ...names, stands: [...CHANGE_STATE, "Change the rules", NO_EFFECT, "Old value (full)"] },
          "/events": feed,
        },
      },
      {
        name: "add a person",
        reads: {
          [`/proposals/${PROPOSAL}`]: {
            answer: {
              ...proposal({ action: "person.add", github_login: "dana", roles: ["admin"] }),
              effect: { kind: "loosening", egress: false, waits: false, delay_seconds: 0 },
            },
            needs: [...CHANGE_STATE, ...NEW_ADMIN],
          },
          "/people": { ...names, stands: [...CHANGE_STATE, ...NEW_ADMIN] },
          "/events": feed,
        },
      },
      {
        name: "a new key",
        reads: {
          [`/proposals/${PROPOSAL}`]: {
            answer: proposal({ action: "key.enroll", person_id: BOB }),
            needs: [...CHANGE_STATE, ...NEW_KEY, UNSIGNED_NAMES],
          },
          "/people": { ...names, stands: [...CHANGE_STATE, ...NEW_KEY, UNSIGNED_NAMES] },
          "/events": feed,
        },
      },
      {
        name: "revoke a key",
        reads: {
          [`/proposals/${PROPOSAL}`]: {
            answer: proposal({ action: "key.revoke", credential_id: "KeyOne" }),
            needs: CHANGE_STATE,
          },
          "/keys": {
            answer: list(key("KeyOne", ALICE)),
            needs: [LAST_KEY, "Remove your last key", OWN_KEY, ...WHOSE_KEY],
            stands: CHANGE_STATE,
          },
          "/policy": {
            answer: policyView(),
            needs: [LAST_KEY],
            // It is their only key whatever the rules are; what that means needs them.
            stands: [...CHANGE_STATE, "Remove your last key", OWN_KEY, ...WHOSE_KEY],
          },
          "/people": {
            answer: list(ALICE),
            needs: ["Not enough other admins have a usable key"],
            stands: [...CHANGE_STATE, LAST_KEY, "Remove your last key", OWN_KEY, ...WHOSE_KEY],
          },
          "/events": feed,
        },
      },
    ],
  },
  people: {
    screen: "People",
    path: "/people",
    screenId: "people",
    cases: [
      {
        name: "only you",
        reads: {
          "/people": {
            answer: list(ALICE),
            needs: [ONLY_YOU],
            // The key and the rules answered, so "Active" and "Yes" are still known.
            stands: [...PEOPLE_TABLE, "alice (You)", "Admin", "Active", "Show 1 key", "Yes", ...PEOPLE_HELP],
          },
          "/keys": {
            answer: list(key("KeyOne", ALICE)),
            needs: ["Active", "Show 1 key"],
            stands: [ONLY_YOU],
          },
          "/policy": { answer: policyView(), needs: ["Active"], stands: [ONLY_YOU, "Show 1 key"] },
          "/events": feed,
        },
      },
      {
        name: "nobody else ready",
        reads: {
          "/people": {
            answer: list(ALICE, BEN, INVITED),
            needs: ["No open invite link"],
            // Ben's key and the rules answered, so what the key can do is still known.
            stands: [
              ...PEOPLE_TABLE,
              ...["alice (You)", "Admin", "Active", "Show 1 key", "Yes"],
              ...["ben", "Member", "No usable key", "A new link needs a signature first."],
              ...["carol", "None", "After they have a key"],
              ...PEOPLE_HELP,
            ],
          },
          "/keys": {
            answer: list(key("KeyOne", ALICE), key("KeyBen", BEN, { backup_eligible: true })),
            needs: ["Active", "No usable key"],
            stands: ["No open invite link"],
          },
          "/policy": {
            answer: NO_SYNCED,
            needs: ["Active", "No usable key"],
            stands: ["No open invite link", "Show 1 key"],
          },
          "/events": feed,
        },
      },
    ],
  },
  keys: {
    screen: "My keys",
    path: "/keys",
    screenId: "keys",
    cases: [
      {
        name: "empty",
        reads: {
          "/keys": { answer: list(), needs: [NO_KEYS], stands: [NEW_KEY_WAITS] },
          "/policy": { answer: policyView(), needs: [], stands: [NO_KEYS, TWO_KEYS] },
          "/people": names,
        },
      },
      { name: "one key", reads: MY_ONE_KEY },
      {
        name: "adding a key, step 1 open",
        opens: { button: "Add another key", answer: beginAnswer() },
        reads: MY_ONE_KEY,
      },
      {
        name: "no usable key",
        reads: {
          "/keys": {
            answer: list(
              key("KeyOne", ALICE, { usable_after: LATER }),
              key("KeyTwo", ALICE, { backup_eligible: true }),
            ),
            needs: [WAITS, REFUSED],
            stands: [...KEY_TABLE, ...KEY_ROW, LATER, "Synced passkey", NEW_KEY_WAITS],
          },
          // Whatever the rules say, a key can't be used before its wait ends.
          "/policy": { answer: NO_SYNCED, needs: [REFUSED], stands: [WAITS, TWO_KEYS] },
          "/people": names,
        },
      },
    ],
  },
  policy: {
    screen: "Rules",
    path: "/policy",
    screenId: "policy",
    cases: [
      {
        name: "no proposals",
        reads: {
          "/policy": {
            answer: policyView(),
            needs: RULES_TEXT,
            stands: [NO_CHANGES],
          },
          "/proposals": { answer: list(), needs: [NO_CHANGES], stands: RULES_TEXT },
          "/people": {
            ...names,
            stands: [`1 person is on the release list: ${UNNAMED}.`, UNNAMED],
          },
        },
      },
      {
        name: "no policy",
        reads: {
          "/policy": {
            answer: new ProblemAnswer(404, "not_found"),
            needs: [NO_RULES],
            stands: [REJECTED_AT],
          },
          "/proposals": {
            answer: list(PENDING_CHANGE, REJECTED_CHANGE),
            needs: [REJECTED_AT],
            stands: [NO_RULES],
          },
          "/people": names,
        },
      },
    ],
  },
  "policy-edit": {
    screen: "Edit rules",
    path: "/policy/edit",
    screenId: "policyEdit",
    cases: [
      {
        name: "loaded",
        reads: {
          "/policy": {
            answer: policyView(),
            needs: ["Release rules"],
            refresh: EDITOR,
            noRetry: "the error replaces the editor and its button; reload the browser page",
          },
          "/people": {
            answer: list(ALICE, BEN),
            needs: ["alice Admin"],
            stands: ["Release rules"],
            refresh: EDITOR,
          },
          "/keys": {
            answer: list(key("KeyOne", ALICE)),
            needs: ["no usable key yet"],
            // The lists wait for this read, then show without the note.
            stands: [
              "Release rules",
              "alice Admin",
              "Admins who approve changes",
              "Tick nobody to let every Admin approve. Only people with the Admin role are listed.",
              "People who can release",
              "Someone without a usable key can be ticked, but can't release until they have one.",
            ],
            refresh: EDITOR,
            quiet: "web-ui.md: the note beside a name is left out while the keys aren't loaded",
          },
        },
      },
      {
        name: "no policy",
        reads: {
          "/policy": {
            answer: new ProblemAnswer(404, "not_found"),
            needs: [NO_RULES],
            refresh: { none: "there is no policy to reload" },
          },
          "/people": {
            answer: list(ALICE),
            needs: [],
            stands: [NO_RULES],
            refresh: { none: NO_EDITOR },
            quiet: NO_EDITOR,
          },
          "/keys": {
            answer: list(),
            needs: [],
            stands: [NO_RULES],
            refresh: { none: NO_EDITOR },
            quiet: NO_EDITOR,
          },
        },
      },
    ],
  },
  posture: {
    screen: "Status",
    path: "/posture",
    screenId: "posture",
    cases: [
      {
        name: "one repo",
        reads: {
          "/policy": {
            answer: policyView(),
            needs: ["No model endpoints are configured in this policy."],
          },
          "/doctor": {
            answer: DOCTOR_OK,
            needs: ["The check is required on GitHub and pinned to this App.", "10 settings are OK"],
            stands: ["No model endpoints are configured in this policy."],
          },
          "/people": { ...names, stands: [UNNAMED] },
        },
      },
      {
        name: "no repos",
        reads: {
          "/policy": {
            answer: NO_REPOS,
            needs: [
              "No repos are connected",
              "No repositories are listed in this policy",
              "No model endpoints are configured in this policy.",
            ],
          },
          "/people": { ...names, stands: [UNNAMED] },
        },
      },
      {
        name: "no policy",
        reads: {
          "/policy": {
            answer: new ProblemAnswer(404, "not_found"),
            needs: [NO_STATUS],
          },
          "/people": names,
        },
      },
    ],
  },
  audit: {
    screen: "Activity log",
    path: "/audit",
    screenId: "audit",
    cases: [
      {
        name: "empty",
        reads: {
          "/events": {
            answer: NO_EVENTS,
            needs: ["This is the whole log: 0 events.", "Nothing has been recorded yet."],
          },
          "/people": names,
          "/keys": names,
        },
      },
      {
        name: "whole log",
        reads: {
          "/events?after=0&limit=1": {
            answer: { ...events(1), head: 3 },
            needs: ["This is the whole log: 3 events. The gate checked every one"],
            stands: EVENT_ROWS,
          },
          "/events?after=0&limit=100": {
            answer: events(3),
            needs: ["This is the whole log: 3 events. The gate checked every one"],
            stands: EVENT_ROWS,
          },
          "/people": names,
          "/keys": names,
        },
      },
    ],
  },
  setup: {
    screen: "Setup",
    path: "/setup",
    screenId: "setup",
    cases: [
      {
        name: "enforcing",
        reads: {
          "/policy": {
            answer: policyView(),
            needs: ["Connect a repo and sign the starter rules (completed)"],
            refresh: { none: SETUP_RETRY },
          },
          "/doctor": {
            answer: DOCTOR_OK,
            needs: [
              "Require the check on GitHub (completed)",
              "The check is required on GitHub and pinned to this App.",
            ],
            stands: ["Connect a repo and sign the starter rules (completed)"],
            refresh: "Check again",
          },
          "/proposals": {
            answer: list(),
            needs: [],
            refresh: { none: SETUP_RETRY },
            quiet: "Setup doesn't say that it couldn't look for an open change; #372 redraws the page",
          },
        },
      },
      {
        name: "no repo",
        reads: {
          "/policy": {
            answer: NO_REPOS,
            needs: ["Type a repository in acme."],
            refresh: { none: SETUP_RETRY },
          },
          "/proposals": {
            answer: list(),
            needs: [],
            refresh: { none: SETUP_RETRY },
            quiet: "Setup doesn't say that it couldn't look for an open change; #372 redraws the page",
          },
        },
      },
    ],
  },
};
