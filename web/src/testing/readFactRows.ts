/**
 * One row per signed-in route: the reads it makes, their good answers, and the
 * sentences that need each read to have succeeded. readFacts.ts checks them.
 */
import type {
  CredentialSummary,
  Decision,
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
import { PERSON_ID } from "./gate";
import { ProblemAnswer, type ReadFacts, type ReadFactsRow } from "./readFacts";

/** The time the rows are written for; tests fix the clock to it. */
export const ROWS_NOW = Date.UTC(2026, 11, 28, 12);

const BOB = "per_" + "b".repeat(32);
const DECISION = "d".repeat(64);
const HEAD = "1".repeat(40);
const BASE = "2".repeat(40);
const BASE_POLICY = "a".repeat(64);
const PROPOSAL = "prp_" + "c".repeat(32);
const RELEASE = "rrq_" + "c".repeat(32);

function policyView(edit: (policy: PolicyDocument) => PolicyDocument = (policy) => policy): PolicyView {
  return {
    policy: edit({ ...firstInstallPolicy(PERSON_ID), repos: ["acme/app"] }),
    policy_hash: BASE_POLICY,
    policy_seq: 3,
  };
}

const NO_REPOS = policyView((policy) => ({ ...policy, repos: [] }));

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

function key(id: string, person: PersonEntry): CredentialSummary {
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
  };
}

const HELD_PR: PRSummary = {
  owner: "acme",
  repo: "app",
  number: 7,
  title: "Edit CI",
  passes: false,
  decision: {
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
};

const HELD_DECISION: Decision = {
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

const DETAIL: PRDetail = {
  owner: "acme",
  repo: "app",
  number: 7,
  snapshot: { seq: 3, head_sha: HEAD, base_sha: BASE, base_ref: "main", complete: true },
  input: { input_hash: "f".repeat(64), readable: true, reasons: [] },
  current: true,
  decision: HELD_DECISION,
  history: [],
  history_truncated: false,
};

const CONTENT: PRContent = {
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

const EXPLAIN: ExplainHold = {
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

const RELEASE_REQUEST: ReleaseRequest = {
  release_request_id: RELEASE,
  action: {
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

/** The live feed's first read, made by every live screen. */
const feed: ReadFacts = {
  answer: NO_EVENTS,
  needs: [],
  noNeeds: "\"Live updates are on.\" waits for the stream to open, which FakeGate never reports",
  refresh: { none: "the feed retries by itself; Refresh reads the page's own data" },
};

/** The rules, on the two lists. */
const listRules: ReadFacts = {
  answer: policyView(),
  needs: [],
  quiet: "web-ui.md: a failed policy read never fails the page; the row then says \"Check\"",
};

const HELD_URL = "/prs?status=needs_release&limit=100";
const CHANGES_URL = "/proposals?status=pending&limit=100";

const FEED_STOPPED = "web-ui.md: chain_invalid stops the live feed, whose warning stays until a reload";
const NOTHING_NEEDS_YOU = "Nothing needs you.";
const EDITOR = "Reload policy";
const NO_EDITOR = "there is no policy to edit, so the page shows neither people nor keys";
const SETUP_RETRY = "Setup has no retry for this read; #372 redraws the page";

export const READ_FACT_ROWS: Record<string, ReadFactsRow> = {
  home: {
    screen: "Overview",
    path: "/",
    screenId: "overview",
    cases: [
      {
        name: "empty",
        reads: {
          [HELD_URL]: { answer: list(), needs: [NOTHING_NEEDS_YOU] },
          [CHANGES_URL]: { answer: list(), needs: [NOTHING_NEEDS_YOU] },
          "/policy": { answer: policyView(), needs: ["5 of 5 done.", "Healthy"] },
          "/people": { answer: list(ALICE), needs: ["Optional left"] },
          "/keys": { answer: list(key("KeyOne", ALICE)), needs: ["Optional left"] },
          "/events": {
            answer: NO_EVENTS,
            needs: ["No activity yet.", "Healthy"],
            warningStays: FEED_STOPPED,
          },
          "/doctor": { answer: DOCTOR_OK, needs: ["5 of 5 done.", "Healthy"] },
        },
      },
      {
        name: "loaded",
        reads: {
          [HELD_URL]: { answer: list(HELD_PR), needs: [] },
          [CHANGES_URL]: { answer: list(PENDING_CHANGE), needs: [] },
          "/policy": { answer: policyView(), needs: ["5 of 5 done.", "Healthy"] },
          "/people": { answer: list(ALICE, BEN), needs: [] },
          "/keys": {
            answer: list(key("KeyOne", ALICE), key("KeyTwo", ALICE), key("KeyBen", BEN)),
            needs: [],
          },
          "/events": { answer: events(2), needs: ["Healthy"], warningStays: FEED_STOPPED },
          "/doctor": { answer: DOCTOR_OK, needs: ["5 of 5 done.", "Healthy"] },
          "/prs/acme/app/7/explain": {
            answer: EXPLAIN,
            needs: ["You can release it."],
            quiet: "web-ui.md: a failed hint is dropped instead of keeping old advice",
          },
        },
      },
      {
        name: "no repo connected",
        reads: {
          [HELD_URL]: { answer: list(), needs: [NOTHING_NEEDS_YOU] },
          [CHANGES_URL]: { answer: list(), needs: [NOTHING_NEEDS_YOU] },
          "/policy": { answer: NO_REPOS, needs: ["3 of 5 done.", "Connect a repo to check this"] },
          "/people": { answer: list(ALICE), needs: ["No one else yet"] },
          "/keys": { answer: list(key("KeyOne", ALICE)), needs: ["1 active key"] },
          "/events": { answer: NO_EVENTS, needs: ["No activity yet."] },
        },
      },
    ],
  },
  holds: {
    screen: "Needs release",
    path: "/holds",
    screenId: "holds",
    cases: [
      {
        name: "empty",
        reads: {
          "/prs": { answer: list(), needs: ["Nothing needs a release."] },
          "/policy": listRules,
          "/events": feed,
        },
      },
      {
        name: "loaded",
        reads: { "/prs": { answer: list(HELD_PR), needs: [] }, "/policy": listRules, "/events": feed },
      },
    ],
  },
  prs: {
    screen: "All PRs",
    path: "/prs",
    screenId: "prs",
    cases: [
      {
        name: "empty",
        reads: {
          "/prs": { answer: list(), needs: ["No pull requests with a decision yet."] },
          "/policy": listRules,
          "/events": feed,
        },
      },
      {
        name: "loaded",
        reads: { "/prs": { answer: list(HELD_PR), needs: [] }, "/policy": listRules, "/events": feed },
      },
    ],
  },
  pr: {
    screen: "PR page",
    path: "/prs/acme/app/7",
    screenId: "prDetail",
    cases: [
      {
        name: "held",
        reads: {
          "/prs/acme/app/7": {
            answer: DETAIL,
            needs: ["No check objected.", "No checks passed yet.", "No decisions recorded yet."],
          },
          "/prs/acme/app/7/content": {
            answer: CONTENT,
            needs: ["The diff was unavailable when this input was recorded."],
          },
          "/prs/acme/app/7/explain": {
            answer: EXPLAIN,
            needs: ["You can release it."],
            quiet: "#365 (S-365-5) adds words for a failed explainHold; the gate still decides",
          },
          "/people": names,
          "/events": feed,
        },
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
            needs: ["No approvals recorded yet.", "0 / 1 people approved"],
          },
          "/people": names,
          "/events": feed,
        },
      },
    ],
  },
  proposal: {
    screen: "Proposal approval",
    path: `/proposals/${PROPOSAL}`,
    screenId: "proposal",
    cases: [
      {
        name: "policy change",
        reads: {
          [`/proposals/${PROPOSAL}`]: {
            answer: RULE_CHANGE,
            needs: [
              "No approvals recorded yet.",
              "0 / 1 people approved",
              "No proven gate effect: 1 change in all.",
            ],
          },
          [`/proposals/${PROPOSAL}/policy`]: {
            answer: {
              base_policy_hash: BASE_POLICY,
              policy_hash: "b".repeat(64),
              base: policyView().policy,
              proposed: NEW_RULE.policy,
            },
            needs: ["Old value (full)"],
          },
          "/people": names,
          "/events": feed,
        },
      },
      {
        name: "revoke a key",
        reads: {
          [`/proposals/${PROPOSAL}`]: {
            answer: proposal({ action: "key.revoke", credential_id: "KeyOne" }),
            needs: ["No approvals recorded yet."],
          },
          "/keys": { answer: list(key("KeyOne", ALICE)), needs: ["This is your last usable key."] },
          "/policy": { answer: policyView(), needs: ["This is your last usable key."] },
          "/people": { answer: list(ALICE), needs: ["Not enough other admins have a usable key"] },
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
          "/people": { answer: list(ALICE), needs: ["It's only you so far"] },
          "/keys": { answer: list(key("KeyOne", ALICE)), needs: ["Active", "Show 1 key"] },
          "/policy": { answer: policyView(), needs: ["Active"] },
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
          "/keys": { answer: list(), needs: ["No keys are enrolled for your account yet."] },
          "/policy": { answer: policyView(), needs: [] },
          "/people": names,
        },
      },
      {
        name: "one key",
        reads: {
          "/keys": { answer: list(key("KeyOne", ALICE)), needs: [] },
          "/policy": { answer: policyView(), needs: ["Usable now"] },
          "/people": names,
        },
      },
    ],
  },
  policy: {
    screen: "Policy",
    path: "/policy",
    screenId: "policy",
    cases: [
      {
        name: "no proposals",
        reads: {
          "/policy": {
            answer: policyView(),
            needs: ["Workflow edits are held.", "No model endpoints configured."],
          },
          "/proposals": { answer: list(), needs: ["No proposals recorded yet."] },
          "/people": names,
        },
      },
      {
        name: "no policy",
        reads: {
          "/policy": {
            answer: new ProblemAnswer(404, "not_found"),
            needs: ["No policy version has been recorded"],
          },
          "/proposals": { answer: list(PENDING_CHANGE), needs: [] },
          "/people": names,
        },
      },
    ],
  },
  "policy-edit": {
    screen: "Policy editor",
    path: "/policy/edit",
    screenId: "policyEdit",
    cases: [
      {
        name: "loaded",
        reads: {
          "/policy": {
            answer: policyView(),
            needs: ["Base policy seq"],
            refresh: EDITOR,
            noRetry: "the error replaces the editor and its button; reload the browser page",
          },
          "/people": { answer: list(ALICE, BEN), needs: ["alice Admin"], refresh: EDITOR },
          "/keys": {
            answer: list(key("KeyOne", ALICE)),
            needs: ["no usable key yet"],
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
            needs: ["No policy version has been recorded"],
            refresh: { none: "there is no policy to reload" },
          },
          "/people": { answer: list(ALICE), needs: [], refresh: { none: NO_EDITOR }, quiet: NO_EDITOR },
          "/keys": { answer: list(), needs: [], refresh: { none: NO_EDITOR }, quiet: NO_EDITOR },
        },
      },
    ],
  },
  posture: {
    screen: "Posture",
    path: "/posture",
    screenId: "posture",
    cases: [
      {
        name: "one repo",
        reads: {
          "/policy": { answer: policyView(), needs: ["No model endpoints are configured in this policy."] },
          "/doctor": {
            answer: DOCTOR_OK,
            needs: ["The check is required on GitHub and pinned to this App.", "10 settings are OK"],
          },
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
        },
      },
      {
        name: "no policy",
        reads: {
          "/policy": {
            answer: new ProblemAnswer(404, "not_found"),
            needs: ["No policy version has been recorded"],
          },
        },
      },
    ],
  },
  audit: {
    screen: "Audit",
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
          },
          "/events?after=0&limit=100": {
            answer: events(3),
            needs: ["This is the whole log: 3 events. The gate checked every one"],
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
