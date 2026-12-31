import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  CredentialSummary,
  DoctorReport,
  ExplainHold,
  PersonEntry,
  PolicyDocument,
  PolicyView,
  PRSummary,
  ProposalSummary,
  Session,
} from "../api/client";
import { LIVE_UNHEALTHY_MESSAGE } from "../components/LiveStatus";
import { postSignInTarget } from "../App";
import { initialOverviewReads, type OverviewReads } from "../lib/useOverview";
import { firstInstallPolicy } from "../policy/setup";
import { SETUP_STEP_LABELS } from "../setup/steps";
import {
  SETUP_COPY,
  enforceHeadline,
} from "../setup/enforce";
import { SETUP_COPY as SETUP_COPY_FROM_ENFORCE } from "../setup/enforce";
import { TEST_IDS } from "../testids";
import { FakeGate, flush as flushGate } from "../testing/gate";
import {
  buttonNamed,
  byTestId,
  click,
  findAll,
  miniWindow,
  visibleText,
  type MiniElement,
  type MiniNode,
} from "../testing/miniDom";
import { OverviewScreen } from "./Overview";
import { prSummary } from "../testing/prSummary";
import { SetupScreen, type SetupScreenProps } from "./Setup";

function currentPath(): string {
  return (miniWindow.location as unknown as { pathname: string }).pathname;
}

function setupDetails(root: MiniNode): MiniElement {
  const details = findAll(root, (element) => element.tagName === "DETAILS");
  expect(details, "one Setup details").toHaveLength(1);
  return details[0]!;
}

function summaryText(root: MiniNode): string {
  const summary = findAll(root, (element) => element.tagName === "SUMMARY")[0];
  return summary?.textContent ?? "";
}

function detailsIsOpen(html: string): boolean {
  return /<details[^>]*\bopen\b/.test(html);
}

/** Escapes plain text the way React renders it in a static HTML string. */
function textHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#x27;");
}

const NOW = Date.UTC(2026, 11, 28, 12, 0);
const PERSON_A = "per_" + "a".repeat(32);
const PERSON_B = "per_" + "b".repeat(32);

const SESSION: Session = {
  org: "acme",
  person: { person_id: PERSON_A, github_login: "alice", github_id: 42, roles: ["admin"] },
  expires_at: "2030-01-01T00:00:00Z",
};
const MEMBER_SESSION: Session = {
  ...SESSION,
  person: { ...SESSION.person, roles: ["member"] },
};

const HELD_URL = "/prs?status=needs_release&limit=100";
const CHANGES_URL = "/proposals?status=pending&limit=100";

function finding(overrides: Partial<import("../api/client").DoctorFinding> = {}) {
  return {
    id: "MC-D-010",
    scope: "repo",
    target: "acme/app",
    severity: "high",
    status: "ok",
    evidence: "",
    expected: "",
    fix: "",
    person_only: false,
    ...overrides,
  };
}

function doctorOkReport(): DoctorReport {
  return {
    schema: "mc-doctor-report-v1",
    findings: [
      finding({ id: "MC-D-010", status: "ok", evidence: "the App can read the repository" }),
      finding({ id: "MC-D-002", target: "acme/app@main", status: "ok" }),
      finding({ id: "MC-D-003", target: "acme/app@main", status: "ok" }),
    ],
  };
}

function doctorNotEnforcingReport(): DoctorReport {
  return {
    schema: "mc-doctor-report-v1",
    findings: [
      finding({ id: "MC-D-010", status: "ok", evidence: "the App can read the repository" }),
      finding({
        id: "MC-D-002",
        target: "acme/app@main",
        status: "finding",
        evidence: "no required check",
        fix: "run mc enforce",
      }),
      finding({ id: "MC-D-003", target: "acme/app@main", status: "finding" }),
    ],
  };
}

function policyView(repos: string[] = ["acme/app"]): PolicyView {
  const base = firstInstallPolicy(PERSON_A);
  const policy: PolicyDocument = { ...base, repos };
  return { policy, policy_hash: "a".repeat(64), policy_seq: 3 };
}

function key(overrides: Partial<CredentialSummary> = {}): CredentialSummary {
  return {
    credential_id: "KeyOne",
    person: { person_id: PERSON_A, github_login: "alice" },
    algorithm: "ES256",
    aaguid: "01020304050607080102030405060708",
    backup_eligible: false,
    sign_count: 1,
    enrolled_at: "2026-12-20T12:00:00Z",
    usable_after: "2026-12-20T12:00:00Z",
    status: "active",
    revoked_at: null,
    ...overrides,
  };
}

function heldPR(number = 7, title = "Edit CI", decisionId = "d".repeat(64)): PRSummary {
  return prSummary({
    owner: "acme",
    repo: "app",
    number,
    title,
    passes: false,
    decision: {
      decision_id: decisionId,
      policy_hash: "a".repeat(64),
      verdicts: [{ check: "ci-workflow-edits", kind: "deny" }],
    },
  });
}

function pendingChange(overrides: Partial<ProposalSummary> = {}): ProposalSummary {
  const id = "prp_" + "c".repeat(32);
  return {
    proposal_id: id,
    action: {
      action: "policy.change",
      org: "acme",
      base_policy_hash: "a".repeat(64),
      applies_at: 1800000000,
      nonce: "n".repeat(43),
      expires: 1800086400,
      policy_hash: "b".repeat(64),
    },
    digest: "A".repeat(43),
    display: "Changes the policy.",
    base_policy_hash: "a".repeat(64),
    applies_at: "2027-01-15T08:00:00Z",
    expires_at: "2027-01-16T08:00:00Z",
    created_at: "2026-12-21T12:00:00Z",
    status: "pending",
    quorum: { required_people: 1, approved_people: 0, satisfied: false },
    approve_url: `/proposals/${id}`,
    effect: { kind: "loosening", egress: false, waits: false, delay_seconds: 0 },
    ...overrides,
  };
}

function explain(overrides: Partial<ExplainHold> = {}): ExplainHold {
  return {
    repo: "app",
    number: 7,
    decision_id: "d".repeat(64),
    outcome: "held",
    held: true,
    passes: false,
    reasons: [],
    pending_checks: [],
    requires_person: true,
    release: { allowed: true, required_approvals: 1, initiator_rule: "initiators_excluded" },
    viewer: "can_sign",
    denies: { state: "none", needed: 0, people: 0, items: [] },
    summary: "held",
    ...overrides,
  };
}

function loadedReads(overrides: Partial<OverviewReads> = {}): OverviewReads {
  return {
    ...initialOverviewReads(),
    held: { data: { items: [], nextCursor: null }, error: null, settled: true },
    changes: { data: { items: [], nextCursor: null }, error: null, settled: true },
    policy: { data: policyView(), error: null, settled: true },
    people: { data: [], error: null, settled: true },
    keys: { data: [key()], error: null, settled: true },
    events: { data: { events: [], head: 0 }, error: null, settled: true },
    doctor: {
      kind: "done",
      report: doctorOkReport(),
      checkedAt: NOW,
    },
    ...overrides,
  };
}

function setupScreenProps(overrides: Partial<SetupScreenProps> = {}): SetupScreenProps {
  return {
    session: SESSION,
    policyState: { kind: "loaded", view: policyView() },
    openChange: null,
    repoInput: "",
    repoCheck: { kind: "idle" },
    continueStep: false,
    waitChoice: null,
    ownPRsChoice: null,
    submitBusy: false,
    submitError: null,
    staleNotice: null,
    enforce: { kind: "idle" },
    ...overrides,
  };
}

describe("S-259-11a Setup and Overview agree on doctor text", () => {
  it("renders the same five step labels on Overview and Setup", () => {
    const overview = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          doctor: { kind: "done", report: doctorNotEnforcingReport(), checkedAt: NOW },
        })}
      />,
    );
    for (const label of SETUP_STEP_LABELS) {
      expect(overview).toContain(label);
    }
    const setup = renderToStaticMarkup(<SetupScreen {...setupScreenProps()} />);
    for (const label of SETUP_STEP_LABELS) {
      expect(setup).toContain(label);
    }
    expect(SETUP_COPY).toEqual(SETUP_COPY_FROM_ENFORCE);
  });

  it("links step 5 to Setup while it is open, and shows the checked time there or in the closed line", () => {
    const open = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          doctor: {
            kind: "done",
            report: doctorNotEnforcingReport(),
            checkedAt: NOW - 9 * 3600_000,
          },
        })}
      />,
    );
    expect(open).toContain(textHtml("Not enforcing yet: holds warn but don't block"));
    expect(open).toMatch(/<a[^>]*href="\/setup"[^>]*>Open Setup<\/a>/);
    expect(open).toContain("Checked 2026-12-28 03:00 UTC");
    expect(open).toContain("Second key (optional):");

    const closed = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          doctor: {
            kind: "done",
            report: doctorOkReport(),
            checkedAt: NOW - 9 * 3600_000,
          },
        })}
      />,
    );
    expect(closed).toContain("5 of 5 done. Checked 2026-12-28 03:00 UTC.");
    expect(closed).not.toContain('href="/setup"');
  });

  it("keeps a 5 of 5 Setup open and names no optional item left while people or keys failed or are loading", () => {
    const peopleDone: PersonEntry[] = [
      {
        person_id: PERSON_A,
        roles: ["admin"],
        added_at: "2026-12-20T12:00:00Z",
        github_login: "alice",
        github_id: 42,
        link_status: "linked",
        linked_at: "2026-12-20T12:00:00Z",
        added_by_proposal_id: null,
        open_invite_expires_at: null,
      },
      {
        person_id: PERSON_B,
        roles: ["member"],
        added_at: "2026-12-20T12:00:00Z",
        github_login: "bob",
        github_id: 43,
        link_status: "linked",
        linked_at: "2026-12-20T13:00:00Z",
        added_by_proposal_id: null,
        open_invite_expires_at: null,
      },
    ];
    const keysDone = [key(), key({ credential_id: "KeyTwo" })];
    const base = loadedReads({
      doctor: { kind: "done", report: doctorOkReport(), checkedAt: NOW },
      people: { data: peopleDone, error: null, settled: true },
      keys: { data: keysDone, error: null, settled: true },
    });
    const cases: Array<[string, Partial<OverviewReads>, string]> = [
      [
        "people failed",
        { people: { data: undefined, error: "The gate had an error.", settled: true } },
        "Couldn't check",
      ],
      [
        "keys failed",
        { keys: { data: undefined, error: "The gate had an error.", settled: true } },
        "Couldn't check",
      ],
      [
        "people loading",
        { people: { data: undefined, error: null, settled: false } },
        "Checking…",
      ],
      [
        "keys loading",
        { keys: { data: undefined, error: null, settled: false } },
        "Checking…",
      ],
    ];
    for (const [name, overrides, expected] of cases) {
      const html = renderToStaticMarkup(
        <OverviewScreen session={SESSION} reads={{ ...base, ...overrides }} />,
      );
      expect(detailsIsOpen(html), name).toBe(true);
      expect(html, name).not.toContain("Optional left");
      expect(html, name).toContain(textHtml(expected));
    }
  });

  it("shows the same text as Setup for each doctor answer", () => {
    const reports: Array<[string, DoctorReport, SetupScreenProps["enforce"]]> = [
      [
        "done",
        doctorOkReport(),
        {
          kind: "done",
          state: { kind: "done", findings: doctorOkReport().findings },
        },
      ],
      [
        "not-enforcing",
        doctorNotEnforcingReport(),
        {
          kind: "done",
          state: {
            kind: "not-enforcing",
            findings: doctorNotEnforcingReport().findings.slice(1),
          },
        },
      ],
      [
        "not-pinned",
        {
          schema: "mc-doctor-report-v1",
          findings: [
            finding({ id: "MC-D-002", target: "acme/app@main", status: "ok" }),
            finding({ id: "MC-D-003", target: "acme/app@main", status: "finding" }),
          ],
        },
        {
          kind: "done",
          state: {
            kind: "not-pinned",
            findings: [
              finding({ id: "MC-D-002", target: "acme/app@main", status: "ok" }),
              finding({ id: "MC-D-003", target: "acme/app@main", status: "finding" }),
            ],
          },
        },
      ],
      [
        "couldnt-check",
        {
          schema: "mc-doctor-report-v1",
          findings: [
            finding({ id: "MC-D-002", target: "acme/app@main", status: "unknown" }),
            finding({ id: "MC-D-003", target: "acme/app@main", status: "unknown" }),
          ],
        },
        {
          kind: "done",
          state: {
            kind: "couldnt-check",
            findings: [
              finding({ id: "MC-D-002", target: "acme/app@main", status: "unknown" }),
              finding({ id: "MC-D-003", target: "acme/app@main", status: "unknown" }),
            ],
          },
        },
      ],
      [
        "cannot-enforce",
        {
          schema: "mc-doctor-report-v1",
          findings: [
            finding({
              id: "MC-D-011",
              target: "acme/app",
              status: "finding",
              evidence: "private repo on a Free plan org",
              fix: "Upgrade the org to GitHub Team.",
            }),
          ],
        },
        {
          kind: "done",
          state: {
            kind: "cannot-enforce",
            finding: finding({
              id: "MC-D-011",
              target: "acme/app",
              status: "finding",
              evidence: "private repo on a Free plan org",
              fix: "Upgrade the org to GitHub Team.",
            }),
          },
        },
      ],
    ];
    for (const [name, report, enforce] of reports) {
      const overview = renderToStaticMarkup(
        <OverviewScreen
          session={SESSION}
          reads={loadedReads({ doctor: { kind: "done", report, checkedAt: NOW } })}
        />,
      );
      const setup = renderToStaticMarkup(<SetupScreen {...setupScreenProps({ enforce })} />);
      const state = enforce.kind === "done" ? enforce.state : null;
      expect(state, name).not.toBeNull();
      const headline = enforceHeadline(state!);
      expect(setup, name).toContain(textHtml(headline));
      expect(overview, name).toContain(textHtml(headline));
    }
  });
});

describe("S-259-11b Needs you rows", () => {
  it("shows 100 with and without a cursor and only the newest five rows", () => {
    const hundred = Array.from({ length: 100 }, (_, index) => heldPR(index + 1, `PR ${index + 1}`));
    const withCursor = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          held: { data: { items: hundred, nextCursor: "cur" }, error: null, settled: true },
        })}
      />,
    );
    expect(withCursor).toContain("100+ pull requests need a decision");
    expect(withCursor).toContain('href="/prs"');
    expect(withCursor).toContain("See all");
    expect((withCursor.match(/data-testid="pr-row-reason"/g) ?? []).length).toBe(5);

    const noCursor = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          held: { data: { items: hundred, nextCursor: null }, error: null, settled: true },
        })}
      />,
    );
    expect(noCursor).toContain("100 pull requests need a decision");
  });

  it("shows 100 changes with and without a cursor", () => {
    const hundred = Array.from({ length: 100 }, (_, index) =>
      pendingChange({
        proposal_id: `prp_${String(index).padStart(32, "0")}`,
        approve_url: `/proposals/prp_${String(index).padStart(32, "0")}`,
      }),
    );
    const withCursor = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          changes: { data: { items: hundred, nextCursor: "cur" }, error: null, settled: true },
        })}
      />,
    );
    expect(withCursor).toContain("100+ changes need approval");
    expect(withCursor).toContain("See all");
    expect(withCursor).toContain('href="/policy"');
    const noCursor = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          changes: { data: { items: hundred, nextCursor: null }, error: null, settled: true },
        })}
      />,
    );
    expect(noCursor).toContain("100 changes need approval");
  });

  it("shows hints only for the row's own decision and greys a button this person can't sign", () => {
    const item = heldPR(7, "Edit CI", "decision-new");
    const olderHint = explain({
      decision_id: "decision-old",
      viewer: "can_sign",
    });
    const noHint = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          held: { data: { items: [item], nextCursor: null }, error: null, settled: true },
          hints: { "decision-old": olderHint },
        })}
      />,
    );
    expect(noHint).not.toContain("You can release it.");
    expect(noHint).not.toContain("Needs 1 person to release it.");

    const blockedHint = explain({
      decision_id: "decision-new",
      viewer: "worked_on_pr",
    });
    const blocked = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          held: { data: { items: [item], nextCursor: null }, error: null, settled: true },
          hints: { "decision-new": blockedHint },
        })}
      />,
    );
    expect(blocked).toContain(
      "Needs 1 person to release it. You worked on this pull request, so someone else has to release it.",
    );
    expect(blocked).toMatch(
      /<a[^>]*class="button button-secondary"[^>]*aria-label="Review app #7"/,
    );

    const canSign = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          held: { data: { items: [item], nextCursor: null }, error: null, settled: true },
          hints: {
            "decision-new": explain({ decision_id: "decision-new", viewer: "can_sign" }),
          },
        })}
      />,
    );
    expect(canSign).toContain("Needs 1 person to release it. You can release it.");
    expect(canSign).toMatch(
      /<a[^>]*class="button button-primary"[^>]*aria-label="Review app #7"/,
    );
  });

  it("words change rows, already approved, and non-admin blockers", () => {
    const change = pendingChange({
      quorum: { required_people: 2, approved_people: 1, satisfied: false },
    });
    const adminHtml = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          changes: { data: { items: [change], nextCursor: null }, error: null, settled: true },
          approvals: {
            [change.proposal_id]: [
              {
                person_id: PERSON_A,
                credential_id: "KeyOne",
                signed_at: "2026-12-22T12:00:00Z",
                seq: 4,
              },
            ],
          },
        })}
      />,
    );
    expect(adminHtml).toContain("May loosen the gate.");
    expect(adminHtml).toContain("1 of 2 people approved");
    expect(adminHtml).toContain(textHtml("You've approved it. Waiting for someone else."));
    expect(adminHtml).toContain("Review change");
    expect(adminHtml).toMatch(/class="button button-secondary"[^>]*>Review change</);
    expect(adminHtml).toContain(`href="/proposals/${change.proposal_id}"`);

    const egress = pendingChange({
      proposal_id: "prp_" + "d".repeat(32),
      effect: { kind: "loosening", egress: true, waits: false, delay_seconds: 0 },
      approve_url: "/proposals/prp_" + "d".repeat(32),
    });
    const egressHtml = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          changes: { data: { items: [egress], nextCursor: null }, error: null, settled: true },
        })}
      />,
    );
    expect(egressHtml).toContain("Sends code or keys somewhere new.");

    const memberHtml = renderToStaticMarkup(
      <OverviewScreen
        session={MEMBER_SESSION}
        reads={loadedReads({
          changes: { data: { items: [change], nextCursor: null }, error: null, settled: true },
        })}
      />,
    );
    expect(memberHtml).toContain("An admin has to approve this.");
    expect(memberHtml).toContain("View change");
    expect(memberHtml).toMatch(/class="button button-secondary"[^>]*>View change</);
  });
});

describe("S-259-11d Overview health and activity on screen", () => {
  it("renders a collapsed Healthy line, a grey AI line and an open unhealthy row", () => {
    const healthy = renderToStaticMarkup(
      <OverviewScreen session={SESSION} reads={loadedReads()} />,
    );
    expect(healthy).toContain("Healthy");
    expect(healthy).toContain("acme/app");
    expect(healthy).toContain("Checked 2026-12-28 12:00 UTC");
    expect(healthy).toContain("No AI checks in the rules");
    expect(healthy).not.toContain("GitHub App and signer:");

    const unhealthy = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        liveStatus="unhealthy"
        reads={loadedReads()}
      />,
    );
    expect(unhealthy).toContain(textHtml(LIVE_UNHEALTHY_MESSAGE));
    expect(unhealthy).toContain("Event log:");
    expect(unhealthy).not.toContain("<strong>Healthy</strong>");

    const failedAi = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          policy: {
            data: (() => {
              const view = policyView();
              return {
                ...view,
                policy: {
                  ...view.policy,
                  checks: [
                    { id: "review", kind: "llm", mode: "required", weight: 1, class_weights: null },
                  ] as unknown as PolicyDocument["checks"],
                },
              };
            })(),
            error: null,
            settled: true,
          },
          events: {
            data: {
              events: [
                {
                  v: 1,
                  org: "acme",
                  seq: 9,
                  at: new Date(NOW - 12 * 60_000).toISOString(),
                  type: "run.recorded",
                  actor: "mc_worker",
                  subject: "d1",
                  writer: "mc_worker",
                  payload: { check: "review", outcome: "error", provider: "", error: "run_lost" },
                  prev_hash: "a",
                  hash: "b",
                },
              ],
              head: 9,
            },
            error: null,
            settled: true,
          },
        })}
      />,
    );
    expect(failedAi).toContain(textHtml("The last AI check couldn't finish (run_lost)"));
    expect(failedAi).not.toContain("<strong>Healthy</strong>");
  });

  it("shows an old doctor checked time and an absolute time for the last AI check on screen", () => {
    const oldDoctor = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          doctor: { kind: "done", report: doctorOkReport(), checkedAt: NOW - 9 * 3600_000 },
        })}
      />,
    );
    expect(oldDoctor).toContain("<strong>Healthy</strong>");
    expect(oldDoctor).toContain("acme/app");
    expect(oldDoctor).toContain("Checked 2026-12-28 03:00 UTC");

    const withAi = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          policy: {
            data: (() => {
              const view = policyView();
              return {
                ...view,
                policy: {
                  ...view.policy,
                  checks: [
                    { id: "review", kind: "llm", mode: "required", weight: 1, class_weights: null },
                  ] as unknown as PolicyDocument["checks"],
                },
              };
            })(),
            error: null,
            settled: true,
          },
          events: {
            data: {
              events: [
                {
                  v: 1,
                  org: "acme",
                  seq: 9,
                  at: new Date(NOW - 12 * 60_000).toISOString(),
                  type: "run.recorded",
                  actor: "mc_worker",
                  subject: "d1",
                  writer: "mc_worker",
                  payload: { check: "review", outcome: "pass", provider: "" },
                  prev_hash: "a",
                  hash: "b",
                },
              ],
              head: 9,
            },
            error: null,
            settled: true,
          },
        })}
      />,
    );
    expect(withAi).toContain("Last AI check finished 2026-12-28 11:48 UTC");
    expect(withAi).not.toContain("just now");
    expect(withAi).not.toContain("12 min ago");
  });

  it("shows activity rows, hostile text escaped, and the empty texts", () => {
    const events = [
      {
        v: 1,
        org: "acme",
        seq: 3,
        at: "2026-12-28T11:55:00Z",
        type: "person.github_linked",
        actor: "app",
        subject: "per_c",
        writer: "mc_app",
        payload: { github_login: "<b>carol</b>" },
        prev_hash: "a",
        hash: "b",
      },
      {
        v: 1,
        org: "acme",
        seq: 2,
        at: "2026-12-28T11:50:00Z",
        type: "credential.counter_regression",
        actor: "app",
        subject: "KeyOne",
        writer: "mc_app",
        payload: { credential_id: "KeyOne", person_id: PERSON_A },
        prev_hash: "a",
        hash: "b",
      },
    ];
    const html = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          people: {
            data: [
              {
                person_id: PERSON_A,
                roles: ["admin"],
                added_at: "2026-12-20T12:00:00Z",
                github_login: "alice",
                github_id: 42,
                link_status: "linked",
                linked_at: "2026-12-20T12:00:00Z",
                added_by_proposal_id: null,
                open_invite_expires_at: null,
              },
            ],
            error: null,
            settled: true,
          },
          keys: { data: [key()], error: null, settled: true },
          events: { data: { events, head: 3 }, error: null, settled: true },
        })}
      />,
    );
    expect(html).not.toContain("&lt;b&gt;carol&lt;/b&gt;");
    expect(html).not.toContain("<b>carol</b>");
    expect(html).toContain("A person linked GitHub");
    expect(html).toContain("A key of alice sent an old counter. It may have been copied.");
    expect(html).toContain("Open activity log");
    expect(html).toContain('href="/audit"');

    const noRows = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          events: { data: { events: [], head: 5 }, error: null, settled: true },
        })}
      />,
    );
    expect(noRows).toContain("Nothing to show from the last 100 events.");
    const first = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          events: { data: { events: [], head: 0 }, error: null, settled: true },
        })}
      />,
    );
    expect(first).toContain("No activity yet.");
  });
});

describe("S-366-10 Home rows follow the list's state table", () => {
  it("S-366-10a shows the loading line and no count while the held read is pending", () => {
    const html = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({ held: { data: undefined, error: null, settled: false } })}
      />,
    );
    expect(html).toContain("Loading Home…");
    expect(html).not.toContain("pull request");
    expect(html).not.toContain("Nothing needs you");
  });

  it("S-366-10b shows the error banner and never nothing needs you when the first read fails", () => {
    const html = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          held: { data: undefined, error: "The gate had an error.", settled: true, stale: true },
        })}
      />,
    );
    expect(html).toContain("The gate had an error.");
    expect(html).not.toContain("Nothing needs you");
    expect(html).not.toContain("Nothing needs a decision");
  });

  it("S-366-10c keeps rows and the stale note on a failed refresh, and never nothing needs you", () => {
    const html = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          held: {
            data: { items: [heldPR()], nextCursor: null },
            error: "The gate had an error.",
            settled: true,
            stale: true,
          },
        })}
      />,
    );
    expect(html).toContain("Edit CI");
    expect(html).toContain("Couldn&#x27;t refresh. This may be out of date. Use Refresh.");
    expect(html).not.toContain("Nothing needs you");
  });

  it("S-366-10d leaves the block when a row is denied or has a newer version", () => {
    const denied = prSummary({
      ...heldPR(),
      decision: { ...heldPR().decision, deny_state: "stops" },
      denied_by: { people: [PERSON_B], needed: 1, reason: "No." },
    });
    const outdated = prSummary({ ...heldPR(), outdated_by: "pull_request" });
    for (const item of [denied, outdated]) {
      const html = renderToStaticMarkup(
        <OverviewScreen
          session={SESSION}
          reads={loadedReads({
            held: { data: { items: [item], nextCursor: null }, error: null, settled: true },
          })}
        />,
      );
      expect(html).not.toContain("pull request needs a decision");
      expect(html).not.toContain("pull requests need a decision");
      expect(html).not.toContain("Review app #7");
      expect(html).toContain("Nothing needs you.");
    }
  });

  it("S-366-10d never says nothing needs you while another pull request holds the decision", () => {
    const denied = {
      decision: { ...heldPR().decision, deny_state: "stops" as const },
      denied_by: { people: [PERSON_B], needed: 1, reason: "No." },
    };
    for (const outdated_by of ["pull_request", "rules"] as const) {
      for (const own of [{}, denied]) {
        const item = prSummary({ ...heldPR(), ...own, outdated_by, decided_in_pr: 9 });
        const html = renderToStaticMarkup(
          <OverviewScreen
            session={SESSION}
            reads={loadedReads({
              held: { data: { items: [item], nextCursor: null }, error: null, settled: true },
            })}
          />,
        );
        expect(html).not.toContain("Nothing needs you");
        expect(html).not.toContain("needs a decision");
      }
    }
  });

  it("S-366-10e recent activity says passed, never passed its checks", () => {
    const html = renderToStaticMarkup(
      <OverviewScreen
        session={SESSION}
        reads={loadedReads({
          events: {
            data: {
              events: [
                {
                  v: 1,
                  org: "acme",
                  seq: 1,
                  at: "2026-12-28T11:55:00Z",
                  type: "decision.recorded",
                  actor: "app",
                  subject: "d".repeat(64),
                  writer: "mc_app",
                  payload: { outcome: "approved", passes: true, deny: "none" },
                  prev_hash: "a",
                  hash: "b",
                },
              ],
              head: 1,
            },
            error: null,
            settled: true,
          },
        })}
      />,
    );
    expect(html).toContain("A pull request passed");
    expect(html).not.toContain("passed its checks");
  });
});

async function answerExact(
  gate: FakeGate,
  path: string,
  value: unknown,
  status = 200,
): Promise<void> {
  await gate.request(path).json(value, status);
}

async function answerProblem(
  gate: FakeGate,
  path: string,
  status: number,
  code: string,
): Promise<void> {
  await gate.request(path).problem(status, code);
}

async function answerBase(
  gate: FakeGate,
  values: {
    held?: unknown;
    changes?: unknown;
    keys?: unknown;
    policy?: unknown;
    doctor?: unknown;
  } = {},
): Promise<void> {
  await answerExact(gate, HELD_URL, values.held ?? { items: [], next_cursor: null });
  await answerExact(gate, CHANGES_URL, values.changes ?? { items: [], next_cursor: null });
  await answerExact(gate, "/keys", values.keys ?? { items: [key()] });
  await answerExact(gate, "/policy", values.policy ?? policyView());
  await flushGate();
  const doctor = gate.pending.find((request) => request.path.startsWith("/doctor"));
  if (doctor) {
    await doctor.json(values.doctor ?? doctorOkReport());
  }
}

describe("S-259-11c one failing source leaves the rest working", () => {
  let gate: FakeGate | null = null;

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
  });

  afterEach(async () => {
    if (gate) {
      await gate.close();
      gate = null;
    }
    vi.useRealTimers();
  });

  const sources = [
    { name: "held PRs", key: "held", path: HELD_URL, requestPath: HELD_URL },
    { name: "changes", key: "changes", path: CHANGES_URL, requestPath: CHANGES_URL },
    { name: "policy", key: "policy", path: "/policy", requestPath: "/policy" },
    { name: "people", key: "people", path: "/people", requestPath: "/people" },
    { name: "keys", key: "keys", path: "/keys", requestPath: "/keys" },
    { name: "events", key: "events", path: "/events", requestPath: "/events?after=0&limit=1" },
    { name: "doctor", key: "doctor", path: "/doctor", requestPath: "/doctor" },
  ] as const;

  for (const source of sources) {
    for (const mode of ["500", "drop", "403"] as const) {
      it(`${source.name} ${mode}: its error shows, the others still show data, no sign-out`, async () => {
        gate = new FakeGate();
        if (source.key === "people") {
          gate.holdPeople = true;
        }
        if (source.key === "events") {
          gate.holdEvents = true;
        }
        await gate.open("/");
        const g = gate;
        const fail = async (path: string, prefix = false) => {
          const request = prefix
            ? g.pending.find((item) => item.path.startsWith(path))
            : g.waiting(path)[0];
          expect(request, `${source.name} ${mode} request`).toBeTruthy();
          if (mode === "500") {
            await request!.problem(500, "internal");
          } else if (mode === "403") {
            await request!.problem(403, "forbidden");
          } else {
            await request!.drop();
          }
        };

        if (source.key !== "held") {
          await answerExact(g, HELD_URL, { items: [], next_cursor: null });
        } else {
          await fail(HELD_URL);
        }
        if (source.key !== "changes") {
          await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
        } else {
          await fail(CHANGES_URL);
        }
        if (source.key !== "keys") {
          await answerExact(g, "/keys", { items: [key()] });
        } else {
          await fail("/keys");
        }
        if (source.key !== "people") {
          // people auto-answers unless held
        } else {
          await fail("/people");
        }
        if (source.key !== "policy") {
          await answerExact(g, "/policy", policyView());
        } else {
          await fail("/policy");
        }
        if (source.key !== "events") {
          // events auto-answers head 5
        } else {
          await fail("/events?after=0&limit=1");
          await fail("/events?after=0&limit=1");
          // useOverview's readEvents probe fails on the first request; the feed's
          // head probe may also be pending.
          for (const extra of [...g.waiting("/events?after=0&limit=1")]) {
            await extra.drop();
          }
        }
        await flushGate();
        const doctor = g.pending.find((request) => request.path.startsWith("/doctor"));
        if (source.key !== "doctor") {
          if (doctor) {
            await doctor.json(doctorOkReport());
          }
        } else if (doctor) {
          if (mode === "500") {
            await doctor.problem(500, "internal");
          } else if (mode === "403") {
            await doctor.problem(403, "forbidden");
          } else {
            await doctor.drop();
          }
        }
        await flushGate();

        expect(byTestId(g.page, TEST_IDS.overview), `${source.name} loaded`).not.toBeNull();
        expect(byTestId(g.page, TEST_IDS.overviewLoading)).toBeNull();
        expect(byTestId(g.page, TEST_IDS.signInButton)).toBeNull();
        const visible = () => visibleText(g.page);
        expect(visible()).toContain("alice");
        // Other blocks still show their data.
        if (source.key === "held" || source.key === "changes") {
          // A failed list never shows "Nothing needs you".
          expect(visible()).not.toContain("Nothing needs you");
        } else {
          expect(visible()).toContain("Nothing needs you");
        }
        const setupBlock = byTestId(g.page, TEST_IDS.overviewSetup);
        expect(setupBlock).not.toBeNull();
        expect(byTestId(g.page, TEST_IDS.overviewHealth)).not.toBeNull();
        expect(byTestId(g.page, TEST_IDS.overviewActivity)).not.toBeNull();
        if (source.key !== "events") {
          expect(visible()).toContain("Nothing to show from the last 100 events.");
        }
        if (source.key === "people" || source.key === "keys") {
          expect(setupDetails(setupBlock!).hasAttribute("open"), `${source.name} Setup open`).toBe(
            true,
          );
          expect(summaryText(setupBlock!)).not.toContain("Optional left");
        }

        const expected =
          source.key === "people" || source.key === "keys"
            ? mode === "403"
              ? "Your role can't see this."
              : "Couldn't check"
            : mode === "403"
              ? "Your role can't see this."
              : mode === "500"
                ? "The gate had an error."
                : "Can't reach the gate.";
        expect(visible()).toContain(expected);
      });
    }
  }

  it("shows one error banner and no blocks or overview id when all six reads fail", async () => {
    gate = new FakeGate();
    const g = gate;
    g.holdEvents = true;
    g.holdPeople = true;
    await g.open("/");
    await g.request(HELD_URL).problem(500, "internal");
    await g.request(CHANGES_URL).problem(500, "internal");
    await g.request("/keys").problem(500, "internal");
    await g.request("/policy").problem(500, "internal");
    await g.request("/people").problem(500, "internal");
    for (const request of [...g.waiting("/events?after=0&limit=1")]) {
      await request.problem(500, "internal");
    }
    await flushGate();
    expect(byTestId(g.page, TEST_IDS.errorBanner)).not.toBeNull();
    expect(byTestId(g.page, TEST_IDS.overview)).toBeNull();
    expect(byTestId(g.page, TEST_IDS.overviewLoading)).toBeNull();
    expect(byTestId(g.page, TEST_IDS.overviewNeeds)).toBeNull();
    expect(byTestId(g.page, TEST_IDS.overviewSetup)).toBeNull();
    expect(byTestId(g.page, TEST_IDS.overviewHealth)).toBeNull();
    expect(byTestId(g.page, TEST_IDS.overviewActivity)).toBeNull();
    expect(g.page.textContent).not.toContain("Needs you");
  });

  it("signs out on a 401", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/");
    await g.request(HELD_URL).problem(401, "unauthenticated");
    expect(byTestId(g.page, TEST_IDS.signInButton)).not.toBeNull();
    expect(byTestId(g.page, TEST_IDS.overview)).toBeNull();
  });

  it("marks the event log unhealthy when a read returns chain_invalid", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/");
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await g.request(CHANGES_URL).problem(500, "chain_invalid");
    await answerExact(g, "/keys", { items: [key()] });
    await answerExact(g, "/policy", policyView());
    await flushGate();
    const doctor = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctor) {
      await doctor.json(doctorOkReport());
    }
    await flushGate();
    expect(g.text).toContain(LIVE_UNHEALTHY_MESSAGE);
    expect(g.text).toContain("Event log:");
  });

  it("keeps the event-log warning until the source that reported chain_invalid answers successfully", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/");
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await g.request(CHANGES_URL).problem(500, "chain_invalid");
    await answerExact(g, "/keys", { items: [key()] });
    await answerExact(g, "/policy", policyView());
    await flushGate();
    const doctor = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctor) {
      await doctor.json(doctorOkReport());
    }
    await flushGate();
    expect(g.text).toContain(LIVE_UNHEALTHY_MESSAGE);

    // Refresh: changes now fails with a plain 500, which proves nothing about the chain.
    await g.act(() => click(byTestId(g.page, TEST_IDS.overviewRefreshButton)));
    await flushGate();
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await g.request(CHANGES_URL).problem(500, "internal");
    await answerExact(g, "/keys", { items: [key()] });
    await answerExact(g, "/policy", policyView());
    await flushGate();
    const doctorAgain = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctorAgain) {
      await doctorAgain.json(doctorOkReport());
    }
    await flushGate();
    expect(byTestId(g.page, TEST_IDS.errorBanner)).not.toBeNull();
    expect(g.text).toContain(LIVE_UNHEALTHY_MESSAGE);
    expect(g.text).toContain("Event log:");
    expect(g.text).not.toContain("Healthy · acme/app");

    // The next Refresh answers changes successfully, which clears the warning.
    await g.act(() => click(byTestId(g.page, TEST_IDS.overviewRefreshButton)));
    await flushGate();
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g, "/keys", { items: [key()] });
    await answerExact(g, "/policy", policyView());
    await flushGate();
    const doctorThird = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctorThird) {
      await doctorThird.json(doctorOkReport());
    }
    await flushGate();
    expect(g.text).not.toContain(LIVE_UNHEALTHY_MESSAGE);
    expect(g.text).toContain("Healthy · acme/app");
  });
});

describe("S-259-11d Overview health from a chain_invalid read and an unhealthy feed", () => {
  let gate: FakeGate | null = null;

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
  });

  afterEach(async () => {
    if (gate) {
      await gate.close();
      gate = null;
    }
    vi.useRealTimers();
  });

  it("shows the red event-log row when the live feed ends unhealthy", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/");
    await answerBase(g, { doctor: doctorOkReport() });
    await flushGate();
    expect(g.text).not.toContain(LIVE_UNHEALTHY_MESSAGE);
    await g.feedError("chain_invalid");
    await flushGate();
    expect(g.text).toContain(LIVE_UNHEALTHY_MESSAGE);
    expect(g.text).toContain("Event log:");
  });
});

describe("S-259-11e refresh, check again and live refetch", () => {
  let gate: FakeGate | null = null;

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
  });

  afterEach(async () => {
    if (gate) {
      await gate.close();
      gate = null;
    }
    vi.useRealTimers();
  });

  it("refetches the six reads and row hints on a live event, not doctor", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/");
    const item = heldPR(7, "Live row");
    await answerBase(g, {
      held: { items: [item], next_cursor: null },
      doctor: doctorOkReport(),
    });
    await flushGate();
    const explainReq = g.pending.find((request) => request.path === "/prs/acme/app/7/explain");
    expect(explainReq, "hint read").toBeTruthy();
    await explainReq!.json(explain());
    expect(g.text).toContain("5 of 5 done");

    // A live event refetches the six reads and the hints, and never doctor.
    await g.event("decision.recorded", (ms) => vi.advanceTimersByTimeAsync(ms));
    expect(g.waiting(HELD_URL)).toHaveLength(1);
    expect(g.waiting(CHANGES_URL)).toHaveLength(1);
    expect(g.waiting("/policy")).toHaveLength(1);
    expect(g.waiting("/keys")).toHaveLength(1);
    expect(g.waiting("/events?after=0&limit=1")).toHaveLength(0);
    expect(g.pending.some((request) => request.path.startsWith("/doctor"))).toBe(false);

    await answerExact(g, HELD_URL, { items: [item], next_cursor: null });
    await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g, "/keys", { items: [key()] });
    await answerExact(g, "/policy", policyView());
    await flushGate();
    const hintAgain = g.pending.find((request) => request.path === "/prs/acme/app/7/explain");
    expect(hintAgain, "hint read after live event").toBeTruthy();
    await hintAgain!.json(explain({ viewer: "can_sign" }));
    expect(g.pending.some((request) => request.path.startsWith("/doctor"))).toBe(false);
  });

  it("runs doctor on Refresh and Check again", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/");
    await answerBase(g, { doctor: doctorNotEnforcingReport() });
    await flushGate();
    expect(g.text).toContain("Not enforcing yet: holds warn but don't block");
    const checkButton = byTestId(g.page, TEST_IDS.overviewCheckButton);
    expect(checkButton).not.toBeNull();

    // Check again runs doctor.
    await g.act(() => click(checkButton));
    await flushGate();
    const doctorAgain = g.pending.find((request) => request.path.startsWith("/doctor"));
    expect(doctorAgain, "doctor after Check again").toBeTruthy();
    await doctorAgain!.json(doctorOkReport());
    await flushGate();
    expect(g.text).toContain("5 of 5 done");

    // Refresh also runs doctor.
    const refresh = byTestId(g.page, TEST_IDS.overviewRefreshButton);
    await g.act(() => click(refresh));
    await flushGate();
    expect(g.pending.some((request) => request.path.startsWith("/doctor"))).toBe(true);
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g, "/keys", { items: [key()] });
    await answerExact(g, "/policy", policyView());
    await flushGate();
    const refreshDoctor = g.pending.find((request) => request.path.startsWith("/doctor"));
    expect(refreshDoctor, "doctor after Refresh").toBeTruthy();
    await refreshDoctor!.json(doctorOkReport());
    await flushGate();
  });

  it("ignores a late old answer and keeps data on failed refetches", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/");
    await answerBase(g, {
      held: { items: [heldPR(1, "First title")], next_cursor: null },
      doctor: doctorOkReport(),
    });
    await flushGate();
    const hintReq = g.pending.find((request) => request.path === "/prs/acme/app/1/explain");
    if (hintReq) {
      await hintReq.json(explain({ decision_id: "d".repeat(64) }));
    }
    expect(g.text).toContain("First title");

    // Refresh starts an older request, then a live event starts a newer one.
    await g.act(() => click(byTestId(g.page, TEST_IDS.overviewRefreshButton)));
    await flushGate();
    const older = g.request(HELD_URL);
    await g.event("decision.recorded", (ms) => vi.advanceTimersByTimeAsync(ms));
    const allHeld = g.waiting(HELD_URL);
    expect(allHeld.length).toBe(2);
    const newer = allHeld[1]!;
    await newer.json({ items: [heldPR(2, "Newer title")], next_cursor: null });
    await older.json({ items: [heldPR(3, "Older title")], next_cursor: null });
    await flushGate();
    expect(g.text).toContain("Newer title");
    expect(g.text).not.toContain("Older title");
    // Drain the rest of those loads so later clicks are not confused.
    for (const path of [CHANGES_URL, "/keys", "/policy"]) {
      for (const request of [...g.waiting(path)]) {
        if (path === CHANGES_URL) {
          await request.json({ items: [], next_cursor: null });
        } else if (path === "/keys") {
          await request.json({ items: [key()] });
        } else {
          await request.json(policyView());
        }
      }
    }
    await flushGate();
    for (const request of g.pending.filter((item) => item.path.startsWith("/doctor"))) {
      await request.json(doctorOkReport());
    }
    for (const request of [...g.pending.filter((item) => item.path.includes("/explain"))]) {
      await request.drop();
    }
    await flushGate();

    // A failed live refetch keeps the data and shows no error banner.
    const errorBannerBefore = byTestId(g.page, TEST_IDS.errorBanner);
    expect(errorBannerBefore).toBeNull();
    await g.event("decision.recorded", (ms) => vi.advanceTimersByTimeAsync(ms));
    await answerProblem(g, HELD_URL, 500, "internal");
    await answerProblem(g, CHANGES_URL, 500, "internal");
    for (const request of [...g.waiting("/keys")]) {
      await request.problem(500, "internal");
    }
    for (const request of [...g.waiting("/policy")]) {
      await request.problem(500, "internal");
    }
    await flushGate();
    for (const request of [...g.pending.filter((item) => item.path.includes("/explain"))]) {
      await request.drop();
    }
    await flushGate();
    expect(g.text).toContain("Newer title");
    expect(byTestId(g.page, TEST_IDS.errorBanner)).toBeNull();

    // A failed Refresh keeps the data and shows the error.
    await g.act(() => click(byTestId(g.page, TEST_IDS.overviewRefreshButton)));
    await flushGate();
    await answerProblem(g, HELD_URL, 500, "internal");
    await answerProblem(g, CHANGES_URL, 500, "internal");
    for (const request of [...g.waiting("/keys")]) {
      await request.problem(500, "internal");
    }
    for (const request of [...g.waiting("/policy")]) {
      await request.problem(500, "internal");
    }
    await flushGate();
    for (const request of g.pending.filter((item) => item.path.startsWith("/doctor"))) {
      await request.json(doctorOkReport());
    }
    await flushGate();
    expect(g.text).toContain("Newer title");
    expect(byTestId(g.page, TEST_IDS.errorBanner)).not.toBeNull();
  });

  it("says Couldn't check beside the second key when Refresh of keys fails alone", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/");
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g, "/keys", { items: [key(), key({ credential_id: "KeyTwo" })] });
    await answerExact(g, "/policy", policyView());
    await flushGate();
    const doctor = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctor) {
      await doctor.json(doctorNotEnforcingReport());
    }
    await flushGate();
    const setupBlock = () => byTestId(g.page, TEST_IDS.overviewSetup)!;
    const setupText = () => visibleText(setupBlock());
    expect(setupDetails(setupBlock()).hasAttribute("open")).toBe(true);
    expect(setupText()).toContain("2 active keys");
    expect(setupText()).not.toContain("Couldn't check (last known");

    await g.act(() => click(byTestId(g.page, TEST_IDS.overviewRefreshButton)));
    await flushGate();
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g, "/policy", policyView());
    await g.request("/keys").problem(500, "internal");
    await flushGate();
    const doctorAgain = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctorAgain) {
      await doctorAgain.json(doctorNotEnforcingReport());
    }
    await flushGate();
    expect(setupDetails(setupBlock()).hasAttribute("open")).toBe(true);
    expect(setupText()).toContain("Couldn't check (last known: 2 active keys)");
  });

  it("says Couldn't check beside the second person when Refresh of people fails alone", async () => {
    gate = new FakeGate();
    const g = gate;
    g.holdPeople = true;
    await g.open("/");
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g, "/keys", { items: [key()] });
    await answerExact(g, "/policy", policyView());
    await g
      .request("/people")
      .json({
        items: [
          {
            person_id: PERSON_B,
            roles: ["member"],
            added_at: "2026-12-20T12:00:00Z",
            github_login: "bob",
            github_id: 43,
            link_status: "linked",
            linked_at: "2026-12-20T13:00:00Z",
            added_by_proposal_id: null,
            open_invite_expires_at: null,
          },
        ],
      });
    await flushGate();
    const doctor = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctor) {
      await doctor.json(doctorNotEnforcingReport());
    }
    await flushGate();
    const setupBlock = () => byTestId(g.page, TEST_IDS.overviewSetup)!;
    const setupText = () => visibleText(setupBlock());
    expect(setupDetails(setupBlock()).hasAttribute("open")).toBe(true);
    expect(setupText()).toContain("bob is on the gate");
    expect(setupText()).not.toContain("Couldn't check (last known");

    await g.act(() => click(byTestId(g.page, TEST_IDS.overviewRefreshButton)));
    await flushGate();
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g, "/keys", { items: [key()] });
    await answerExact(g, "/policy", policyView());
    await g.request("/people").problem(500, "internal");
    await flushGate();
    const doctorAgain = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctorAgain) {
      await doctorAgain.json(doctorNotEnforcingReport());
    }
    await flushGate();
    expect(setupDetails(setupBlock()).hasAttribute("open")).toBe(true);
    expect(setupText()).toContain("Couldn't check (last known: bob is on the gate)");
    expect(summaryText(setupBlock())).not.toContain("Optional left");
  });

  it("keeps a 5 of 5 Setup open and visible while people or keys have not answered", async () => {
    gate = new FakeGate();
    const g = gate;
    g.holdPeople = true;
    await g.open("/");
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g, "/keys", { items: [key(), key({ credential_id: "KeyTwo" })] });
    await answerExact(g, "/policy", policyView());
    await flushGate();
    const doctor = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctor) {
      await doctor.json(doctorOkReport());
    }
    await flushGate();
    const setupBlock = byTestId(g.page, TEST_IDS.overviewSetup)!;
    expect(setupDetails(setupBlock).hasAttribute("open")).toBe(true);
    expect(summaryText(setupBlock)).not.toContain("Optional left");
    expect(visibleText(setupBlock)).toContain("Checking…");
    await g.close();
    gate = null;

    gate = new FakeGate();
    const g2 = gate;
    await g2.open("/");
    await answerExact(g2, HELD_URL, { items: [], next_cursor: null });
    await answerExact(g2, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g2, "/policy", policyView());
    await flushGate();
    const doctor2 = g2.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctor2) {
      await doctor2.json(doctorOkReport());
    }
    await flushGate();
    // /keys is still unanswered.
    expect(g2.pending.some((request) => request.path === "/keys")).toBe(true);
    const setupBlock2 = byTestId(g2.page, TEST_IDS.overviewSetup)!;
    expect(setupDetails(setupBlock2).hasAttribute("open")).toBe(true);
    expect(summaryText(setupBlock2)).not.toContain("Optional left");
    expect(visibleText(setupBlock2)).toContain("Checking…");
  });

  it("does not say Healthy or show the old AI line when a Refresh of events fails", async () => {
    gate = new FakeGate();
    const g = gate;
    g.holdEvents = true;
    await g.open("/");
    const base = policyView();
    const aiPolicy: PolicyView = {
      ...base,
      policy: {
        ...base.policy,
        checks: [
          { id: "review", kind: "llm", mode: "required", weight: 1, class_weights: null },
        ] as unknown as PolicyDocument["checks"],
      },
    };
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g, "/keys", { items: [key()] });
    await answerExact(g, "/policy", aiPolicy);
    await flushGate();
    for (const request of [...g.waiting("/events?after=0&limit=1")]) {
      await request.json({ events: [], head: 9, next_after: 9 });
    }
    await flushGate();
    await g.request("/events?after=0&limit=100").json({
      events: [
        {
          v: 1,
          org: "acme",
          seq: 9,
          at: new Date(NOW - 12 * 60_000).toISOString(),
          type: "run.recorded",
          actor: "mc_worker",
          subject: "d1",
          writer: "mc_worker",
          payload: { check: "review", outcome: "pass", provider: "" },
          prev_hash: "a",
          hash: "b",
        },
      ],
      head: 9,
      next_after: 9,
    });
    await flushGate();
    const doctor = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctor) {
      await doctor.json(doctorOkReport());
    }
    await flushGate();
    const healthBlock = () => byTestId(g.page, TEST_IDS.overviewHealth)!;
    expect(visibleText(healthBlock())).toContain("Healthy");
    expect(visibleText(healthBlock())).toContain("Last AI check finished 2026-12-28 11:48 UTC");

    await g.act(() => click(byTestId(g.page, TEST_IDS.overviewRefreshButton)));
    await flushGate();
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g, "/keys", { items: [key()] });
    await answerExact(g, "/policy", aiPolicy);
    await g.request("/events?after=0&limit=1").problem(500, "internal");
    await flushGate();
    const doctorAgain = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctorAgain) {
      await doctorAgain.json(doctorOkReport());
    }
    await flushGate();
    const health = visibleText(healthBlock());
    expect(health).not.toContain("Healthy");
    expect(health).not.toContain("Last AI check finished");
    expect(health).toContain("Couldn't check");
    expect(visibleText(byTestId(g.page, TEST_IDS.overviewActivity)!)).toContain(
      "The gate had an error.",
    );
  });

  it("hides the empty activity line when a Refresh of events fails", async () => {
    gate = new FakeGate();
    const g = gate;
    g.holdEvents = true;
    await g.open("/");
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g, "/keys", { items: [key()] });
    await answerExact(g, "/policy", policyView());
    await flushGate();
    for (const request of [...g.waiting("/events?after=0&limit=1")]) {
      await request.json({ events: [], head: 5, next_after: 5 });
    }
    await flushGate();
    await g.request("/events?after=0&limit=100").json({ events: [], head: 5, next_after: 5 });
    await flushGate();
    const doctor = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctor) {
      await doctor.json(doctorOkReport());
    }
    await flushGate();
    const activityBlock = () => byTestId(g.page, TEST_IDS.overviewActivity)!;
    expect(visibleText(activityBlock())).toContain("Nothing to show from the last 100 events.");

    await g.act(() => click(byTestId(g.page, TEST_IDS.overviewRefreshButton)));
    await flushGate();
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g, "/keys", { items: [key()] });
    await answerExact(g, "/policy", policyView());
    await g.request("/events?after=0&limit=1").problem(500, "internal");
    await flushGate();
    const doctorAgain = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctorAgain) {
      await doctorAgain.json(doctorOkReport());
    }
    await flushGate();
    const activity = visibleText(activityBlock());
    expect(activity).toContain("The gate had an error.");
    expect(activity).not.toContain("Nothing to show from the last 100 events.");
  });

  it("does not say Healthy or close Setup when a Refresh of policy fails", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/");
    await answerBase(g, { doctor: doctorOkReport() });
    await flushGate();
    const healthBlock = () => byTestId(g.page, TEST_IDS.overviewHealth)!;
    const setupBlock = () => byTestId(g.page, TEST_IDS.overviewSetup)!;
    expect(visibleText(healthBlock())).toContain("Healthy");
    expect(summaryText(setupBlock())).toContain("5 of 5 done");
    expect(setupDetails(setupBlock()).hasAttribute("open")).toBe(false);

    await g.act(() => click(byTestId(g.page, TEST_IDS.overviewRefreshButton)));
    await flushGate();
    await answerExact(g, HELD_URL, { items: [], next_cursor: null });
    await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
    await answerExact(g, "/keys", { items: [key()] });
    await g.request("/policy").problem(500, "internal");
    await flushGate();
    const doctorAgain = g.pending.find((request) => request.path.startsWith("/doctor"));
    if (doctorAgain) {
      await doctorAgain.json(doctorOkReport());
    }
    await flushGate();
    const health = visibleText(healthBlock());
    expect(health).not.toContain("Healthy");
    expect(health).toContain("Couldn't check");
    expect(setupDetails(setupBlock()).hasAttribute("open")).toBe(true);
    expect(summaryText(setupBlock())).toBe("Couldn't check (last known: 5 of 5 done.)");
    expect(visibleText(setupBlock())).toContain("The gate had an error.");
  });

  it("keeps a row hint's chain_invalid warning until that row's own read succeeds", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/");
    const oldDecision = "d".repeat(64);
    const oldPR = heldPR(7, "Old held", oldDecision);
    const load = async (heldValue: unknown) => {
      await answerExact(g, HELD_URL, heldValue);
      await answerExact(g, CHANGES_URL, { items: [], next_cursor: null });
      await answerExact(g, "/keys", { items: [key()] });
      await answerExact(g, "/policy", policyView());
      await flushGate();
      const doctor = g.pending.find((request) => request.path.startsWith("/doctor"));
      if (doctor) {
        await doctor.json(doctorOkReport());
      }
      await flushGate();
    };
    const refreshWith = async (heldValue: unknown) => {
      await g.act(() => click(byTestId(g.page, TEST_IDS.overviewRefreshButton)));
      await flushGate();
      await load(heldValue);
    };
    await load({ items: [oldPR], next_cursor: null });
    await g.request("/prs/acme/app/7/explain").problem(500, "chain_invalid");
    await flushGate();
    expect(visibleText(g.page)).toContain(LIVE_UNHEALTHY_MESSAGE);

    // A plain failure on the row's own read does not clear the warning.
    await refreshWith({ items: [oldPR], next_cursor: null });
    await g.request("/prs/acme/app/7/explain").problem(500, "internal");
    await flushGate();
    expect(visibleText(g.page)).toContain(LIVE_UNHEALTHY_MESSAGE);

    // Newer rows answering successfully do not clear the old row's warning.
    const newer = [1, 2, 3, 4, 5].map((number) =>
      heldPR(number, `New ${number}`, `new-${number}`),
    );
    await refreshWith({ items: [...newer, oldPR], next_cursor: null });
    expect(g.pending.some((request) => request.path === "/prs/acme/app/7/explain")).toBe(false);
    for (const number of [1, 2, 3, 4, 5]) {
      await g
        .request(`/prs/acme/app/${number}/explain`)
        .json(explain({ decision_id: `new-${number}`, number }));
    }
    await flushGate();
    expect(visibleText(g.page)).toContain(LIVE_UNHEALTHY_MESSAGE);
    expect(visibleText(g.page)).not.toContain("Healthy");

    // No rows needing hints leaves the warning alone too.
    await refreshWith({ items: [], next_cursor: null });
    expect(visibleText(g.page)).toContain(LIVE_UNHEALTHY_MESSAGE);

    // The old row's own successful read clears it.
    await refreshWith({ items: [oldPR], next_cursor: null });
    await g
      .request("/prs/acme/app/7/explain")
      .json(explain({ decision_id: oldDecision, number: 7 }));
    await flushGate();
    expect(visibleText(g.page)).not.toContain(LIVE_UNHEALTHY_MESSAGE);
    expect(visibleText(byTestId(g.page, TEST_IDS.overviewHealth)!)).toContain("Healthy");
  });
});

describe("S-259-11f routing to and from Overview", () => {
  let gate: FakeGate | null = null;

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
  });

  afterEach(async () => {
    if (gate) {
      await gate.close();
      gate = null;
    }
    vi.useRealTimers();
  });

  async function startSignIn(g: FakeGate, session: Session): Promise<void> {
    await g.act(() => click(byTestId(g.page, TEST_IDS.signInButton)));
    await g.request("/auth/sign-in/begin", "POST").json({ options: {} });
    await g.request("/auth/sign-in/finish", "POST").json(session);
  }

  it("sends admins with no repo to /setup, others to /, and falls back to / on a policy error", async () => {
    const calls: string[] = [];
    const clientWith = (view: unknown | Error) =>
      ({
        get: (path: string) => {
          calls.push(path);
          if (view instanceof Error) {
            return Promise.reject(view);
          }
          if (view === null) {
            return Promise.resolve(null);
          }
          return Promise.resolve(view);
        },
      }) as unknown as import("../api/client").ApiClient;
    expect(await postSignInTarget(SESSION, clientWith(policyView([])))).toBe("/setup");
    expect(await postSignInTarget(SESSION, clientWith(null))).toBe("/setup");
    expect(await postSignInTarget(SESSION, clientWith(policyView(["acme/app"])))).toBe("/");
    expect(await postSignInTarget(SESSION, clientWith(new Error("down")))).toBe("/");
    expect(await postSignInTarget(MEMBER_SESSION, clientWith(policyView([])))).toBe("/");
  });

  it("shows Overview at / for a signed-in reader", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/");
    await answerBase(g);
    await flushGate();
    expect(currentPath()).toBe("/");
    expect(byTestId(g.page, TEST_IDS.overview)).not.toBeNull();
  });

  it("sends an admin with no repo to /setup after sign-in without starting Overview reads", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/", { session: null });
    expect(byTestId(g.page, TEST_IDS.overviewLoading)).toBeNull();
    await startSignIn(g, SESSION);
    expect(currentPath()).toBe("/");
    // The policy read for postSignInTarget is in flight; the sign-in screen stays.
    const policy = g.pending.find((request) => request.path === "/policy");
    expect(policy).toBeTruthy();
    expect(byTestId(g.page, TEST_IDS.signInButton)).not.toBeNull();
    expect(byTestId(g.page, TEST_IDS.overviewLoading)).toBeNull();
    expect(g.waiting(HELD_URL)).toHaveLength(0);
    expect(g.waiting(CHANGES_URL)).toHaveLength(0);
    expect(g.waiting("/keys")).toHaveLength(0);
    expect(g.pending.some((request) => request.path.startsWith("/doctor"))).toBe(false);

    await policy!.json(policyView([]));
    await flushGate();
    expect(currentPath()).toBe("/setup");
    expect(byTestId(g.page, TEST_IDS.setupLoading)).not.toBeNull();
    expect(byTestId(g.page, TEST_IDS.overviewLoading)).toBeNull();
    expect(g.waiting(HELD_URL)).toHaveLength(0);
  });

  it("sends a non-admin to / after sign-in", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/", { session: null });
    await startSignIn(g, MEMBER_SESSION);
    await flushGate();
    expect(currentPath()).toBe("/");
    expect(byTestId(g.page, TEST_IDS.overviewLoading)).not.toBeNull();
    expect(g.waiting(HELD_URL)).toHaveLength(1);
  });

  it("lets an explicit returnTo win over the sign-in landing", async () => {
    gate = new FakeGate();
    const g = gate;
    await g.open("/keys");
    await g.request("/keys").problem(401, "unauthenticated");
    await flushGate();
    expect(currentPath()).toBe("/keys");
    expect(byTestId(g.page, TEST_IDS.signInButton)).not.toBeNull();
    await startSignIn(g, SESSION);
    await flushGate();
    expect(currentPath()).toBe("/keys");
    expect(g.waiting(HELD_URL)).toHaveLength(0);
    expect(g.pending.some((request) => request.path.startsWith("/doctor"))).toBe(false);
    expect(buttonNamed(g.page, "Sign in with your key")).toBeNull();
  });
});
