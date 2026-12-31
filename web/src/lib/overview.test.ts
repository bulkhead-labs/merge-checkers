import { describe, expect, it } from "vitest";
import type {
  CredentialSummary,
  DoctorFinding,
  ExplainHold,
  PersonEntry,
  PolicyDocument,
  PolicyView,
  PRSummary,
  ProposalSummary,
  QuorumState,
  Session,
} from "../api/client";
import { FlowError } from "../auth/flows";
import { LIVE_UNHEALTHY_MESSAGE } from "../components/LiveStatus";
import { firstInstallPolicy } from "../policy/setup";
import { SETUP_STEP_LABELS } from "../setup/steps";
import {
  changeEffectText,
  changeRow,
  gateHealth,
  hasSeeAll,
  heldHint,
  needsYouCountLine,
  needsYouNothing,
  overviewAllFailed,
  overviewErrorMessage,
  overviewLoaded,
  pendingChanges,
  setupView,
  viewerIsAdmin,
  type DoctorRead,
  type HealthInput,
  type PolicyRead,
  type SetupInput,
} from "./overview";
import { initialOverviewReads } from "./useOverview";

const NOW = Date.UTC(2026, 11, 28, 12, 0);
const PERSON_A = "per_" + "a".repeat(32);
const PERSON_B = "per_" + "b".repeat(32);
const PERSON_C = "per_" + "c".repeat(32);

const SESSION: Session = {
  org: "acme",
  person: { person_id: PERSON_A, github_login: "alice", github_id: 42, roles: ["admin"] },
  expires_at: "2030-01-01T00:00:00Z",
};
const MEMBER_SESSION: Session = {
  ...SESSION,
  person: { ...SESSION.person, roles: ["member"] },
};

function finding(overrides: Partial<DoctorFinding> = {}): DoctorFinding {
  return {
    id: "MC-D-010",
    scope: "repo",
    target: "acme/app",
    severity: "high",
    status: "ok",
    evidence: "the App can read the repository",
    expected: "",
    fix: "",
    person_only: false,
    ...overrides,
  };
}

function doctorDone(findings: DoctorFinding[], checkedAt = NOW): DoctorRead {
  return { kind: "done", report: { schema: "mc-doctor-report-v1", findings }, checkedAt };
}

function policyView(overrides: Partial<PolicyDocument> = {}): PolicyView {
  const policy = { ...firstInstallPolicy(PERSON_A), ...overrides };
  return { policy, policy_hash: "a".repeat(64), policy_seq: 3 };
}

function llmChecks(): PolicyDocument["checks"] {
  return [
    { id: "review", kind: "llm", mode: "required", weight: 1, class_weights: null },
    { id: "ci", kind: "rule", mode: "required", weight: 1, class_weights: null },
  ] as unknown as PolicyDocument["checks"];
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

function setupInput(overrides: Partial<SetupInput> = {}): SetupInput {
  return {
    session: SESSION,
    policy: { kind: "ok", view: policyView({ repos: ["acme/app"] }) },
    doctor: doctorDone([
      finding({ id: "MC-D-010", status: "ok" }),
      finding({ id: "MC-D-002", target: "acme/app@main", status: "ok" }),
      finding({ id: "MC-D-003", target: "acme/app@main", status: "ok" }),
    ]),
    people: {
      kind: "ok",
      value: [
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
    },
    keys: { kind: "ok", value: [key(), key({ credential_id: "KeyTwo" })] },
    ...overrides,
  };
}

function step5(input: SetupInput) {
  const view = setupView(input);
  return { view, step: view.steps[4]!, step4: view.steps[3]! };
}

describe("S-259-11a Overview checklist", () => {
  it("uses the same five step labels everywhere", () => {
    const views = [
      setupView(setupInput({ policy: { kind: "loading" } })),
      setupView(setupInput({ policy: { kind: "ok", view: policyView({ repos: [] }) } })),
      setupView(setupInput()),
    ];
    for (const view of views) {
      expect(view.steps.map((step) => step.label)).toEqual([...SETUP_STEP_LABELS]);
    }
  });

  it("marks steps 1 to 3 done, step 4 with a repo, and step 5 only when required and pinned", () => {
    const noRepo = step5(
      setupInput({
        policy: { kind: "ok", view: policyView({ repos: [] }) },
        doctor: { kind: "idle" },
      }),
    );
    expect(noRepo.view.doneCount).toBe(3);
    expect(noRepo.step4.state).toBe("current");
    expect(noRepo.step4.link).toEqual({ to: "/setup", label: "Finish setup" });
    expect(noRepo.step.state).toBe("upcoming");

    const memberNoRepo = step5(
      setupInput({
        session: MEMBER_SESSION,
        policy: { kind: "ok", view: policyView({ repos: [] }) },
        doctor: { kind: "idle" },
      }),
    );
    expect(memberNoRepo.step4.text).toBe("Ask an admin");
    expect(memberNoRepo.step4.link).toBeUndefined();

    const checking = step5(setupInput({ doctor: { kind: "checking" } }));
    expect(checking.step.state).toBe("current");
    expect(checking.step.text).toBe("Checking GitHub…");
    expect(checking.step.link).toEqual({ to: "/setup", label: "Open Setup" });
    expect(checking.step.checkedAt).toBeUndefined();
    expect(checking.view.collapsed).toBe(false);

    const checkedEarlier = doctorDone(
      [
        finding({ id: "MC-D-002", target: "acme/app@main", status: "finding", evidence: "not configured", fix: "run mc enforce" }),
        finding({ id: "MC-D-003", target: "acme/app@main", status: "finding", evidence: "not pinned" }),
      ],
      NOW - 9 * 3600_000,
    );
    const notEnforcing = step5(setupInput({ doctor: checkedEarlier }));
    expect(notEnforcing.view.doneCount).toBe(4);
    expect(notEnforcing.step.text).toBe("Not enforcing yet: holds warn but don't block");
    expect(notEnforcing.step.tone).toBe("warning");
    expect(notEnforcing.step.checkAgain).toBe(true);
    expect(notEnforcing.step.link).toEqual({ to: "/setup", label: "Open Setup" });
    expect(notEnforcing.step.checkedAt).toBe("2026-12-28 03:00 UTC");
    expect(notEnforcing.view.collapsed).toBe(false);

    const notPinned = step5(
      setupInput({
        doctor: doctorDone([
          finding({ id: "MC-D-002", target: "acme/app@main", status: "ok" }),
          finding({ id: "MC-D-003", target: "acme/app@main", status: "finding" }),
        ]),
      }),
    );
    expect(notPinned.step.text).toBe(
      "Not enforcing yet: the check is required but not pinned to this App, so a pass from somewhere else can count",
    );

    const unknown = step5(
      setupInput({
        doctor: doctorDone([
          finding({ id: "MC-D-002", target: "acme/app@main", status: "unknown" }),
          finding({ id: "MC-D-003", target: "acme/app@main", status: "unknown" }),
        ]),
      }),
    );
    expect(unknown.step.text).toBe("Couldn't check");
    expect(unknown.step.checkAgain).toBe(true);
    expect(unknown.view.collapsed).toBe(false);

    const free = step5(
      setupInput({
        doctor: doctorDone([
          finding({ id: "MC-D-002", target: "acme/app@main", status: "ok" }),
          finding({ id: "MC-D-003", target: "acme/app@main", status: "ok" }),
          finding({
            id: "MC-D-011",
            target: "acme/app",
            status: "finding",
            evidence: "private repo on a Free plan org",
            fix: "Upgrade the org to GitHub Team.",
          }),
        ]),
      }),
    );
    expect(free.step.text).toBe("This repository can't be enforced with this GitHub plan.");
    expect(free.step.detail).toBe("private repo on a Free plan org");
    expect(free.step.fix).toBe("Upgrade the org to GitHub Team.");
    expect(free.step.tone).toBe("bad");
    expect(free.view.doneCount).toBe(4);

    const failed = step5(setupInput({ doctor: { kind: "error", message: "The gate had an error." } }));
    expect(failed.step.text).toBe("Couldn't check");
    expect(failed.step.detail).toBe("The gate had an error.");
    expect(failed.step.checkAgain).toBe(true);
    expect(failed.step.link).toEqual({ to: "/setup", label: "Open Setup" });
    expect(failed.step.checkedAt).toBeUndefined();

    const forbidden = step5(
      setupInput({ doctor: { kind: "error", message: "Your role can't see this.", forbidden: true } }),
    );
    expect(forbidden.step.text).toBe("Your role can't see this.");
    expect(forbidden.step.link).toEqual({ to: "/setup", label: "Open Setup" });
  });

  it("names the checked repo when more than one is gated and leaves step 5 open", () => {
    const { view, step } = step5(
      setupInput({
        policy: { kind: "ok", view: policyView({ repos: ["acme/app", "acme/other"] }) },
        doctor: doctorDone([
          finding({ id: "MC-D-002", target: "acme/app@main", status: "ok" }),
          finding({ id: "MC-D-003", target: "acme/app@main", status: "ok" }),
        ]),
      }),
    );
    expect(view.doneCount).toBe(4);
    expect(step.state).toBe("current");
    expect(step.text).toContain("acme/app");
    expect(step.text).toContain("acme/other");
    expect(step.link).toEqual({ to: "/setup", label: "Open Setup" });
    expect(view.collapsed).toBe(false);
  });

  it("shows Couldn't check on step 4 and leaves 5 open when the policy failed", () => {
    const { view, step, step4 } = step5(
      setupInput({
        policy: { kind: "error", message: "The gate had an error." },
        doctor: { kind: "idle" },
      }),
    );
    expect(step4.text).toBe("Couldn't check");
    expect(step4.tone).toBe("warning");
    expect(step.state).toBe("upcoming");
    expect(view.doneCount).toBe(3);
    // Three steps are known, but it may be five: no count.
    expect(view.summary).toBe("Couldn't check");
  });

  it("handles the optional second person item in every state", () => {
    const base = setupInput({
      doctor: { kind: "checking" },
    });
    const nobody = setupView(base);
    expect(nobody.optional[0]).toMatchObject({
      label: "Second person",
      done: false,
      text: "No one else yet",
    });

    const invited = setupView({
      ...base,
      people: {
        kind: "ok",
        value: [
          ...(base.people.kind === "ok" ? base.people.value : []),
          {
            person_id: PERSON_C,
            roles: ["member"],
            added_at: "2026-12-20T12:00:00Z",
            github_login: "carol",
            github_id: null,
            link_status: "awaiting_link",
            linked_at: null,
            added_by_proposal_id: null,
            open_invite_expires_at: null,
          },
        ],
      },
    });
    expect(invited.optional[0]).toMatchObject({ done: false, text: "carol is invited" });

    const linked = setupView({
      ...base,
      people: {
        kind: "ok",
        value: [
          ...(base.people.kind === "ok" ? base.people.value : []),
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
      },
    });
    expect(linked.optional[0]).toMatchObject({ done: true, text: "bob is on the gate" });

    const failed = setupView({ ...base, people: { kind: "error", message: "The gate had an error." } });
    expect(failed.optional[0]).toMatchObject({
      done: false,
      error: "The gate had an error.",
      text: "Couldn't check",
    });

    const forbidden = setupView({
      ...base,
      people: { kind: "error", message: "Your role can't see this." },
    });
    expect(forbidden.optional[0]).toMatchObject({ done: false, text: "Your role can't see this." });

    const stale = setupView({
      ...base,
      people: {
        kind: "ok",
        value: [
          ...(base.people.kind === "ok" ? base.people.value : []),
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
        error: "The gate had an error.",
      },
    });
    expect(stale.optional[0]).toMatchObject({
      done: true,
      error: "The gate had an error.",
      text: "Couldn't check (last known: bob is on the gate)",
    });

    const staleRole = setupView({
      ...base,
      people: {
        kind: "ok",
        value: base.people.kind === "ok" ? base.people.value : [],
        error: "Your role can't see this.",
      },
    });
    expect(staleRole.optional[0]).toMatchObject({
      done: false,
      error: "Your role can't see this.",
      text: "Your role can't see this. (last known: No one else yet)",
    });
  });

  it("handles the optional second key item in every state", () => {
    const one = setupView(setupInput({ doctor: { kind: "checking" }, keys: { kind: "ok", value: [key()] } }));
    expect(one.optional[1]).toMatchObject({ label: "Second key", done: false, text: "1 active key" });

    const revoked = setupView(
      setupInput({
        doctor: { kind: "checking" },
        keys: { kind: "ok", value: [key(), key({ credential_id: "KeyTwo", status: "revoked", revoked_at: "2026-12-21T12:00:00Z" })] },
      }),
    );
    expect(revoked.optional[1]).toMatchObject({ done: false, text: "1 active key" });

    const two = setupView(setupInput({ doctor: { kind: "checking" } }));
    expect(two.optional[1]).toMatchObject({ done: true, text: "2 active keys" });

    const none = setupView(setupInput({ doctor: { kind: "checking" }, keys: { kind: "ok", value: [] } }));
    expect(none.optional[1]).toMatchObject({ done: false, text: "No active keys" });

    const failed = setupView(
      setupInput({ doctor: { kind: "checking" }, keys: { kind: "error", message: "boom" } }),
    );
    expect(failed.optional[1]).toMatchObject({
      done: false,
      error: "boom",
      text: "Couldn't check",
    });

    const forbidden = setupView(
      setupInput({
        doctor: { kind: "checking" },
        keys: { kind: "error", message: "Your role can't see this." },
      }),
    );
    expect(forbidden.optional[1]).toMatchObject({ done: false, text: "Your role can't see this." });

    const stale = setupView(
      setupInput({
        doctor: { kind: "checking" },
        keys: { kind: "ok", value: [key()], error: "The gate had an error." },
      }),
    );
    expect(stale.optional[1]).toMatchObject({
      done: false,
      error: "The gate had an error.",
      text: "Couldn't check (last known: 1 active key)",
    });
  });

  it("closes at 5 of 5 into one line and names any optional item left", () => {
    const complete = setupView(
      setupInput({
        people: { kind: "ok", value: [] },
        keys: { kind: "ok", value: [key()] },
      }),
    );
    expect(complete.doneCount).toBe(5);
    expect(complete.collapsed).toBe(true);
    expect(complete.steps[4]!.text).toBe("The check is required on GitHub and pinned to this App.");
    expect(complete.steps[4]!.checkedAt).toBe("2026-12-28 12:00 UTC");
    expect(complete.steps[4]!.link).toBeUndefined();
    expect(complete.summary).toBe(
      "5 of 5 done. Checked 2026-12-28 12:00 UTC. Optional left: Second person, Second key.",
    );

    const staleOptional = setupView(
      setupInput({
        people: { kind: "ok", value: [] },
        keys: {
          kind: "ok",
          value: [key(), key({ credential_id: "KeyTwo" })],
          error: "The gate had an error.",
        },
      }),
    );
    expect(staleOptional.doneCount).toBe(5);
    expect(staleOptional.collapsed).toBe(false);

    const allDone = setupView(
      setupInput({
        people: {
          kind: "ok",
          value: [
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
          ],
        },
      }),
    );
    expect(allDone.summary).toBe("5 of 5 done. Checked 2026-12-28 12:00 UTC.");
  });

  it("does not collapse or name an optional left while people or keys failed or are loading", () => {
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
    const cases: Array<[string, SetupInput["people"], SetupInput["keys"], string]> = [
      [
        "people failed",
        { kind: "error", message: "The gate had an error." },
        { kind: "ok", value: keysDone },
        "Couldn't check",
      ],
      [
        "keys failed",
        { kind: "ok", value: peopleDone },
        { kind: "error", message: "The gate had an error." },
        "Couldn't check",
      ],
      ["people loading", { kind: "loading" }, { kind: "ok", value: keysDone }, "Checking…"],
      ["keys loading", { kind: "ok", value: peopleDone }, { kind: "loading" }, "Checking…"],
    ];
    for (const [name, people, keys, expected] of cases) {
      const view = setupView(setupInput({ people, keys }));
      expect(view.doneCount, name).toBe(5);
      expect(view.collapsed, name).toBe(false);
      expect(view.summary, name).not.toContain("Optional left");
      expect(view.summary, name).toBe("5 of 5 done.");
      expect(view.optional.some((item) => item.text === expected), name).toBe(true);
    }
    const peopleFailed = setupView(
      setupInput({
        people: { kind: "error", message: "The gate had an error." },
        keys: { kind: "ok", value: keysDone },
      }),
    );
    expect(peopleFailed.optional[0]).toMatchObject({
      done: false,
      error: "The gate had an error.",
    });
    const keysFailed = setupView(
      setupInput({
        people: { kind: "ok", value: peopleDone },
        keys: { kind: "error", message: "The gate had an error." },
      }),
    );
    expect(keysFailed.optional[1]).toMatchObject({
      done: false,
      error: "The gate had an error.",
    });
  });

  it("stays open and says Couldn't check (last known: ...) when the policy refresh failed", () => {
    const view = setupView(
      setupInput({
        policy: {
          kind: "ok",
          view: policyView({ repos: ["acme/app"] }),
          error: "The gate had an error.",
        },
      }),
    );
    expect(view.doneCount).toBe(5);
    expect(view.collapsed).toBe(false);
    expect(view.summary).toBe("Couldn't check (last known: 5 of 5 done.)");
  });
});

describe("S-259-11b Needs you rules", () => {
  function explain(overrides: Partial<ExplainHold> = {}): ExplainHold {
    return {
      repo: "app",
      number: 7,
      decision_id: "d1",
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

  it("builds the hint only for the row's own decision and viewer", () => {
    expect(heldHint(explain(), "d1")).toEqual({
      text: "Needs 1 person to release it. You can release it.",
      canSign: true,
    });
    expect(heldHint(explain(), "other")).toBeNull();
    expect(heldHint(null, "d1")).toBeNull();
    expect(heldHint(explain({ viewer: undefined }), "d1")).toBeNull();
    expect(
      heldHint(
        explain({
          release: { allowed: true, required_approvals: 2, initiator_rule: "initiators_excluded" },
          viewer: "worked_on_pr",
        }),
        "d1",
      ),
    ).toEqual({
      text: "Needs 2 people to release it. You worked on this pull request, so someone else has to release it.",
      canSign: false,
    });
    for (const [viewer, expected] of [
      ["already_signed", "You've signed. Waiting for someone else."],
      ["key_waiting", "Your key is too new to release yet. See My keys for when it's ready."],
      ["key_type_refused", "The policy doesn't accept your type of key."],
      ["not_on_release_list", "You're not on the list of people who can release."],
      ["authors_unknown", "The gate can't tell who worked on this, so nobody can release it. Push a new commit."],
    ] as const) {
      const hint = heldHint(explain({ viewer }), "d1");
      expect(hint, viewer).toEqual({
        text: `Needs 1 person to release it. ${expected}`,
        canSign: false,
      });
    }
  });

  it("makes the count line with 100+ past a page", () => {
    expect(
      needsYouCountLine({
        held: { count: 2, more: false },
        changes: { count: 1, more: false },
      }),
    ).toBe("2 pull requests need a decision, 1 change needs approval");
    expect(
      needsYouCountLine({ held: { count: 1, more: false }, changes: { count: 2, more: false } }),
    ).toBe("1 pull request needs a decision, 2 changes need approval");
    expect(
      needsYouCountLine({ held: { count: 100, more: false }, changes: { count: 0, more: false } }),
    ).toBe("100 pull requests need a decision");
    expect(
      needsYouCountLine({ held: { count: 100, more: true }, changes: { count: 100, more: true } }),
    ).toBe("100+ pull requests need a decision, 100+ changes need approval");
    expect(needsYouCountLine({ held: { count: 0, more: false }, changes: null })).toBeNull();
  });

  it("says nothing needs you only when both lists answered, are not failed, stale or incomplete and are empty", () => {
    const empty = { count: 0, more: false };
    const base = { heldFailed: false, changesFailed: false, heldStale: false, heldIncomplete: false };
    expect(needsYouNothing({ held: empty, changes: empty, ...base })).toBe(true);
    expect(
      needsYouNothing({ held: empty, changes: empty, ...base, heldFailed: true }),
    ).toBe(false);
    expect(
      needsYouNothing({ held: empty, changes: null, ...base, changesFailed: true }),
    ).toBe(false);
    expect(
      needsYouNothing({ held: empty, changes: empty, ...base, heldStale: true }),
    ).toBe(false);
    expect(
      needsYouNothing({ held: empty, changes: empty, ...base, heldIncomplete: true }),
    ).toBe(false);
    expect(
      needsYouNothing({
        held: { count: 1, more: false },
        changes: empty,
        ...base,
      }),
    ).toBe(false);
  });

  it("keeps only pending changes and words their effect", () => {
    const base: ProposalSummary = {
      proposal_id: "prp_" + "c".repeat(32),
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
      approve_url: `/proposals/prp_${"c".repeat(32)}`,
      effect: { kind: "loosening", egress: false, waits: false, delay_seconds: 0 },
    };
    expect(pendingChanges([base, { ...base, proposal_id: "prp_two", status: "approved" }])).toEqual([
      base,
    ]);
    expect(changeEffectText({ kind: "loosening", egress: false, waits: false, delay_seconds: 0 })).toBe(
      "May loosen the gate.",
    );
    expect(changeEffectText({ kind: "loosening", egress: true, waits: false, delay_seconds: 0 })).toBe(
      "May loosen the gate. Sends code or keys somewhere new.",
    );
    expect(changeEffectText({ kind: "tightening", egress: false, waits: false, delay_seconds: 0 })).toBe(
      "Tightens the gate.",
    );
    expect(changeEffectText({ kind: "tightening", egress: true, waits: false, delay_seconds: 0 })).toBe(
      "Tightens the gate. Sends code or keys somewhere new.",
    );
    expect(changeEffectText({ kind: "neutral", egress: true, waits: false, delay_seconds: 0 })).toBe(
      "Sends code or keys somewhere new.",
    );
    expect(changeEffectText({ kind: "neutral", egress: false, waits: false, delay_seconds: 0 })).toBe(
      "No proven gate effect.",
    );
    expect(changeEffectText(null)).toBe("A change is waiting for approval.");

    const row = changeRow({
      summary: base,
      session: SESSION,
      names: {},
      keys: [],
      admin: true,
      approvals: [],
    });
    expect(row.sentence).toBe("Rules change: May loosen the gate.");
    expect(row.quorumText).toBe("0 of 1 people approved");
    expect(row.blockerText).toBeNull();
    expect(row.buttonLabel).toBe("Review change");
    expect(row.buttonVariant).toBe("primary");
    expect(row.to).toBe(`/proposals/prp_${"c".repeat(32)}`);
    expect(row.approvedNote).toBeNull();

    const already = changeRow({
      summary: base,
      session: SESSION,
      names: {},
      keys: [],
      admin: true,
      approvals: [
        {
          person_id: PERSON_A,
          credential_id: "KeyOne",
          signed_at: "2026-12-22T12:00:00Z",
          seq: 4,
        },
      ],
    });
    expect(already.approvedNote).toBe("You've approved it. Waiting for someone else.");
    expect(already.buttonLabel).toBe("Review change");
    expect(already.buttonVariant).toBe("secondary");

    const member = changeRow({
      summary: base,
      session: MEMBER_SESSION,
      names: {},
      keys: [],
      admin: false,
    });
    expect(member.blockerText).toBe("An admin has to approve this.");
    expect(member.buttonLabel).toBe("View change");
    expect(member.buttonVariant).toBe("secondary");

    const personAdd: ProposalSummary = {
      ...base,
      proposal_id: "prp_" + "d".repeat(32),
      action: {
        action: "person.add",
        org: "acme",
        base_policy_hash: "a".repeat(64),
        applies_at: 1800000000,
        nonce: "n".repeat(43),
        expires: 1800086400,
        github_login: "carol",
        roles: ["member"],
      },
      effect: { kind: "tightening", egress: false, waits: false, delay_seconds: 0 },
    };
    expect(
      changeRow({ summary: personAdd, session: SESSION, names: {}, keys: [], admin: true }).sentence,
    ).toBe("Adds carol to this gate as a Member. Tightens the gate.");

    const keyRevoke: ProposalSummary = {
      ...base,
      proposal_id: "prp_" + "e".repeat(32),
      action: {
        action: "key.revoke",
        org: "acme",
        base_policy_hash: "a".repeat(64),
        applies_at: 1800000000,
        nonce: "n".repeat(43),
        expires: 1800086400,
        credential_id: "KeyOne",
      },
      effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
    };
    expect(
      changeRow({
        summary: keyRevoke,
        session: SESSION,
        names: {},
        keys: [key()],
        admin: true,
      }).sentence,
    ).toContain("Revokes a key of alice (You)");
  });

  it("resolves the viewer admin state and lists past five", () => {
    const view = policyView({ repos: ["acme/app"] });
    expect(viewerIsAdmin(view, SESSION)).toBe(true);
    expect(viewerIsAdmin(view, MEMBER_SESSION)).toBe(false);
    const excluded: PolicyView = {
      ...view,
      policy: {
        ...view.policy,
        governance: { ...view.policy.governance, admins: [PERSON_B] },
      },
    };
    expect(viewerIsAdmin(excluded, SESSION)).toBe(false);
    expect(hasSeeAll(6, false)).toBe(true);
    expect(hasSeeAll(100, true)).toBe(true);
    expect(hasSeeAll(5, false)).toBe(false);
  });
});

describe("S-259-11d Overview health and activity", () => {
  function healthInput(overrides: Partial<HealthInput> = {}): HealthInput {
    return {
      policy: { kind: "ok", view: policyView({ repos: ["acme/app"], checks: llmChecks() }) },
      doctor: doctorDone([
        finding({ id: "MC-D-010", status: "ok" }),
        finding({ id: "MC-D-002", target: "acme/app@main", status: "ok" }),
        finding({ id: "MC-D-003", target: "acme/app@main", status: "ok" }),
      ]),
      events: { kind: "ok", events: [] },
      chainInvalid: false,
      feedUnhealthy: false,
      ...overrides,
    };
  }

  const eventsOf = (read: HealthInput["events"]) => (read.kind === "ok" ? read.events : []);

  function runEvent(seq: number, payload: Record<string, unknown>): HealthInput["events"] {
    return {
      kind: "ok",
      events: [
        {
          v: 1,
          org: "acme",
          seq,
          at: new Date(NOW - 12 * 60 * 1000).toISOString(),
          type: "run.recorded",
          actor: "mc_worker",
          subject: "d1",
          writer: "mc_worker",
          payload,
          prev_hash: "a".repeat(64),
          hash: "b".repeat(64),
        },
      ],
    };
  }

  it("S-331-4 says nothing about the last AI check that only the rules can tell", () => {
    const loading = { kind: "loading" } as const;
    const failed = { kind: "error", message: "Down." } as const;
    const pass = runEvent(8, { check: "review", outcome: "pass", provider: "openai-compatible" });
    // A failed AI run has no provider, so without the rules it looks like a rule check.
    const lost = runEvent(9, { check: "review", outcome: "error", provider: "", error: "run_lost" });
    const both: HealthInput["events"] = {
      kind: "ok",
      events: [...eventsOf(pass), ...eventsOf(lost)],
    };
    const text = (policy: HealthInput["policy"], events: HealthInput["events"]) =>
      gateHealth(healthInput({ policy, events })).rows[1]!.text;
    expect(text(loading, { kind: "ok", events: [] })).toBe("Checking…");
    expect(text(loading, lost)).toBe("Checking…");
    for (const events of [lost, both]) {
      expect(text(loading, events)).toBe("Checking…");
      expect(text(failed, events)).toBe("Couldn't check");
    }
    // The newest run names its provider, so it is an AI check whatever the rules say.
    expect(text(loading, pass)).toContain("Last AI check finished");
    expect(text(healthInput().policy, both)).toContain("couldn't finish (run_lost)");
  });

  it("shows the App and signer row in every doctor state", () => {
    const ok = gateHealth(healthInput());
    expect(ok.collapsed).toBe(true);
    expect(ok.summary).toBe("Healthy");
    expect(ok.checkedAt).toBe("2026-12-28 12:00 UTC");
    expect(ok.checkedRepo).toBe("acme/app");
    expect(ok.rows[0]).toMatchObject({
      key: "app",
      tone: "good",
      text: "The signer answered and the App can read acme/app",
    });
    expect(ok.rows[0]!.checkedAt).toBe("2026-12-28 12:00 UTC");

    const nineHoursOld = gateHealth(
      healthInput({
        doctor: doctorDone(
          [
            finding({ id: "MC-D-010", status: "ok" }),
            finding({ id: "MC-D-002", target: "acme/app@main", status: "ok" }),
            finding({ id: "MC-D-003", target: "acme/app@main", status: "ok" }),
          ],
          NOW - 9 * 3600_000,
        ),
      }),
    );
    expect(nineHoursOld.checkedAt).toBe("2026-12-28 03:00 UTC");

    const noRepo = gateHealth(healthInput({ policy: { kind: "ok", view: policyView({ repos: [] }) } }));
    expect(noRepo.collapsed).toBe(false);
    expect(noRepo.rows[0]).toMatchObject({ tone: "grey", text: "Connect a repo to check this" });

    const findingRow = gateHealth(
      healthInput({
        doctor: doctorDone([
          finding({
            id: "MC-D-010",
            status: "finding",
            evidence: "the App is not installed on acme/app",
            fix: "Install the App on the repository.",
          }),
        ]),
      }),
    );
    expect(findingRow.collapsed).toBe(false);
    expect(findingRow.rows[0]).toMatchObject({
      tone: "bad",
      text: "We can't find that repo, or the App isn't installed on it.",
      detail: "the App is not installed on acme/app",
      fix: "Install the App on the repository.",
      checkedAt: "2026-12-28 12:00 UTC",
    });

    const unknown = gateHealth(
      healthInput({
        doctor: doctorDone([
          finding({ id: "MC-D-010", status: "unknown", evidence: "GitHub didn't answer" }),
        ]),
      }),
    );
    expect(unknown.collapsed).toBe(false);
    expect(unknown.rows[0]).toMatchObject({
      tone: "warning",
      text: "Couldn't check",
      checkedAt: "2026-12-28 12:00 UTC",
    });

    const failed = gateHealth(healthInput({ doctor: { kind: "error", message: "The gate had an error." } }));
    expect(failed.rows[0]).toMatchObject({
      tone: "warning",
      text: "Couldn't check",
      detail: "The gate had an error.",
    });
    expect(failed.collapsed).toBe(false);

    const forbidden = gateHealth(
      healthInput({ doctor: { kind: "error", message: "Your role can't see this.", forbidden: true } }),
    );
    expect(forbidden.rows[0]).toMatchObject({ tone: "warning", text: "Your role can't see this." });

    const stalePolicy = gateHealth(
      healthInput({
        policy: {
          kind: "ok",
          view: policyView({ repos: ["acme/app"], checks: llmChecks() }),
          error: "The gate had an error.",
        },
      }),
    );
    expect(stalePolicy.collapsed).toBe(false);
    expect(stalePolicy.rows[0]).toMatchObject({
      tone: "warning",
      text: "Couldn't check",
      detail: "The gate had an error.",
    });
    expect(stalePolicy.rows[1]).toMatchObject({
      tone: "warning",
      text: "Couldn't check",
      detail: "The gate had an error.",
    });

    const staleNoChecks = gateHealth(
      healthInput({
        policy: {
          kind: "ok",
          view: policyView({ repos: ["acme/app"] }),
          error: "The gate had an error.",
        },
      }),
    );
    expect(staleNoChecks.collapsed).toBe(false);
    expect(staleNoChecks.rows[1]).toMatchObject({
      tone: "warning",
      text: "Couldn't check",
    });
  });

  it("shows the AI model row for each case, including an error with an empty provider", () => {
    const noChecks = gateHealth(
      healthInput({ policy: { kind: "ok", view: policyView({ repos: ["acme/app"] }) } }),
    );
    expect(noChecks.collapsed).toBe(true);
    expect(noChecks.aiNote).toBe("No AI checks in the rules");
    expect(noChecks.rows[1]).toMatchObject({ key: "ai", tone: "grey", text: "No AI checks in the rules" });

    const noChecksEventsFailed = gateHealth(
      healthInput({
        policy: { kind: "ok", view: policyView({ repos: ["acme/app"] }) },
        events: { kind: "error", error: "The gate had an error." },
      }),
    );
    expect(noChecksEventsFailed.collapsed).toBe(false);
    expect(noChecksEventsFailed.rows[1]).toMatchObject({
      key: "ai",
      tone: "warning",
      text: "Couldn't check",
      detail: "The gate had an error.",
    });

    const none = gateHealth(healthInput({ events: { kind: "ok", events: [] } }));
    expect(none.collapsed).toBe(true);
    expect(none.aiNote).toBe("No AI check ran in the last 100 events");
    expect(none.rows[1]).toMatchObject({ tone: "grey" });

    const finished = gateHealth(
      healthInput({ events: runEvent(9, { check: "review", outcome: "pass", provider: "", error: "" }) }),
    );
    expect(finished.collapsed).toBe(true);
    expect(finished.aiNote).toBe("Last AI check finished 2026-12-28 11:48 UTC");
    expect(finished.rows[1]).toMatchObject({
      tone: "good",
      text: "Last AI check finished 2026-12-28 11:48 UTC",
    });

    const failedRun = gateHealth(
      healthInput({
        events: runEvent(9, { check: "review", outcome: "error", provider: "", error: "run_lost" }),
      }),
    );
    expect(failedRun.collapsed).toBe(false);
    expect(failedRun.rows[1]).toMatchObject({
      tone: "warning",
      text: "The last AI check couldn't finish (run_lost) at 2026-12-28 11:48 UTC",
    });

    const byProvider = gateHealth(
      healthInput({
        policy: { kind: "error", message: "The gate had an error." },
        events: runEvent(9, { check: "elsewhere", outcome: "deny", provider: "openai-compatible" }),
      }),
    );
    expect(byProvider.rows[1]).toMatchObject({
      tone: "good",
      text: "Last AI check finished 2026-12-28 11:48 UTC",
    });

    const eventsFailed = gateHealth(healthInput({ events: { kind: "error" } }));
    expect(eventsFailed.collapsed).toBe(false);
    expect(eventsFailed.rows[1]).toMatchObject({ tone: "warning", text: "Couldn't check" });

    const eventsStale = gateHealth(
      healthInput({
        events: {
          kind: "ok",
          events: [
            {
              v: 1,
              org: "acme",
              seq: 9,
              at: new Date(NOW - 12 * 60 * 1000).toISOString(),
              type: "run.recorded",
              actor: "mc_worker",
              subject: "d1",
              writer: "mc_worker",
              payload: { check: "review", outcome: "pass", provider: "" },
              prev_hash: "a".repeat(64),
              hash: "b".repeat(64),
            },
          ],
          error: "The gate had an error.",
        },
      }),
    );
    expect(eventsStale.collapsed).toBe(false);
    expect(eventsStale.aiNote).toBeNull();
    expect(eventsStale.rows[1]).toMatchObject({
      tone: "warning",
      text: "Couldn't check",
      detail: "The gate had an error.",
    });

    const malformed = gateHealth(
      healthInput({
        events: {
          kind: "ok",
          events: [
            {
              v: 1,
              org: "acme",
              seq: 4,
              at: "bad",
              type: "run.recorded",
              actor: "w",
              subject: "d",
              writer: "w",
              payload: { check: 7, provider: null, outcome: 3 },
              prev_hash: "a",
              hash: "b",
            },
          ],
        },
      }),
    );
    expect(malformed.rows[1]).toMatchObject({ tone: "grey", text: "No AI check ran in the last 100 events" });

    const badTime = gateHealth(
      healthInput({
        events: {
          kind: "ok",
          events: [
            {
              v: 1,
              org: "acme",
              seq: 5,
              at: "not a time",
              type: "run.recorded",
              actor: "mc_worker",
              subject: "d1",
              writer: "mc_worker",
              payload: { check: "review", outcome: "pass", provider: "" },
              prev_hash: "a",
              hash: "b",
            },
          ],
        },
      }),
    );
    expect(badTime.rows[1]).toMatchObject({
      tone: "good",
      text: "Last AI check finished at an unknown time",
    });
  });

  it("shows the event log row only when the chain is invalid or the feed is unhealthy", () => {
    const healthy = gateHealth(healthInput());
    expect(healthy.rows.some((row) => row.key === "event")).toBe(false);
    const invalid = gateHealth(healthInput({ chainInvalid: true }));
    expect(invalid.collapsed).toBe(false);
    expect(invalid.rows.find((row) => row.key === "event")).toMatchObject({
      tone: "bad",
      text: LIVE_UNHEALTHY_MESSAGE,
    });
    const feed = gateHealth(healthInput({ feedUnhealthy: true }));
    expect(feed.rows.find((row) => row.key === "event")).toMatchObject({ tone: "bad" });
  });

  it("reports the role error for a 403", () => {
    expect(overviewErrorMessage(new FlowError("no", 403, "forbidden"))).toBe(
      "Your role can't see this.",
    );
    expect(overviewErrorMessage(new FlowError("no", 403, "insufficient_scope"))).toBe(
      "Your role can't see this.",
    );
    expect(overviewErrorMessage(new FlowError("The gate had an error.", 500))).toBe(
      "The gate had an error.",
    );
    expect(overviewErrorMessage(new FlowError("network request failed"))).toBe(
      "Can't reach the gate.",
    );
  });

  it("computes loaded and all-failed from the six reads", () => {
    const pending = initialOverviewReads();
    expect(overviewLoaded(pending)).toBe(false);
    expect(overviewAllFailed(pending)).toBe(false);

    const allFailed = {
      ...pending,
      held: { data: undefined, error: "x", settled: true },
      changes: { data: undefined, error: "x", settled: true },
      policy: { data: undefined, error: "x", settled: true },
      people: { data: undefined, error: "x", settled: true },
      keys: { data: undefined, error: "x", settled: true },
      events: { data: undefined, error: "x", settled: true },
    };
    expect(overviewAllFailed(allFailed)).toBe(true);
    expect(overviewLoaded(allFailed)).toBe(false);

    const oneOk = {
      ...allFailed,
      policy: { data: null, error: null, settled: true },
    };
    expect(overviewAllFailed(oneOk)).toBe(false);
    expect(overviewLoaded(oneOk)).toBe(true);

    const notSettled = {
      ...oneOk,
      keys: { data: undefined, error: null, settled: false },
    };
    expect(overviewLoaded(notSettled)).toBe(false);
  });
});
