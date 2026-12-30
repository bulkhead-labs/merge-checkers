import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ApiClient, DoctorReport, PolicyDocument, ProposalSummary, Session } from "../api/client";
import { firstInstallPolicy } from "../policy/setup";
import { TEST_IDS } from "../testids";
import { SETUP_COPY } from "../setup/enforce";
import { SetupScreen, checkRepo, type SetupScreenProps } from "./Setup";

const PERSON_A = "per_" + "a".repeat(32);
const PERSON_B = "per_" + "b".repeat(32);

const SESSION: Session = {
  org: "acme",
  person: { person_id: PERSON_A, github_login: "alice", github_id: 42, roles: ["admin"] },
  expires_at: "2026-12-21T23:00:00Z",
};

function starterPolicy(repos: string[] = []): PolicyDocument {
  const policy = firstInstallPolicy(PERSON_A);
  return repos.length > 0 ? { ...policy, repos } : policy;
}

function props(overrides: Partial<SetupScreenProps> = {}): SetupScreenProps {
  return {
    session: SESSION,
    policyState: {
      kind: "loaded",
      view: { policy: starterPolicy(), policy_hash: "a".repeat(64), policy_seq: 3 },
    },
    openChange: null,
    repoInput: "app",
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

function finding(overrides: Partial<import("../api/client").DoctorFinding> = {}) {
  return {
    id: "MC-D-010",
    scope: "repo",
    target: "acme/app",
    severity: "blocking",
    status: "ok",
    evidence: "the App can read the repository",
    expected: "",
    fix: "",
    person_only: false,
    ...overrides,
  };
}

function render(overrides: Partial<SetupScreenProps> = {}): string {
  return renderToStaticMarkup(<SetupScreen {...props(overrides)} />);
}

/** Escapes plain text the way React renders it in text nodes. */
function text(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#x27;");
}

describe("S-259-8 setup screen render states", () => {
  it("shows Couldn't check for an unknown or unavailable repo check and disables Continue", () => {
    const unavailable = render({
      repoCheck: { kind: "unavailable", message: SETUP_COPY.githubDown },
    });
    expect(unavailable).toContain(text(SETUP_COPY.githubDown));
    expect(unavailable).toContain(text(SETUP_COPY.couldntCheck));
    expect(unavailable).toContain(`data-testid="${TEST_IDS.setupRepoUnknown}"`);
    expect(unavailable).toMatch(/data-testid="setup-continue-button"[^>]*disabled=""/);

    const unknown = render({
      repoCheck: {
        kind: "done",
        repo: "acme/app",
        result: {
          status: "couldnt-check",
          canContinue: false,
          appFinding: finding({ status: "unknown", evidence: "no answer from GitHub" }),
          findings: [finding({ status: "unknown", evidence: "no answer from GitHub" })],
        },
      },
    });
    expect(unknown).toContain(text(SETUP_COPY.couldntCheck));
    expect(unknown).toContain("no answer from GitHub");
    expect(unknown).toMatch(/data-testid="setup-continue-button"[^>]*disabled=""/);
  });

  it("shows the not-installed and not-readable repo state with doctor evidence and fix", () => {
    const html = render({
      repoCheck: {
        kind: "done",
        repo: "acme/app",
        result: {
          status: "not-readable",
          canContinue: false,
          appFinding: finding({
            status: "finding",
            evidence: "the App is not installed on acme/app",
            fix: "Install the App on the repository.",
          }),
          findings: [
            finding({
              status: "finding",
              evidence: "the App is not installed on acme/app",
              fix: "Install the App on the repository.",
            }),
          ],
        },
      },
    });
    expect(html).toContain(text(SETUP_COPY.repoNotReadable));
    expect(html).toContain("the App is not installed on acme/app");
    expect(html).toContain("Fix: Install the App on the repository.");
    expect(html).toMatch(/data-testid="setup-continue-button"[^>]*disabled=""/);
  });

  it("shows the stale-rules notice at page level even when the policy now lists a repo", () => {
    const html = render({
      policyState: {
        kind: "loaded",
        view: { policy: starterPolicy(["acme/app"]), policy_hash: "a".repeat(64), policy_seq: 4 },
      },
      staleNotice: SETUP_COPY.stale,
      enforce: { kind: "done", state: { kind: "not-enforcing", findings: [] } },
    });
    expect(html).toContain(`data-testid="${TEST_IDS.setupStale}"`);
    expect(html).toContain(SETUP_COPY.stale);
    expect(html).toContain(`data-testid="${TEST_IDS.setupEnforceStatus}"`);
    expect(html).toContain(text(SETUP_COPY.notEnforcing));
  });

  it("shows an open rules change and disables Review and sign until it is continued", () => {
    const openChange: ProposalSummary = {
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
      effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
    };
    const html = render({
      repoCheck: {
        kind: "done",
        repo: "acme/app",
        result: { status: "ok", canContinue: true, appFinding: finding(), findings: [finding()] },
      },
      continueStep: true,
      openChange,
    });
    expect(html).toContain(`data-testid="${TEST_IDS.setupOpenChange}"`);
    expect(html).toContain("A rules change is already open");
    expect(html).toMatch(/data-testid="setup-review-sign-button"[^>]*disabled=""/);
  });

  it("shows enforce states: done, Couldn't check, and a free-plan repo that can't be enforced", () => {
    const base = {
      policyState: {
        kind: "loaded" as const,
        view: {
          policy: starterPolicy(["acme/app"]),
          policy_hash: "a".repeat(64),
          policy_seq: 3,
        },
      },
    };
    const done = render({
      ...base,
      enforce: {
        kind: "done",
        state: {
          kind: "done",
          findings: [finding({ id: "MC-D-002" }), finding({ id: "MC-D-003" })],
        },
      },
    });
    expect(done).toContain(`${SETUP_COPY.done} (acme/app)`);
    expect(done).toContain('data-state="done"');

    const unknown = render({
      ...base,
      enforce: {
        kind: "done",
        state: {
          kind: "couldnt-check",
          findings: [
            finding({
              id: "MC-D-002",
              status: "unknown",
              evidence: "GitHub didn't answer",
              fix: "Try again.",
            }),
          ],
        },
      },
    });
    expect(unknown).toContain(text(SETUP_COPY.couldntCheck));
    expect(unknown).toContain(text("GitHub didn't answer"));
    expect(unknown).toContain('data-state="current"');

    const notPinned = render({
      ...base,
      enforce: {
        kind: "done",
        state: { kind: "not-pinned", findings: [finding({ id: "MC-D-003", status: "finding" })] },
      },
    });
    expect(notPinned).toContain(SETUP_COPY.notPinned);
    expect(notPinned).not.toContain(text(SETUP_COPY.notEnforcing));
    expect(notPinned).toContain('data-state="current"');

    const cannotEnforce = render({
      ...base,
      enforce: {
        kind: "done",
        state: {
          kind: "cannot-enforce",
          finding: finding({
            id: "MC-D-011",
            status: "finding",
            evidence: "private repo on a Free plan org",
            fix: "Upgrade the org to GitHub Team.",
          }),
        },
      },
    });
    expect(cannotEnforce).toContain(text(SETUP_COPY.cannotEnforce));
    expect(cannotEnforce).toContain("private repo on a Free plan org");
    expect(cannotEnforce).toContain("Fix: Upgrade the org to GitHub Team.");
  });

  it("does not mark step 5 done or imply other repos are enforced when the policy lists more than one", () => {
    const html = render({
      policyState: {
        kind: "loaded",
        view: {
          policy: starterPolicy(["acme/first", "acme/second"]),
          policy_hash: "a".repeat(64),
          policy_seq: 3,
        },
      },
      enforce: { kind: "done", state: { kind: "done", findings: [] } },
    });
    expect(html).toContain(`data-testid="${TEST_IDS.setupEnforceScope}"`);
    expect(html).toContain("acme/second");
    expect(html).toContain("The policy also gates");
    // Step 5 stays current while another gated repo is not checked here.
    expect(html).toMatch(/stepper-step-current[^>]*data-state="current"[^>]*>[\s\S]*Require the check on GitHub/);
  });

  it("shows the starter summary and friendly copy only for a real starter policy", () => {
    const checkOk = {
      kind: "done" as const,
      repo: "acme/app",
      result: { status: "ok" as const, canContinue: true, appFinding: finding(), findings: [finding()] },
    };
    const starter = render({ repoCheck: checkOk, continueStep: true });
    expect(starter).toContain(`data-testid="${TEST_IDS.setupSummary}"`);
    expect(starter).toContain("I work alone: off. Nobody can release a pull request they wrote.");
    expect(starter).toContain("Workflow edits need a person to release them.");
    expect(starter).toContain("I work alone: let me release my own pull requests.");
    expect(starter).toContain("Your first key works now.");
    expect(starter).toContain("until someone else is allowed to release them");
    expect(starter).not.toContain(SETUP_COPY.noSummary);
    expect(starter).toMatch(/data-testid="setup-wait-none"[^>]*checked=""/);
    expect(starter).not.toContain(`data-testid="${TEST_IDS.setupWaitCurrent}"`);

    const custom = starterPolicy();
    custom.release.required = 2;
    custom.release.approvers = [PERSON_A, PERSON_B];
    const notStarter = render({
      policyState: {
        kind: "loaded",
        view: { policy: custom, policy_hash: "a".repeat(64), policy_seq: 3 },
      },
      repoCheck: checkOk,
      continueStep: true,
    });
    expect(notStarter).not.toContain(`data-testid="${TEST_IDS.setupSummary}"`);
    expect(notStarter).toContain(SETUP_COPY.noSummary);
    expect(notStarter).toContain("Allow people to release their own pull requests.");
    expect(notStarter).not.toContain("your key alone can release");
    expect(notStarter).not.toContain("People needed to release");
    expect(notStarter).not.toContain("Your first key works now");
    expect(notStarter).not.toContain("will stay held");

    // The untouched starter policy read by an admin who isn't its approver.
    const otherReader = render({
      session: { ...SESSION, person: { ...SESSION.person, person_id: PERSON_B } },
      repoCheck: checkOk,
      continueStep: true,
    });
    expect(otherReader).not.toContain(`data-testid="${TEST_IDS.setupSummary}"`);
    expect(otherReader).toContain(SETUP_COPY.noSummary);
    expect(otherReader).not.toContain("custom rules");
    expect(otherReader).not.toContain("Your first key works now");
    expect(otherReader).not.toContain("will stay held");
  });

  it("starts from the current values when the policy isn't the starter one", () => {
    const custom = starterPolicy();
    custom.governance!.enrollment_delay_seconds = 259200;
    custom.release.allow_initiators = true;
    const state = {
      policyState: {
        kind: "loaded" as const,
        view: { policy: custom, policy_hash: "a".repeat(64), policy_seq: 3 },
      },
      repoCheck: {
        kind: "done" as const,
        repo: "acme/app",
        result: { status: "ok" as const, canContinue: true, appFinding: finding(), findings: [] },
      },
      continueStep: true,
    };
    const html = render(state);
    expect(html).toContain("Keep the current wait: 72 hours.");
    expect(html).toMatch(/data-testid="setup-wait-current"[^>]*checked=""/);
    expect(html).not.toMatch(/data-testid="setup-wait-none"[^>]*checked=""/);
    expect(html).toMatch(/data-testid="setup-own-prs"[^>]*checked=""/);

    const picked = render({ ...state, waitChoice: 0, ownPRsChoice: false });
    expect(picked).toMatch(/data-testid="setup-wait-none"[^>]*checked=""/);
    expect(picked).not.toMatch(/data-testid="setup-wait-current"[^>]*checked=""/);
    expect(picked).not.toMatch(/data-testid="setup-own-prs"[^>]*checked=""/);
  });

  it("discards a stale repo check when the repo input changed while it ran", async () => {
    let resolveReport!: (report: DoctorReport) => void;
    const report = new Promise<DoctorReport>((resolve) => {
      resolveReport = resolve;
    });
    const client = {
      get: () => report,
    } as unknown as ApiClient;
    let current = true;
    const stale = checkRepo(client, "acme/app", {
      isCurrent: () => current,
      onUnauthorized: () => undefined,
    });
    current = false;
    resolveReport({ schema: "mc-doctor-report-v1", findings: [finding()] });
    await expect(stale).resolves.toBeNull();

    let resolveSecond!: (report: DoctorReport) => void;
    const secondReport = new Promise<DoctorReport>((resolve) => {
      resolveSecond = resolve;
    });
    const client2 = { get: () => secondReport } as unknown as ApiClient;
    const fresh = checkRepo(client2, "acme/new", {
      isCurrent: () => true,
      onUnauthorized: () => undefined,
    });
    resolveSecond({ schema: "mc-doctor-report-v1", findings: [finding({ target: "acme/new" })] });
    const result = await fresh;
    expect(result).toMatchObject({ kind: "done", repo: "acme/new" });
  });

  it("S-331-4 marks no step as next before the policy answered, or after it failed", () => {
    const marked = [TEST_IDS.setupSteps, 'aria-current="step"', "Connect a repo and sign"];
    for (const policyState of [{ kind: "loading" }, { kind: "error", message: "Down." }] as const) {
      const html = render({ policyState });
      expect(marked.filter((words) => html.includes(words))).toEqual([]);
    }
    const loaded = render();
    expect(marked.filter((words) => loaded.includes(words))).toEqual(marked);
  });

  it("shows the setup screen id only once the policy loaded or is a loaded empty state (S-304-1)", () => {
    const loading = render({ policyState: { kind: "loading" } });
    expect(loading).toContain(`data-testid="${TEST_IDS.setupLoading}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.setup}"`);

    const failed = render({ policyState: { kind: "error", message: "The gate is down." } });
    expect(failed).toContain(`data-testid="${TEST_IDS.errorBanner}"`);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.setup}"`);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.setupLoading}"`);

    const empty = render({ policyState: { kind: "empty" } });
    expect(empty).toContain(`data-testid="${TEST_IDS.setup}"`);
    expect(empty).not.toContain(`data-testid="${TEST_IDS.setupLoading}"`);

    const loaded = render();
    expect(loaded).toContain(`data-testid="${TEST_IDS.setup}"`);
  });
});
