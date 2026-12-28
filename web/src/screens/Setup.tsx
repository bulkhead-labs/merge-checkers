import { useCallback, useEffect, useRef, useState } from "react";
import type {
  ApiClient,
  DoctorFinding,
  PolicyView,
  ProposalSummary,
  Session,
} from "../api/client";
import {
  errorMessage,
  FlowError,
  loadPolicy,
  loadPolicyProposals,
  runDoctorFlow,
} from "../auth/flows";
import { Button } from "../components/Button";
import { Callout } from "../components/Callout";
import { Card } from "../components/Card";
import { CopyField } from "../components/CopyField";
import { ProblemBanner } from "../components/ProblemBanner";
import { StarterSummary } from "../components/StarterSummary";
import { Stepper } from "../components/Stepper";
import {
  buildStarterPolicy,
  defaultSetupChoices,
  formatWait,
  isStarterBasePolicy,
  matchStarterChange,
  normalizeRepoInput,
  STARTER_WAIT_24H,
  STARTER_WAIT_NONE,
} from "../policy/setup";
import { describePolicySubmitFailure, submitPolicyChange } from "./PolicyEdit";
import {
  evaluateEnforceDoctor,
  evaluateRepoDoctor,
  findingsForRepo,
  type EnforceDoctorState,
  type RepoDoctorResult,
} from "../setup/doctor";
import { firstGatedRepo, gatedRepoList, isAdminSession, setupSteps } from "../setup/steps";
import { proposalPath, resolveApproveUrl } from "../routes";
import { screenTestId, TEST_IDS } from "../testids";

export const SETUP_COPY = {
  repoNotReadable: "We can't find that repo, or the App isn't installed on it.",
  couldntCheck: "Couldn't check",
  githubDown: "GitHub didn't answer. Try again.",
  notEnforcing: "Not enforcing yet: holds warn but don't block",
  stale: "The rules changed while you were here. Check them again.",
  readOnly: "Only admins can connect a repo and sign the starter rules. Ask an admin to finish setup.",
  cannotEnforce: "This repository can't be enforced with this GitHub plan.",
  done: "The check is required on GitHub and pinned to this App.",
  notPinned:
    "Not enforcing yet: the check is required but not pinned to this App, so a pass from somewhere else can count",
  noSummary:
    "No plain summary is available for you here. The approval page shows the exact changes.",
} as const;

export type PolicyState =
  | { kind: "loading" }
  | { kind: "empty" }
  | { kind: "error"; message: string }
  | { kind: "loaded"; view: PolicyView };

export type RepoCheckState =
  | { kind: "idle" }
  | { kind: "checking" }
  | { kind: "invalid"; message: string }
  | { kind: "unavailable"; message: string }
  | { kind: "done"; repo: string; result: RepoDoctorResult };

export type EnforceState =
  | { kind: "idle" }
  | { kind: "checking" }
  | { kind: "error"; message: string }
  | { kind: "done"; state: EnforceDoctorState };

export interface SetupPageProps {
  client: ApiClient;
  session: Session;
  onUnauthorized: () => void;
  navigate: (path: string) => void;
  onRepoListedChange?: (hasRepo: boolean) => void;
  now?: () => number;
}

function isGithubDown(error: unknown): boolean {
  if (error instanceof FlowError) {
    return error.status === undefined || error.status === 0 || error.status >= 500;
  }
  return true;
}

/**
 * Runs doctor for one repo name. Returns null when the caller superseded this
 * check (the repo input changed while it was running), so a stale result can
 * never re-enable Continue for a repo that will not be signed.
 */
export async function checkRepo(
  client: ApiClient,
  repo: string,
  options: { isCurrent: () => boolean; onUnauthorized: () => void },
): Promise<RepoCheckState | null> {
  try {
    const report = await runDoctorFlow(client, repo);
    if (!options.isCurrent()) {
      return null;
    }
    return { kind: "done", repo, result: evaluateRepoDoctor(report, repo) };
  } catch (error) {
    if (error instanceof FlowError && error.status === 401) {
      options.onUnauthorized();
      return null;
    }
    if (!options.isCurrent()) {
      return null;
    }
    if (error instanceof FlowError && error.status === 400) {
      return { kind: "invalid", message: SETUP_COPY.repoNotReadable };
    }
    return {
      kind: "unavailable",
      message: isGithubDown(error) ? SETUP_COPY.githubDown : errorMessage(error),
    };
  }
}

function FindingList({ findings }: { findings: DoctorFinding[] }) {
  if (findings.length === 0) {
    return null;
  }
  return (
    <ul className="plain-list setup-findings">
      {findings.map((finding, index) => (
        <li key={`${finding.id}-${finding.target}-${index}`} className="setup-finding">
          <div>
            <strong className="mono">{finding.id}</strong>{" "}
            <span className="hint">
              {finding.target} · {finding.status}
            </span>
          </div>
          <div>{finding.evidence}</div>
          {finding.fix ? <div className="hint">Fix: {finding.fix}</div> : null}
        </li>
      ))}
    </ul>
  );
}

export interface SetupScreenProps {
  session: Session;
  policyState: PolicyState;
  openChange: ProposalSummary | null;
  repoInput: string;
  repoCheck: RepoCheckState;
  continueStep: boolean;
  /** The reader's pick; null keeps the preselected value for this policy. */
  waitChoice: number | null;
  ownPRsChoice: boolean | null;
  submitBusy: boolean;
  submitError: string | null;
  staleNotice: string | null;
  enforce: EnforceState;
  onRepoInputChange?: (value: string) => void;
  onCheckRepo?: () => void;
  onContinue?: () => void;
  onWaitChange?: (wait: number) => void;
  onOwnPRsChange?: (value: boolean) => void;
  onReviewSign?: () => void;
  onOpenChange?: () => void;
  onCheckEnforce?: (repo: string) => void;
}

/**
 * Presentational Setup screen. SetupPage owns the async work and state; tests
 * render this directly for the repo, enforce and stale-rules states.
 */
export function SetupScreen({
  session,
  policyState,
  openChange,
  repoInput,
  repoCheck,
  continueStep,
  waitChoice,
  ownPRsChoice,
  submitBusy,
  submitError,
  staleNotice,
  enforce,
  onRepoInputChange,
  onCheckRepo,
  onContinue,
  onWaitChange,
  onOwnPRsChange,
  onReviewSign,
  onOpenChange,
  onCheckEnforce,
}: SetupScreenProps) {
  const admin = isAdminSession(session);
  const policy = policyState.kind === "loaded" ? policyState.view : null;
  const gatedRepos = gatedRepoList(policy?.policy);
  const gatedRepo = gatedRepos[0] ?? null;
  const otherGatedRepos = gatedRepos.slice(1);
  const checkDone = enforce.kind === "done" && enforce.state.kind === "done";
  const openChangePath = openChange
    ? resolveApproveUrl(openChange.approve_url, proposalPath(openChange.proposal_id))
    : null;

  const starterBase = policy
    ? isStarterBasePolicy(policy.policy, session.person.person_id)
    : false;
  const { wait, ownPRs, defaultWait } = setupChoices(policy, session, waitChoice, ownPRsChoice);
  const choices = { repo: repoCheck.kind === "done" ? repoCheck.repo : "", wait, ownPRs };
  const starterChoices =
    policy && starterBase
      ? matchStarterChange(
          policy.policy,
          buildStarterPolicy(policy.policy, choices),
          session.person.person_id,
        )
      : null;

  const steps = setupSteps({
    signedIn: true,
    hasRepo: gatedRepo !== null,
    // Step 5 only checks the first gated repo; never mark it done while the
    // policy lists other repos whose check is not checked here.
    checkDone: checkDone && otherGatedRepos.length === 0,
  });

  const findings =
    repoCheck.kind === "done"
      ? findingsForRepo(
          { schema: "mc-doctor-report-v1", findings: repoCheck.result.findings },
          repoCheck.repo,
        ).filter((finding) => finding.status !== "ok")
      : [];

  return (
    <section className="screen setup-screen" data-testid={screenTestId(TEST_IDS.setup, policyState.kind === "loaded" || policyState.kind === "empty")} aria-labelledby="setup-title">
      <header className="page-header">
        <div className="page-header-text">
          <h2 id="setup-title">Set up your gate</h2>
          <p>Five steps to protect your organization&apos;s pull requests.</p>
        </div>
      </header>
      <div data-testid={TEST_IDS.setupSteps}>
        <Stepper steps={steps} />
      </div>

      {staleNotice ? (
        <Callout tone="warning" role="status" testId={TEST_IDS.setupStale}>
          {staleNotice}
        </Callout>
      ) : null}

      {policyState.kind === "loading" ? (
        <p className="status-text" role="status" data-testid={TEST_IDS.setupLoading}>
          Loading the current policy…
        </p>
      ) : null}
      {policyState.kind === "error" ? <ProblemBanner message={policyState.message} /> : null}
      {policyState.kind === "empty" ? (
        <Card>
          <p>No policy is configured yet.</p>
        </Card>
      ) : null}

      {policyState.kind === "loaded" && gatedRepo === null ? (
        <>
          {!admin ? (
            <Callout tone="info">{SETUP_COPY.readOnly}</Callout>
          ) : (
            <>
              <Card title="Connect a repo">
                <p>
                  Type a repository in <strong>{session.org}</strong>. We&apos;ll check that the
                  Merge Checkers App can read it.
                </p>
                <form
                  onSubmit={(event) => {
                    event.preventDefault();
                    onCheckRepo?.();
                  }}
                >
                  <div className="form-field setup-repo-field">
                    <label htmlFor="setup-repo" className="field-label">
                      Repository
                    </label>
                    <div className="setup-repo-row">
                      <span className="setup-repo-org">{session.org}/</span>
                      <input
                        id="setup-repo"
                        type="text"
                        autoComplete="off"
                        spellCheck={false}
                        placeholder="storefront"
                        data-testid={TEST_IDS.setupRepoInput}
                        value={repoInput}
                        onChange={(event) => onRepoInputChange?.(event.target.value)}
                      />
                    </div>
                  </div>
                  <div className="enroll-actions">
                    <Button
                      type="submit"
                      variant="secondary"
                      data-testid={TEST_IDS.setupRepoCheckButton}
                      disabled={repoCheck.kind === "checking"}
                    >
                      {repoCheck.kind === "checking" ? "Checking…" : "Check repo"}
                    </Button>
                  </div>
                </form>

                {repoCheck.kind === "invalid" ? (
                  <ProblemBanner message={repoCheck.message} />
                ) : null}
                {repoCheck.kind === "unavailable" ? (
                  <>
                    <ProblemBanner message={repoCheck.message} />
                    <p
                      className="warning-banner"
                      role="status"
                      data-testid={TEST_IDS.setupRepoUnknown}
                    >
                      {SETUP_COPY.couldntCheck}
                    </p>
                  </>
                ) : null}
                {repoCheck.kind === "done" ? (
                  <div data-testid={TEST_IDS.setupRepoResults}>
                    {repoCheck.result.status === "ok" ? (
                      <Callout tone="good">
                        The App can read <strong>{repoCheck.repo}</strong>.
                      </Callout>
                    ) : null}
                    {repoCheck.result.status === "not-readable" ? (
                      <Callout tone="bad" title={SETUP_COPY.repoNotReadable}>
                        {repoCheck.result.appFinding?.evidence ?? ""}
                      </Callout>
                    ) : null}
                    {repoCheck.result.status === "couldnt-check" ? (
                      <p
                        className="warning-banner"
                        role="status"
                        data-testid={TEST_IDS.setupRepoUnknown}
                      >
                        {SETUP_COPY.couldntCheck}
                      </p>
                    ) : null}
                    <FindingList findings={findings} />
                  </div>
                ) : null}

                <div className="form-actions">
                  <Button
                    type="button"
                    variant="primary"
                    data-testid={TEST_IDS.setupContinueButton}
                    onClick={() => onContinue?.()}
                    disabled={
                      repoCheck.kind !== "done" || !repoCheck.result.canContinue
                    }
                  >
                    Continue
                  </Button>
                </div>
              </Card>

              {continueStep && repoCheck.kind === "done" && repoCheck.result.canContinue ? (
                <Card
                  title={
                    starterBase ? "Choose how the starter rules work" : "Choose how the new rules work"
                  }
                >
                  <ProblemBanner message={submitError} />
                  <fieldset className="choice-group">
                    <legend>
                      How long should new keys wait before they can release or approve changes?
                    </legend>
                    <p>
                      {starterBase ? "Your first key works now. " : ""}This applies to every key
                      added later, including your own.
                    </p>
                    <div className="choice-card">
                      <label className="choice-label">
                        <input
                          type="radio"
                          name="setup-wait"
                          value="none"
                          data-testid={TEST_IDS.setupWaitNone}
                          checked={wait === STARTER_WAIT_NONE}
                          onChange={() => onWaitChange?.(STARTER_WAIT_NONE)}
                        />
                        <span>
                          <strong>No wait.</strong>{" "}
                          {starterBase
                            ? "New keys work right away, so a teammate can start today. If someone gets a bad key approved, it also works right away."
                            : "Keys added later work as soon as they are enrolled."}
                        </span>
                      </label>
                    </div>
                    <div className="choice-card">
                      <label className="choice-label">
                        <input
                          type="radio"
                          name="setup-wait"
                          value="24h"
                          data-testid={TEST_IDS.setupWait24h}
                          checked={wait === STARTER_WAIT_24H}
                          onChange={() => onWaitChange?.(STARTER_WAIT_24H)}
                        />
                        <span>
                          <strong>24 hours.</strong>{" "}
                          {starterBase
                            ? "You get a day to notice and revoke a key nobody expected. New teammates can sign in but can't release or approve until the next day."
                            : "Keys added later can sign in, but they can't approve or release until 24 hours after they are enrolled."}
                        </span>
                      </label>
                    </div>
                    {defaultWait !== STARTER_WAIT_NONE && defaultWait !== STARTER_WAIT_24H ? (
                      <div className="choice-card">
                        <label className="choice-label">
                          <input
                            type="radio"
                            name="setup-wait"
                            value="current"
                            data-testid={TEST_IDS.setupWaitCurrent}
                            checked={wait === defaultWait}
                            onChange={() => onWaitChange?.(defaultWait)}
                          />
                          <span>
                            <strong>Keep the current wait: {formatWait(defaultWait)}.</strong> Keys
                            added later can sign in, but they can&apos;t approve or release until
                            that time has passed.
                          </span>
                        </label>
                      </div>
                    ) : null}
                    <p className="hint">
                      Changing this later affects only keys added after the change.
                    </p>
                  </fieldset>

                  <div className="choice-card">
                    <label className="choice-label">
                      <input
                        type="checkbox"
                        data-testid={TEST_IDS.setupOwnPRs}
                        checked={ownPRs}
                        onChange={(event) => onOwnPRsChange?.(event.target.checked)}
                      />
                      <span>
                        <strong>
                          {starterBase
                            ? "I work alone: let me release my own pull requests."
                            : "Allow people to release their own pull requests."}
                        </strong>
                      </span>
                    </label>
                    <p className="hint">
                      {starterBase ? (
                        <>
                          By default nobody can release a pull request they wrote. If you&apos;re
                          the only person here, your own workflow edits will stay held until someone
                          else is allowed to release them. Turning this on means your key alone can release your own
                          code.
                        </>
                      ) : (
                        <>
                          With this off, nobody can release a pull request they wrote. Turning it on
                          allows PR authors, pushers and approvers to sign for their own pull
                          requests; the policy&apos;s release rules still decide how many people
                          must sign and who can.
                        </>
                      )}
                    </p>
                  </div>

                  {starterChoices ? (
                    <StarterSummary choices={starterChoices} testId={TEST_IDS.setupSummary} />
                  ) : (
                    <Callout tone="info">{SETUP_COPY.noSummary}</Callout>
                  )}

                  {openChange ? (
                    <Callout tone="info" title="A rules change is already open">
                      <p>Continue the open change instead of making a second one.</p>
                      <Button
                        type="button"
                        variant="secondary"
                        data-testid={TEST_IDS.setupOpenChange}
                        onClick={() => onOpenChange?.()}
                        disabled={openChangePath === null}
                      >
                        Continue the open rules change
                      </Button>
                    </Callout>
                  ) : null}

                  <div className="form-actions">
                    <Button
                      type="button"
                      variant="primary"
                      data-testid={TEST_IDS.setupReviewSignButton}
                      onClick={() => onReviewSign?.()}
                      disabled={submitBusy || openChange !== null}
                    >
                      {submitBusy ? "Submitting…" : "Review and sign"}
                    </Button>
                  </div>
                </Card>
              ) : null}
            </>
          )}
        </>
      ) : null}

      {policyState.kind === "loaded" && gatedRepo !== null ? (
        <>
          <Card title="Require the check on GitHub">
            <p>
              Connected repo: <strong>{gatedRepo}</strong>
            </p>
            {otherGatedRepos.length > 0 ? (
              <Callout
                tone="warning"
                testId={TEST_IDS.setupEnforceScope}
                title="Only the first gated repo is checked here"
              >
                <p>
                  The policy also gates <strong>{otherGatedRepos.join(", ")}</strong>. This screen
                  does not check whether the check is required and pinned on those repositories, so
                  it does not show them as enforced.
                </p>
              </Callout>
            ) : null}
            <CopyField
              label="Command to run on the server"
              value={`mc enforce --org ${session.org} ${gatedRepo}`}
              inputTestId={TEST_IDS.setupEnforceCommand}
            />
            <p className="hint">
              Run this on the server. It only prints <code>gh api</code> commands, which a GitHub
              admin then runs.
            </p>
            {admin ? (
              <div className="enroll-actions">
                <Button
                  type="button"
                  variant="secondary"
                  data-testid={TEST_IDS.setupEnforceCheckButton}
                  onClick={() => onCheckEnforce?.(gatedRepo)}
                  disabled={enforce.kind === "checking"}
                >
                  {enforce.kind === "checking" ? "Checking…" : "Check again"}
                </Button>
              </div>
            ) : (
              <Callout tone="info">{SETUP_COPY.readOnly}</Callout>
            )}
            <div data-testid={TEST_IDS.setupEnforceStatus}>
              {enforce.kind === "checking" ? (
                <p className="status-text" role="status">
                  Checking GitHub…
                </p>
              ) : null}
              {enforce.kind === "error" ? (
                <>
                  <Callout tone="warning">{SETUP_COPY.couldntCheck}</Callout>
                  <ProblemBanner message={enforce.message} />
                </>
              ) : null}
              {enforce.kind === "done" ? (
                <>
                  {enforce.state.kind === "done" ? (
                    <Callout tone="good">{`${SETUP_COPY.done} (${gatedRepo})`}</Callout>
                  ) : null}
                  {enforce.state.kind === "not-enforcing" ? (
                    <>
                      <Callout tone="warning">{SETUP_COPY.notEnforcing}</Callout>
                      <FindingList findings={enforce.state.findings} />
                    </>
                  ) : null}
                  {enforce.state.kind === "not-pinned" ? (
                    <>
                      <Callout tone="warning">{SETUP_COPY.notPinned}</Callout>
                      <FindingList findings={enforce.state.findings} />
                    </>
                  ) : null}
                  {enforce.state.kind === "couldnt-check" ? (
                    <>
                      <Callout tone="warning">{SETUP_COPY.couldntCheck}</Callout>
                      <FindingList findings={enforce.state.findings} />
                    </>
                  ) : null}
                  {enforce.state.kind === "cannot-enforce" ? (
                    <Callout tone="bad" title={SETUP_COPY.cannotEnforce}>
                      <p>{enforce.state.finding.evidence}</p>
                      {enforce.state.finding.fix ? (
                        <p>Fix: {enforce.state.finding.fix}</p>
                      ) : null}
                    </Callout>
                  ) : null}
                </>
              ) : null}
            </div>
          </Card>
        </>
      ) : null}
    </section>
  );
}

/** The choices in force: the reader's picks over what this policy preselects. */
function setupChoices(
  view: PolicyView | null,
  session: Session,
  waitChoice: number | null,
  ownPRsChoice: boolean | null,
): { wait: number; ownPRs: boolean; defaultWait: number } {
  const defaults = view
    ? defaultSetupChoices(
        view.policy,
        isStarterBasePolicy(view.policy, session.person.person_id),
      )
    : { wait: STARTER_WAIT_NONE, ownPRs: false };
  return {
    wait: waitChoice ?? defaults.wait,
    ownPRs: ownPRsChoice ?? defaults.ownPRs,
    defaultWait: defaults.wait,
  };
}

export function SetupPage({
  client,
  session,
  onUnauthorized,
  navigate,
  onRepoListedChange,
}: SetupPageProps) {
  const admin = isAdminSession(session);
  const [policyState, setPolicyState] = useState<PolicyState>({ kind: "loading" });
  const [openChange, setOpenChange] = useState<ProposalSummary | null>(null);
  const [repoInput, setRepoInput] = useState("");
  const [repoCheck, setRepoCheck] = useState<RepoCheckState>({ kind: "idle" });
  const [continueStep, setContinueStep] = useState(false);
  const [waitChoice, setWaitChoice] = useState<number | null>(null);
  const [ownPRsChoice, setOwnPRsChoice] = useState<boolean | null>(null);
  const [submitBusy, setSubmitBusy] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [staleNotice, setStaleNotice] = useState<string | null>(null);
  const [enforce, setEnforce] = useState<EnforceState>({ kind: "idle" });
  const repoCheckSeq = useRef(0);

  const checkEnforce = useCallback(
    async (repo: string) => {
      setEnforce({ kind: "checking" });
      try {
        const report = await runDoctorFlow(client, repo);
        setEnforce({ kind: "done", state: evaluateEnforceDoctor(report, repo) });
      } catch (error) {
        if (error instanceof FlowError && error.status === 401) {
          onUnauthorized();
          return;
        }
        setEnforce({
          kind: "error",
          message: isGithubDown(error) ? SETUP_COPY.githubDown : errorMessage(error),
        });
      }
    },
    [client, onUnauthorized],
  );

  const loadOpenChange = useCallback(
    async (view: PolicyView) => {
      try {
        const page = await loadPolicyProposals(client);
        const match = page.items.find(
          (item) =>
            item.action.action === "policy.change" &&
            (item.status === "pending" || item.status === "approved") &&
            item.base_policy_hash === view.policy_hash &&
            item.action.base_policy_hash === view.policy_hash,
        );
        setOpenChange(match ?? null);
      } catch (error) {
        if (error instanceof FlowError && error.status === 401) {
          onUnauthorized();
          return;
        }
        setOpenChange(null);
      }
    },
    [client, onUnauthorized],
  );

  const load = useCallback(async () => {
    setPolicyState({ kind: "loading" });
    // Picks belong to the policy they were made against.
    setWaitChoice(null);
    setOwnPRsChoice(null);
    try {
      const view = await loadPolicy(client);
      if (!view) {
        setPolicyState({ kind: "empty" });
        setOpenChange(null);
        onRepoListedChange?.(false);
        return;
      }
      setPolicyState({ kind: "loaded", view });
      const repo = firstGatedRepo(view.policy);
      onRepoListedChange?.(repo !== null);
      if (repo) {
        await checkEnforce(repo);
      }
      await loadOpenChange(view);
    } catch (error) {
      if (error instanceof FlowError && error.status === 401) {
        onUnauthorized();
        return;
      }
      setPolicyState({ kind: "error", message: errorMessage(error) });
    }
  }, [checkEnforce, client, loadOpenChange, onRepoListedChange, onUnauthorized]);

  useEffect(() => {
    void load();
  }, [load]);

  const onRepoInputChange = (value: string) => {
    repoCheckSeq.current += 1;
    setRepoInput(value);
    setRepoCheck({ kind: "idle" });
    setContinueStep(false);
  };

  const onCheckRepo = async () => {
    if (policyState.kind !== "loaded") {
      return;
    }
    const repo = normalizeRepoInput(session.org, repoInput);
    const seq = repoCheckSeq.current + 1;
    repoCheckSeq.current = seq;
    setContinueStep(false);
    setSubmitError(null);
    if (!repo) {
      setRepoCheck({ kind: "invalid", message: SETUP_COPY.repoNotReadable });
      return;
    }
    setRepoCheck({ kind: "checking" });
    const result = await checkRepo(client, repo, {
      isCurrent: () => repoCheckSeq.current === seq,
      onUnauthorized,
    });
    if (result) {
      setRepoCheck(result);
    }
  };

  const onReviewSign = async () => {
    const policy = policyState.kind === "loaded" ? policyState.view : null;
    if (!policy || repoCheck.kind !== "done" || !repoCheck.result.canContinue || !admin) {
      return;
    }
    setSubmitBusy(true);
    setSubmitError(null);
    setStaleNotice(null);
    const { wait, ownPRs } = setupChoices(policy, session, waitChoice, ownPRsChoice);
    const choices = { repo: repoCheck.repo, wait, ownPRs };
    const proposed = buildStarterPolicy(policy.policy, choices);
    const outcome = await submitPolicyChange(
      proposed,
      { policy_hash: policy.policy_hash, policy_seq: policy.policy_seq },
      { client, navigate },
    );
    setSubmitBusy(false);
    if (outcome.kind === "submitted") {
      return;
    }
    if (outcome.kind === "unauthorized") {
      onUnauthorized();
      return;
    }
    if (outcome.kind === "stale") {
      setStaleNotice(SETUP_COPY.stale);
      repoCheckSeq.current += 1;
      setRepoCheck({ kind: "idle" });
      setContinueStep(false);
      await load();
      return;
    }
    setSubmitError(
      outcome.failure === "unauthorized"
        ? outcome.message
        : describePolicySubmitFailure(outcome.failure, outcome.message),
    );
  };

  const openChangePath = openChange
    ? resolveApproveUrl(openChange.approve_url, proposalPath(openChange.proposal_id))
    : null;

  return (
    <SetupScreen
      session={session}
      policyState={policyState}
      openChange={openChange}
      repoInput={repoInput}
      repoCheck={repoCheck}
      continueStep={continueStep}
      waitChoice={waitChoice}
      ownPRsChoice={ownPRsChoice}
      submitBusy={submitBusy}
      submitError={submitError}
      staleNotice={staleNotice}
      enforce={enforce}
      onRepoInputChange={onRepoInputChange}
      onCheckRepo={() => void onCheckRepo()}
      onContinue={() => setContinueStep(true)}
      onWaitChange={setWaitChoice}
      onOwnPRsChange={setOwnPRsChoice}
      onReviewSign={() => void onReviewSign()}
      onOpenChange={() => {
        if (openChangePath) {
          navigate(openChangePath);
        }
      }}
      onCheckEnforce={(repo) => void checkEnforce(repo)}
    />
  );
}
