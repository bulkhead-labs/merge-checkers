import { useCallback, useEffect, useMemo, useState } from "react";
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
  normalizeRepoInput,
  STARTER_WAIT_24H,
  STARTER_WAIT_NONE,
  type StarterWait,
} from "../policy/setup";
import { describePolicySubmitFailure, submitPolicyChange } from "./PolicyEdit";
import {
  evaluateEnforceDoctor,
  evaluateRepoDoctor,
  findingsForRepo,
  type EnforceDoctorState,
  type RepoDoctorResult,
} from "../setup/doctor";
import { firstGatedRepo, isAdminSession, setupSteps } from "../setup/steps";
import { proposalPath, resolveApproveUrl } from "../routes";
import { TEST_IDS } from "../testids";

export const SETUP_COPY = {
  repoNotReadable: "We can't find that repo, or the App isn't installed on it.",
  couldntCheck: "Couldn't check",
  githubDown: "GitHub didn't answer. Try again.",
  notEnforcing: "Not enforcing yet: holds warn but don't block",
  stale: "The rules changed while you were here. Check them again.",
  readOnly: "Only admins can connect a repo and sign the starter rules. Ask an admin to finish setup.",
  cannotEnforce: "This repository can't be enforced with this GitHub plan.",
  done: "The check is required on GitHub and pinned to this App.",
} as const;

type PolicyState =
  | { kind: "loading" }
  | { kind: "empty" }
  | { kind: "error"; message: string }
  | { kind: "loaded"; view: PolicyView };

type RepoCheckState =
  | { kind: "idle" }
  | { kind: "checking" }
  | { kind: "invalid"; message: string }
  | { kind: "unavailable"; message: string }
  | { kind: "done"; repo: string; result: RepoDoctorResult };

type EnforceState =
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
  const [waitChoice, setWaitChoice] = useState<StarterWait>(STARTER_WAIT_NONE);
  const [ownPRs, setOwnPRs] = useState(false);
  const [submitBusy, setSubmitBusy] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [staleNotice, setStaleNotice] = useState<string | null>(null);
  const [enforce, setEnforce] = useState<EnforceState>({ kind: "idle" });

  const policy = policyState.kind === "loaded" ? policyState.view : null;
  const gatedRepo = firstGatedRepo(policy?.policy);
  const checkDone = enforce.kind === "done" && enforce.state.kind === "done";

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

  const onCheckRepo = async () => {
    if (!policy) {
      return;
    }
    const repo = normalizeRepoInput(session.org, repoInput);
    setContinueStep(false);
    setSubmitError(null);
    if (!repo) {
      setRepoCheck({ kind: "invalid", message: SETUP_COPY.repoNotReadable });
      return;
    }
    setRepoCheck({ kind: "checking" });
    try {
      const report = await runDoctorFlow(client, repo);
      setRepoCheck({ kind: "done", repo, result: evaluateRepoDoctor(report, repo) });
    } catch (error) {
      if (error instanceof FlowError && error.status === 401) {
        onUnauthorized();
        return;
      }
      if (error instanceof FlowError && error.status === 400) {
        setRepoCheck({ kind: "invalid", message: SETUP_COPY.repoNotReadable });
        return;
      }
      setRepoCheck({
        kind: "unavailable",
        message: isGithubDown(error) ? SETUP_COPY.githubDown : errorMessage(error),
      });
    }
  };

  const onReviewSign = async () => {
    if (!policy || repoCheck.kind !== "done" || !repoCheck.result.canContinue || !admin) {
      return;
    }
    setSubmitBusy(true);
    setSubmitError(null);
    setStaleNotice(null);
    const choices = { repo: repoCheck.repo, wait: waitChoice, ownPRs };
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

  const choices = useMemo(
    () => ({
      repo: repoCheck.kind === "done" ? repoCheck.repo : "",
      wait: waitChoice,
      ownPRs,
    }),
    [ownPRs, repoCheck, waitChoice],
  );

  const steps = setupSteps({ signedIn: true, hasRepo: gatedRepo !== null, checkDone });
  const openChangePath = openChange
    ? resolveApproveUrl(openChange.approve_url, proposalPath(openChange.proposal_id))
    : null;

  const findings =
    repoCheck.kind === "done"
      ? findingsForRepo(
          { schema: "mc-doctor-report-v1", findings: repoCheck.result.findings },
          repoCheck.repo,
        ).filter((finding) => finding.status !== "ok")
      : [];

  return (
    <section className="screen setup-screen" data-testid={TEST_IDS.setup} aria-labelledby="setup-title">
      <header className="page-header">
        <div className="page-header-text">
          <h2 id="setup-title">Set up your gate</h2>
          <p>Five steps to protect your organization&apos;s pull requests.</p>
        </div>
      </header>
      <div data-testid={TEST_IDS.setupSteps}>
        <Stepper steps={steps} />
      </div>

      {policyState.kind === "loading" ? (
        <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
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
                    void onCheckRepo();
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
                        onChange={(event) => {
                          setRepoInput(event.target.value);
                          setRepoCheck({ kind: "idle" });
                          setContinueStep(false);
                        }}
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
                    onClick={() => setContinueStep(true)}
                    disabled={
                      repoCheck.kind !== "done" || !repoCheck.result.canContinue
                    }
                  >
                    Continue
                  </Button>
                </div>
              </Card>

              {continueStep && repoCheck.kind === "done" && repoCheck.result.canContinue ? (
                <Card title="Choose how the starter rules work">
                  {staleNotice ? (
                    <Callout tone="warning" role="status">
                      {staleNotice}
                    </Callout>
                  ) : null}
                  <ProblemBanner message={submitError} />
                  <fieldset className="choice-group">
                    <legend>
                      How long should new keys wait before they can release or approve changes?
                    </legend>
                    <p>
                      Your first key works now. This applies to every key added later, including
                      your own second key.
                    </p>
                    <div className="choice-card">
                      <label className="choice-label">
                        <input
                          type="radio"
                          name="setup-wait"
                          value="none"
                          data-testid={TEST_IDS.setupWaitNone}
                          checked={waitChoice === STARTER_WAIT_NONE}
                          onChange={() => setWaitChoice(STARTER_WAIT_NONE)}
                        />
                        <span>
                          <strong>No wait.</strong> New keys work right away, so a teammate can start
                          today. If someone gets a bad key approved, it also works right away.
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
                          checked={waitChoice === STARTER_WAIT_24H}
                          onChange={() => setWaitChoice(STARTER_WAIT_24H)}
                        />
                        <span>
                          <strong>24 hours.</strong> You get a day to notice and revoke a key nobody
                          expected. New teammates can sign in but can&apos;t release or approve until
                          the next day.
                        </span>
                      </label>
                    </div>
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
                        onChange={(event) => setOwnPRs(event.target.checked)}
                      />
                      <span>
                        <strong>I work alone: let me release my own pull requests.</strong>
                      </span>
                    </label>
                    <p className="hint">
                      By default nobody can release a pull request they wrote. If you&apos;re the only
                      person here, your own workflow edits will stay held until someone else joins.
                      Turning this on means your key alone can release your own code.
                    </p>
                  </div>

                  <StarterSummary choices={choices} testId={TEST_IDS.setupSummary} />

                  {openChange ? (
                    <Callout tone="info" title="A rules change is already open">
                      <p>Continue the open change instead of making a second one.</p>
                      <Button
                        type="button"
                        variant="secondary"
                        data-testid={TEST_IDS.setupOpenChange}
                        onClick={() => {
                          if (openChangePath) {
                            navigate(openChangePath);
                          }
                        }}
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
                      onClick={() => void onReviewSign()}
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
                  onClick={() => void checkEnforce(gatedRepo)}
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
                    <Callout tone="good">{SETUP_COPY.done}</Callout>
                  ) : null}
                  {enforce.state.kind === "not-enforcing" ? (
                    <>
                      <Callout tone="warning">{SETUP_COPY.notEnforcing}</Callout>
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
