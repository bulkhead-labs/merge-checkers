import { useCallback, useEffect, useState } from "react";
import type {
  ApiClient,
  PolicyCheck,
  PolicyDocument,
  PolicyModelEndpoint,
  PolicyView,
} from "../api/client";
import { FlowError, loadPolicy } from "../auth/flows";
import { Button } from "../components/Button";
import { Callout } from "../components/Callout";
import { Card } from "../components/Card";
import { CopyField } from "../components/CopyField";
import { Details } from "../components/Details";
import { FieldList } from "../components/FieldList";
import { Link } from "../components/Link";
import { ProblemBanner } from "../components/ProblemBanner";
import { StatusBadge } from "../components/StatusBadge";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { TextBlock } from "../components/TextBlock";
import { formatWhen } from "../lib/keystate";
import { overviewErrorMessage, ROLE_CANNOT_SEE, type DoctorRead } from "../lib/overview";
import { peopleLine } from "../lib/prwords";
import { usePeopleNames } from "../lib/usePeopleNames";
import { endpointHost, keyModelsLine } from "../policy/summary";
import { repoPosture, type PostureRow } from "../setup/doctor";
import { SETUP_COPY } from "../setup/enforce";
import { gatedRepoList } from "../setup/steps";
import { useRepoDoctors } from "../setup/useRepoDoctors";
import { screenTestId, TEST_IDS } from "../testids";
import { formatClassWeights, POLICY_CLASSES } from "./Policy";

export { endpointHost, UNPARSEABLE_ENDPOINT_HOST } from "../policy/summary";

function rawNumber(value: number | undefined): string {
  return value === undefined ? "Not set" : String(value);
}

function rawSeconds(value: number | undefined): string {
  return value === undefined ? "Not set" : `${value}s`;
}

function rawBoolean(value: boolean | undefined): string {
  return value === undefined ? "Not set" : String(value);
}

function rawList(values: readonly string[] | null | undefined, empty: string): string {
  return values && values.length > 0 ? values.join(", ") : empty;
}

function modelCheckIds(policy: PolicyDocument): Map<string, string[]> {
  const used = new Map<string, string[]>();
  for (const check of policy.checks ?? []) {
    const ref = check.llm?.model;
    if (!ref) {
      continue;
    }
    const ids = used.get(ref);
    if (ids) {
      ids.push(check.id);
    } else {
      used.set(ref, [check.id]);
    }
  }
  return used;
}

function CheckCard({ check, policy }: { check: PolicyCheck; policy: PolicyDocument }) {
  const kind = check.kind ?? "rule";
  const llm = check.llm;
  const endpoint = llm ? policy.models?.[llm.model] : undefined;
  const modelFields = llm
    ? [
        { label: "Model ref", value: llm.model, mono: true },
        {
          label: "Vendor",
          value: endpoint?.provider ?? "Unknown vendor (model not listed in policy models)",
        },
        {
          label: "Endpoint host",
          value: endpoint
            ? endpointHost(endpoint.base_url)
            : "Unknown endpoint host (model not listed in policy models)",
          mono: endpoint ? true : undefined,
        },
      ]
    : kind === "llm"
      ? [{ label: "Model ref", value: "Missing LLM configuration" }]
      : [{ label: "Model ref", value: "None (rule check)" }];

  return (
    <article className="check-card">
      <div className="check-card-heading">
        <h4 className="mono">{check.id}</h4>
        <span className="badge-list">
          <StatusBadge status={check.mode} />
          <StatusBadge status={kind} />
        </span>
      </div>
      <FieldList
        fields={[
          { label: "Mode", value: check.mode },
          { label: "Kind", value: kind },
          { label: "Weight", value: String(check.weight) },
          { label: "Class weights", value: formatClassWeights(check) },
          ...modelFields,
        ]}
      />
      {llm ? <TextBlock text={llm.prompt} label="Prompt (plain text)" /> : null}
    </article>
  );
}

function ModelCard({
  modelRef,
  endpoint,
  usedBy,
}: {
  modelRef: string;
  endpoint: PolicyModelEndpoint;
  usedBy: string[];
}) {
  const price = endpoint.price;
  const limits = endpoint.limits;
  const capability = endpoint.capability;
  return (
    <article className="check-card">
      <div className="check-card-heading">
        <h4 className="mono">{modelRef}</h4>
        <StatusBadge status={endpoint.provider} />
      </div>
      <FieldList
        fields={[
          { label: "Provider", value: endpoint.provider },
          { label: "Model", value: endpoint.model, mono: true },
          { label: "Endpoint host", value: endpointHost(endpoint.base_url), mono: true },
          { label: "Key name", value: endpoint.key_name, mono: true },
          {
            label: "Price (micros per million tokens)",
            value: `input ${price.input_micros_per_mtok}, output ${price.output_micros_per_mtok}`,
          },
          {
            label: "Limits",
            value: `context ${limits.context_tokens} tokens, max output ${limits.max_output_tokens} tokens`,
          },
          {
            label: "Capability",
            value: `v${capability.v}, structured output tier ${capability.structured_output_tier}, refusals ${capability.refusals}, think tags ${String(capability.reasoning_output.think_tags)}, reasoning content ${String(capability.reasoning_output.reasoning_content)}`,
          },
          {
            label: "Used by checks",
            value: usedBy.length > 0 ? usedBy.join(", ") : "No checks reference this model",
            mono: usedBy.length > 0,
          },
        ]}
      />
    </article>
  );
}

function PostureFindingRow({ row }: { row: PostureRow }) {
  const finding = row.finding;
  return (
    <li className="posture-row">
      <div className="posture-row-head">
        <StatusBadge
          status={row.status === "problem" ? "error" : "unknown"}
          label={row.status === "problem" ? "Problem" : "Couldn't check"}
        />
        <strong>{row.label}</strong>
      </div>
      {finding?.evidence ? <p className="posture-row-evidence">{finding.evidence}</p> : null}
      {finding?.fix ? <p className="hint">Fix: {finding.fix}</p> : null}
      {finding?.person_only ? <p className="hint">Only a person can fix this.</p> : null}
    </li>
  );
}

function PostureRepoCard({
  repo,
  state,
  onCheck,
}: {
  repo: string;
  state: DoctorRead;
  onCheck?: (repo: string) => void;
}) {
  const title = <span className="mono break-all">{repo}</span>;
  const checkButton = (label: string, disabled = false) => (
    <div className="enroll-actions">
      <Button
        variant="secondary"
        data-testid={TEST_IDS.postureRepoCheckButton}
        onClick={() => onCheck?.(repo)}
        disabled={disabled}
      >
        {label}
      </Button>
    </div>
  );
  if (state.kind === "idle" || state.kind === "checking") {
    return (
      <Card className="posture-repo-card" testId={TEST_IDS.postureRepo} title={title}>
        <div data-testid={TEST_IDS.postureRepoStatus}>
          <p className="status-text" role={state.kind === "checking" ? "status" : undefined}>
            {state.kind === "checking"
              ? "Checking GitHub…"
              : "Not checked yet. This page checks the first 10 repos by itself."}
          </p>
        </div>
        {state.kind === "checking" ? checkButton("Checking…", true) : checkButton("Check now")}
      </Card>
    );
  }
  if (state.kind === "error") {
    const forbidden = state.forbidden === true || state.message === ROLE_CANNOT_SEE;
    return (
      <Card className="posture-repo-card" testId={TEST_IDS.postureRepo} title={title}>
        <div data-testid={TEST_IDS.postureRepoStatus}>
          <Callout tone="warning">
            {forbidden ? "Your role can't see this. Ask an Admin." : SETUP_COPY.couldntCheck}
          </Callout>
        </div>
        {forbidden ? null : (
          <>
            <ProblemBanner message={state.message} />
            <p className="hint">
              Choose Check again. If it keeps failing, check that the gate and its signer are
              running.
            </p>
            {checkButton("Check again")}
          </>
        )}
      </Card>
    );
  }
  const posture = repoPosture(state.report, repo);
  const checkedAt = formatWhen(new Date(state.checkedAt).toISOString());
  const owner = repo.includes("/") ? (repo.split("/")[0] ?? repo) : repo;
  const calloutTone = posture.tone === "good" ? "good" : posture.tone === "bad" ? "bad" : "warning";
  const passingSummary =
    posture.okCount === 1 ? "1 setting is OK" : `${posture.okCount} settings are OK`;
  return (
    <Card className="posture-repo-card" testId={TEST_IDS.postureRepo} title={title}>
      <div data-testid={TEST_IDS.postureRepoStatus}>
        <Callout tone={calloutTone}>{posture.headline}</Callout>
      </div>
      <p className="hint">Checked {checkedAt}.</p>
      {posture.branch ? (
        <p className="hint">
          Only the default branch, <code>{posture.branch}</code>, was checked.
        </p>
      ) : null}
      {posture.problems.length > 0 ? (
        <ul className="plain-list posture-rows">
          {posture.problems.map((row, index) => (
            <PostureFindingRow key={`problem-${row.id}-${index}`} row={row} />
          ))}
        </ul>
      ) : null}
      {posture.couldntCheck.length > 0 ? (
        <ul className="plain-list posture-rows">
          {posture.couldntCheck.map((row, index) => (
            <PostureFindingRow key={`couldnt-${row.id}-${index}`} row={row} />
          ))}
        </ul>
      ) : null}
      {posture.passing.length > 0 ? (
        <Details summary={passingSummary}>
          <ul className="plain-list">
            {posture.passing.map((row) => (
              <li key={row.id}>{row.label}</li>
            ))}
          </ul>
        </Details>
      ) : null}
      {posture.enforce.kind === "not-enforcing" || posture.enforce.kind === "not-pinned" ? (
        <>
          <CopyField
            label="Command to run on the server"
            value={`mc enforce --org ${owner} ${repo}`}
          />
          <p className="hint">
            Run this on the server. It only prints <code>gh api</code> commands, which a GitHub
            admin then runs.
          </p>
        </>
      ) : null}
      {checkButton("Check again")}
    </Card>
  );
}

function EnforceSection({
  view,
  doctorStates,
  onCheckRepo,
}: {
  view: PolicyView;
  doctorStates: Record<string, DoctorRead>;
  onCheckRepo?: (repo: string) => void;
}) {
  const repos = gatedRepoList(view.policy);
  return (
    <section
      className="detail-section posture-enforce"
      data-testid={TEST_IDS.postureDriftStatus}
      aria-labelledby="posture-enforce-title"
    >
      <h3 id="posture-enforce-title">Does GitHub enforce the gate?</h3>
      {repos.length === 0 ? (
        <div className="empty-state">
          No repos are connected, so there is nothing to check on GitHub.{" "}
          <Link to="/setup">Open Setup</Link>
        </div>
      ) : (
        <div className="posture-repos">
          {repos.map((repo) => (
            <PostureRepoCard
              key={repo}
              repo={repo}
              state={doctorStates[repo] ?? { kind: "idle" }}
              onCheck={onCheckRepo}
            />
          ))}
        </div>
      )}
      <div className="posture-not-checked">
        <h4>What this page doesn&apos;t check</h4>
        <ul className="plain-list">
          <li>
            Branches other than the default one. Run{" "}
            <code>mc doctor --org ORG --repo OWNER/REPO --branch NAME</code> for those.
          </li>
          <li>
            The event-log mirror. <code>mc doctor --host</code> checks it from the server.
          </li>
          <li>Deploy keys, other Apps with write access, and org owners.</li>
          <li>Where models run and what rules they meet. The policy has no field for that.</li>
        </ul>
      </div>
    </section>
  );
}

function LoadedPosture({
  view,
  names,
  doctorStates,
  onCheckRepo,
}: {
  view: PolicyView;
  names: Record<string, string> | null;
  doctorStates: Record<string, DoctorRead>;
  onCheckRepo?: (repo: string) => void;
}) {
  const policy = view.policy;
  const repos = policy.repos ?? [];
  const checks = policy.checks ?? [];
  const models = Object.entries(policy.models ?? {}).sort(([a], [b]) => a.localeCompare(b));
  const usedByModel = modelCheckIds(policy);
  const classPaths = Object.entries(policy.class_paths ?? {}).sort(([a], [b]) =>
    a.localeCompare(b),
  );
  const release = policy.release;
  const governance = policy.governance;
  const approvers = release?.approvers ?? [];
  const aaguids = release?.aaguids ?? [];
  const admins = governance?.admins;

  return (
    <>
      <EnforceSection view={view} doctorStates={doctorStates} onCheckRepo={onCheckRepo} />

      <section
        className="detail-section"
        data-testid={TEST_IDS.postureGatedRepos}
        aria-labelledby="posture-gated-title"
      >
        <h3 id="posture-gated-title">Gated repositories</h3>
        <p className="hint">
          Only repositories listed here are gated by this policy; repositories not listed are not
          gated by it. A full repository inventory is not available yet.
        </p>
        {repos.length === 0 ? (
          <p className="status-text">
            No repositories are listed in this policy; none are gated by it.
          </p>
        ) : (
          <ul className="plain-list">
            {repos.map((repo) => (
              <li key={repo} className="mono break-all">
                {repo}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section
        className="detail-section"
        data-testid={TEST_IDS.postureChecks}
        aria-labelledby="posture-checks-title"
      >
        <h3 id="posture-checks-title">Checks and weights</h3>
        <p className="hint">
          Required checks count toward hold and pass thresholds; advisory checks do not. Each check
          is shown with its mode, kind, weight, class weights and model or vendor when it runs on a
          model.
        </p>
        {checks.length === 0 ? (
          <p className="status-text">No checks are configured in this policy.</p>
        ) : (
          checks.map((check) => <CheckCard key={check.id} check={check} policy={policy} />)
        )}
      </section>

      <section className="detail-section" aria-labelledby="posture-thresholds-title">
        <h3 id="posture-thresholds-title">Thresholds</h3>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">Class</th>
                <th scope="col">Hold</th>
                <th scope="col">Pass</th>
              </tr>
            </thead>
            <tbody>
              {POLICY_CLASSES.map((cls) => {
                const thresholds = policy.thresholds?.[cls];
                return (
                  <tr key={cls}>
                    <td>{cls}</td>
                    <td>{rawNumber(thresholds?.hold)}</td>
                    <td>{rawNumber(thresholds?.pass)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className="detail-section" aria-labelledby="posture-class-paths-title">
        <h3 id="posture-class-paths-title">Class paths</h3>
        <p className="hint">Changed paths that map a pull request to a change class.</p>
        {classPaths.length === 0 ? (
          <p className="status-text">No class paths are configured in this policy.</p>
        ) : (
          classPaths.map(([cls, paths]) => (
            <div key={cls}>
              <div className="field-label">{cls}</div>
              {paths.length === 0 ? (
                <p className="status-text">None</p>
              ) : (
                <ul className="plain-list">
                  {paths.map((path) => (
                    <li key={path} className="mono break-all">
                      {path}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ))
        )}
      </section>

      <section className="detail-section" aria-labelledby="posture-release-title">
        <h3 id="posture-release-title">Release and governance</h3>
        <h4>Release quorum and rules</h4>
        <FieldList
          fields={[
            { label: "Required people (release quorum)", value: rawNumber(release?.required) },
            {
              label: "Approvers",
              value: approvers.length > 0 ? peopleLine(approvers, names) : "None",
            },
            { label: "Allow initiators", value: rawBoolean(release?.allow_initiators) },
            {
              label: "Allow synced passkeys",
              value: rawBoolean(release?.allow_synced_passkeys),
            },
            { label: "Allowed key models", value: keyModelsLine(aaguids) },
            { label: "Release request TTL", value: rawSeconds(release?.request_ttl_seconds) },
          ]}
        />
        <h4>Governance</h4>
        <FieldList
          fields={[
            {
              label: "Admins",
              value: admins && admins.length > 0 ? peopleLine(admins, names) : "Not set",
            },
            { label: "Admin quorum", value: rawNumber(governance?.admin_quorum) },
            {
              label: "Enrollment delay",
              value: rawSeconds(governance?.enrollment_delay_seconds),
            },
            { label: "Change delay", value: rawSeconds(governance?.change_delay_seconds) },
            {
              label: "Approval rounds to add someone",
              value: rawNumber(governance?.person_add_rounds),
            },
          ]}
        />
      </section>

      <section
        className="detail-section"
        data-testid={TEST_IDS.postureModels}
        aria-labelledby="posture-models-title"
      >
        <h3 id="posture-models-title">Models and vendors</h3>
        <p className="hint">
          Model keys, vendors and endpoint hosts come from the policy; key names only, never key
          values. The policy has no jurisdiction or compliance-provider field. Model keys are
          sorted.
        </p>
        {models.length === 0 ? (
          <p className="status-text">No model endpoints are configured in this policy.</p>
        ) : (
          models.map(([modelRef, endpoint]) => (
            <ModelCard
              key={modelRef}
              modelRef={modelRef}
              endpoint={endpoint}
              usedBy={usedByModel.get(modelRef) ?? []}
            />
          ))
        )}
      </section>

      <TechnicalDetails>
        <div data-testid={TEST_IDS.posturePolicyVersion}>
          <FieldList
            fields={[
              { label: "Rules fingerprint", value: view.policy_hash, mono: true },
              { label: "Rules version", value: String(view.policy_seq), mono: true },
              {
                label: "Approver ids",
                value: rawList(approvers, "None"),
                mono: approvers.length > 0,
              },
              {
                label: "Admin ids",
                value: rawList(admins, "Not set"),
                mono: !!admins && admins.length > 0,
              },
              {
                label: "AAGUID allowlist",
                value: rawList(aaguids, "None"),
                mono: aaguids.length > 0,
              },
            ]}
          />
        </div>
      </TechnicalDetails>
    </>
  );
}

export type PostureViewState =
  | { kind: "loading" }
  | { kind: "empty" }
  | { kind: "error"; message: string }
  | { kind: "loaded"; view: PolicyView };

export interface PostureScreenProps {
  view: PostureViewState;
  names?: Record<string, string> | null;
  doctorStates?: Record<string, DoctorRead>;
  onRefresh?: () => void;
  onCheckRepo?: (repo: string) => void;
}

export function PostureScreen({
  view,
  names = null,
  doctorStates = {},
  onRefresh,
  onCheckRepo,
}: PostureScreenProps) {
  return (
    <section
      className="screen posture-screen"
      data-testid={screenTestId(TEST_IDS.posture, view.kind === "loaded" || view.kind === "empty")}
      aria-labelledby="posture-title"
    >
      <div className="screen-heading">
        <div>
          <h2 id="posture-title">Status</h2>
          <p>
            Whether GitHub enforces the gate on each connected repo, what the current verified
            rules gate, and which checks run on which models and vendors.
          </p>
        </div>
        {onRefresh ? (
          <button
            type="button"
            className="button-secondary"
            data-testid={TEST_IDS.postureRefreshButton}
            onClick={onRefresh}
            disabled={view.kind === "loading"}
          >
            {view.kind === "loading" ? "Refreshing…" : "Refresh"}
          </button>
        ) : null}
      </div>

      {view.kind === "loading" ? (
        <p className="status-text" role="status" data-testid={TEST_IDS.postureLoading}>
          Loading status…
        </p>
      ) : null}
      {view.kind === "error" ? (
        <>
          <ProblemBanner message={view.message} />
          <p className="hint">Choose Refresh to try again.</p>
        </>
      ) : null}
      {view.kind === "empty" ? (
        <div className="empty-state" data-testid={TEST_IDS.postureEmpty}>
          No policy version has been recorded yet for this organization, so there is no status to
          show. <Link to="/setup">Open Setup</Link> to see what&apos;s left to do.
        </div>
      ) : null}
      {view.kind === "loaded" ? (
        <LoadedPosture
          view={view.view}
          names={names}
          doctorStates={doctorStates}
          onCheckRepo={onCheckRepo}
        />
      ) : null}
    </section>
  );
}

export interface PosturePageProps {
  client: ApiClient;
  onUnauthorized: () => void;
}

export function PosturePage({ client, onUnauthorized }: PosturePageProps) {
  const { names, refreshNames } = usePeopleNames(client);
  const [view, setView] = useState<PostureViewState>({ kind: "loading" });
  const { states, start, checkRepo } = useRepoDoctors({ client, onUnauthorized });

  const load = useCallback(async () => {
    setView({ kind: "loading" });
    try {
      const loaded = await loadPolicy(client);
      refreshNames();
      setView(loaded ? { kind: "loaded", view: loaded } : { kind: "empty" });
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setView({ kind: "error", message: overviewErrorMessage(err) });
    }
  }, [client, onUnauthorized, refreshNames]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (view.kind === "loaded") {
      start(gatedRepoList(view.view.policy));
    } else {
      start([]);
    }
  }, [view, start]);

  return (
    <PostureScreen
      view={view}
      names={names}
      doctorStates={states}
      onRefresh={() => void load()}
      onCheckRepo={(repo) => void checkRepo(repo)}
    />
  );
}
