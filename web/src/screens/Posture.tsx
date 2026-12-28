import { useCallback, useEffect, useState } from "react";
import type {
  ApiClient,
  PolicyCheck,
  PolicyDocument,
  PolicyModelEndpoint,
  PolicyView,
} from "../api/client";
import { errorMessage, FlowError, loadPolicy } from "../auth/flows";
import { FieldList } from "../components/FieldList";
import { ProblemBanner } from "../components/ProblemBanner";
import { StatusBadge } from "../components/StatusBadge";
import { TextBlock } from "../components/TextBlock";
import { screenTestId, TEST_IDS } from "../testids";
import { formatClassWeights, POLICY_CLASSES } from "./Policy";

export const UNPARSEABLE_ENDPOINT_HOST = "Unparseable base URL";

/** Parses only the host (and non-default port) from a model base URL. */
export function endpointHost(baseUrl: string): string {
  try {
    const url = new URL(baseUrl);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return UNPARSEABLE_ENDPOINT_HOST;
    }
    return url.host || UNPARSEABLE_ENDPOINT_HOST;
  } catch {
    return UNPARSEABLE_ENDPOINT_HOST;
  }
}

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

function LoadedPosture({ view }: { view: PolicyView }) {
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
      <div data-testid={TEST_IDS.posturePolicyVersion}>
        <FieldList
          fields={[
            { label: "Policy hash", value: view.policy_hash, mono: true },
            { label: "Policy version (seq)", value: String(view.policy_seq), mono: true },
          ]}
        />
      </div>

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
              value: rawList(approvers, "None"),
              mono: approvers.length > 0,
            },
            { label: "Allow initiators", value: rawBoolean(release?.allow_initiators) },
            {
              label: "Allow synced passkeys",
              value: rawBoolean(release?.allow_synced_passkeys),
            },
            {
              label: "AAGUID allowlist",
              value: rawList(aaguids, "None"),
              mono: aaguids.length > 0,
            },
            { label: "Release request TTL", value: rawSeconds(release?.request_ttl_seconds) },
          ]}
        />
        <h4>Governance</h4>
        <FieldList
          fields={[
            {
              label: "Admins",
              value: rawList(admins, "Not set"),
              mono: !!admins && admins.length > 0,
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

      <section
        className="detail-section"
        data-testid={TEST_IDS.postureDriftStatus}
        aria-labelledby="posture-unavailable-title"
      >
        <h3 id="posture-unavailable-title">Not available yet</h3>
        <p className="hint">
          These posture checks are unavailable and not yet implemented (follow-up #127). None of
          them is reported as OK here.
        </p>
        <ul className="plain-list">
          <li>
            <strong>Drift:</strong> Unavailable — not yet implemented (follow-up #127). Installed
            GitHub protections are not compared with this policy.
          </li>
          <li>
            <strong>Doctor host findings:</strong> Unavailable — not yet implemented (follow-up
            #127). The CLI command mc doctor --host is not shown here.
          </li>
          <li>
            <strong>Jurisdiction / compliance provider checks:</strong> Unavailable — not yet
            implemented (follow-up #127). The policy has no jurisdiction or compliance-provider
            field, and no such checks run.
          </li>
        </ul>
      </section>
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
  onRefresh?: () => void;
}

export function PostureScreen({ view, onRefresh }: PostureScreenProps) {
  return (
    <section
      className="screen posture-screen"
      data-testid={screenTestId(TEST_IDS.posture, view.kind === "loaded" || view.kind === "empty")}
      aria-labelledby="posture-title"
    >
      <div className="screen-heading">
        <div>
          <h2 id="posture-title">Posture</h2>
          <p>
            What the current verified policy gates, which checks run on which models and vendors,
            and which posture areas are not available yet.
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
          Loading posture…
        </p>
      ) : null}
      {view.kind === "error" ? <ProblemBanner message={view.message} /> : null}
      {view.kind === "empty" ? (
        <div className="empty-state" data-testid={TEST_IDS.postureEmpty}>
          No policy version has been recorded yet for this organization, so there is no posture to
          show.
        </div>
      ) : null}
      {view.kind === "loaded" ? <LoadedPosture view={view.view} /> : null}
    </section>
  );
}

export interface PosturePageProps {
  client: ApiClient;
  onUnauthorized: () => void;
}

export function PosturePage({ client, onUnauthorized }: PosturePageProps) {
  const [view, setView] = useState<PostureViewState>({ kind: "loading" });

  const load = useCallback(async () => {
    setView({ kind: "loading" });
    try {
      const loaded = await loadPolicy(client);
      setView(loaded ? { kind: "loaded", view: loaded } : { kind: "empty" });
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setView({ kind: "error", message: errorMessage(err) });
    }
  }, [client, onUnauthorized]);

  useEffect(() => {
    void load();
  }, [load]);

  return <PostureScreen view={view} onRefresh={() => void load()} />;
}
