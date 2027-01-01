import { Fragment, useCallback, useEffect, useState } from "react";
import type {
  ApiClient,
  PolicyCheck,
  PolicyDocument,
  PolicyModelEndpoint,
  PolicyView,
  ProposalSummary,
} from "../api/client";
import { FlowError, loadPolicy, loadPolicyProposals } from "../auth/flows";
import { Callout } from "../components/Callout";
import { FieldList } from "../components/FieldList";
import { Link } from "../components/Link";
import { ProblemBanner } from "../components/ProblemBanner";
import { StatusBadge } from "../components/StatusBadge";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { TextBlock } from "../components/TextBlock";
import { overviewErrorMessage } from "../lib/overview";
import { lookup } from "../lib/activity";
import { formatWhen } from "../lib/keystate";
import { peopleLine } from "../lib/prwords";
import { usePeopleNames } from "../lib/usePeopleNames";
import {
  keyModelsLine,
  POLICY_CLASSES,
  policySummary,
  requiredWeightTotal,
  type SummaryLine,
  type SummarySegment,
} from "../policy/summary";
import { proposalPath } from "../routes";
import { screenTestId, TEST_IDS } from "../testids";
import { shortId } from "../lib/prpaths";
import { formatTimestamp } from "./Keys";

export {
  effectiveClassWeight,
  POLICY_CLASSES,
  requiredWeightTotal,
} from "../policy/summary";
export type { PolicyClassName } from "../policy/summary";

export function formatClassWeights(check: PolicyCheck): string {
  const overrides = check.class_weights;
  if (!overrides) {
    return "None (uses weight)";
  }
  const parts: string[] = [];
  for (const cls of POLICY_CLASSES) {
    const value = overrides[cls];
    if (value !== undefined) {
      parts.push(`${cls}: ${value}`);
    }
  }
  return parts.length === 0 ? "None (uses weight)" : parts.join(", ");
}

export function formatAdminQuorum(value: number | undefined): string {
  if (value === undefined) {
    return "Default (0 — all effective admins)";
  }
  if (value === 0) {
    return "0 (all effective admins)";
  }
  return String(value);
}

export function formatEnrollmentDelay(value: number | undefined): string {
  if (value === undefined) {
    return "Default (86400s / 24h)";
  }
  if (value === 0) {
    return "0s (disabled)";
  }
  if (value === 86400) {
    return "86400s (24 hours)";
  }
  return `${value}s`;
}

export function formatChangeDelay(value: number | undefined): string {
  if (value === undefined) {
    return "Default (0s / no delay)";
  }
  if (value === 0) {
    return "0s (no delay)";
  }
  return `${value}s`;
}

export function formatAddRounds(value: number | undefined): string {
  if (value === undefined) {
    return "Default (1 round)";
  }
  if (value === 1) {
    return "1 round";
  }
  if (value === 2) {
    return "2 rounds";
  }
  return String(value);
}

export function formatRequestTtl(value: number | undefined): string {
  if (value === undefined || value === 0) {
    return "Default (3600s / 1h)";
  }
  return `${value}s`;
}

export type PolicyViewState =
  | { kind: "loading" }
  | { kind: "empty" }
  | { kind: "error"; message: string }
  | { kind: "loaded"; view: PolicyView };

export interface PolicyScreenProps {
  view: PolicyViewState;
  names?: Record<string, string> | null;
  proposals?: ProposalSummary[] | null;
  proposalsNextCursor?: string | null;
  proposalsLoading?: boolean;
  proposalsLoadingMore?: boolean;
  proposalsError?: string | null;
  onRefresh?: () => void;
  onLoadMore?: () => void;
}

function formatRule(rule: PolicyCheck["rule"]): string {
  if (!rule) {
    return "None (legacy default)";
  }
  return `${rule.type} (${rule.classes.join(", ")})`;
}

function CheckCard({ check }: { check: PolicyCheck }) {
  const kind = check.kind ?? "rule";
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
          { label: "Weight", value: String(check.weight) },
          { label: "Class weights", value: formatClassWeights(check) },
          { label: "Kind", value: kind },
          { label: "Rule", value: formatRule(check.rule) },
        ]}
      />
      {check.llm ? (
        <>
          <TextBlock text={check.llm.prompt} label="Prompt (plain text)" />
          <FieldList
            fields={[
              { label: "Model ref", value: check.llm.model, mono: true },
              { label: "Max input bytes", value: String(check.llm.max_input_bytes) },
              { label: "Max output tokens", value: String(check.llm.max_output_tokens) },
              { label: "Max cost micros", value: String(check.llm.max_cost_micros) },
              { label: "Timeout seconds", value: String(check.llm.timeout_seconds) },
              {
                label: "Rate limit",
                value: `${check.llm.rate_limit.runs} runs / ${check.llm.rate_limit.window_seconds}s`,
              },
              {
                label: "Spend cap",
                value: `${check.llm.spend_cap.micros} micros / ${check.llm.spend_cap.window_seconds}s`,
              },
              { label: "Fallback", value: String(check.llm.fallback ?? false) },
            ]}
          />
        </>
      ) : null}
    </article>
  );
}

function ModelCard({ modelRef, endpoint }: { modelRef: string; endpoint: PolicyModelEndpoint }) {
  return (
    <article className="check-card">
      <div className="check-card-heading">
        <h4 className="mono">{modelRef}</h4>
        <StatusBadge status={endpoint.provider} />
      </div>
      <TextBlock text={endpoint.base_url} label="Base URL (plain text)" />
      <FieldList
        fields={[
          { label: "Provider", value: endpoint.provider },
          { label: "Model", value: endpoint.model, mono: true },
          { label: "Key name", value: endpoint.key_name, mono: true },
          {
            label: "Price (micros per million tokens)",
            value: `input ${endpoint.price.input_micros_per_mtok}, output ${endpoint.price.output_micros_per_mtok}`,
          },
          {
            label: "Limits",
            value: `context ${endpoint.limits.context_tokens} tokens, max output ${endpoint.limits.max_output_tokens} tokens`,
          },
          {
            label: "Capability",
            value: `v${endpoint.capability.v}, structured output tier ${endpoint.capability.structured_output_tier}, refusals ${endpoint.capability.refusals}, think tags ${String(endpoint.capability.reasoning_output.think_tags)}, reasoning content ${String(endpoint.capability.reasoning_output.reasoning_content)}`,
          },
        ]}
      />
    </article>
  );
}

function SummarySegmentView({ segment }: { segment: SummarySegment }) {
  if ("code" in segment) {
    return <code>{segment.code}</code>;
  }
  if ("link" in segment) {
    return <Link to={segment.link.to}>{segment.link.label}</Link>;
  }
  return <>{segment.text}</>;
}

function SummaryLineView({ line }: { line: SummaryLine }) {
  const body = line.segments.map((segment, index) => (
    <Fragment key={index}>
      <SummarySegmentView segment={segment} />
    </Fragment>
  ));
  if (line.tone === "warning") {
    return <Callout tone="warning">{body}</Callout>;
  }
  return <p className="policy-summary-line">{body}</p>;
}

function PolicySummary({ policy, names }: { policy: PolicyDocument; names: Record<string, string> | null }) {
  const summary = policySummary(policy, names);
  return (
    <section
      className="detail-section policy-summary"
      data-testid={TEST_IDS.policySummary}
      aria-labelledby="policy-summary-title"
    >
      <h3 id="policy-summary-title">Rules in plain words</h3>
      {summary.kind === "warning" ? (
        <Callout tone="warning">{summary.message}</Callout>
      ) : (
        summary.lines.map((line, index) => <SummaryLineView key={index} line={line} />)
      )}
    </section>
  );
}

function LoadedPolicy({ view, names }: { view: PolicyView; names: Record<string, string> | null }) {
  const policy = view.policy;
  const models = Object.entries(policy.models ?? {}).sort(([a], [b]) => a.localeCompare(b));
  const classPaths = Object.entries(policy.class_paths ?? {}).sort(([a], [b]) => a.localeCompare(b));
  const repos = policy.repos ?? [];
  const governance = policy.governance;
  const admins = governance?.admins ?? [];
  const release = policy.release;
  const aaguids = release.aaguids ?? [];

  return (
    <>
      <PolicySummary policy={policy} names={names} />

      <section
        className="detail-section"
        data-testid={TEST_IDS.policyChecks}
        aria-labelledby="policy-checks-title"
      >
        <h3 id="policy-checks-title">Checks</h3>
        {policy.checks.length === 0 ? (
          <p className="status-text">No checks are configured.</p>
        ) : (
          policy.checks.map((check) => <CheckCard key={check.id} check={check} />)
        )}
      </section>

      <section
        className="detail-section"
        data-testid={TEST_IDS.policyModels}
        aria-labelledby="policy-models-title"
      >
        <h3 id="policy-models-title">Model endpoints</h3>
        {models.length === 0 ? (
          <p className="status-text">No model endpoints configured.</p>
        ) : (
          models.map(([modelRef, endpoint]) => (
            <ModelCard key={modelRef} modelRef={modelRef} endpoint={endpoint} />
          ))
        )}
      </section>

      <section
        className="detail-section"
        data-testid={TEST_IDS.policyThresholds}
        aria-labelledby="policy-thresholds-title"
      >
        <h3 id="policy-thresholds-title">Thresholds</h3>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">Class</th>
                <th scope="col">Hold</th>
                <th scope="col">Pass</th>
                <th scope="col">Effective range</th>
              </tr>
            </thead>
            <tbody>
              {POLICY_CLASSES.map((cls) => {
                const thresholds = policy.thresholds[cls];
                const total = requiredWeightTotal(policy, cls);
                return (
                  <tr key={cls}>
                    <td>{cls}</td>
                    <td>{thresholds.hold}</td>
                    <td>{thresholds.pass}</td>
                    <td className="mono">1..{total}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section
        className="detail-section"
        data-testid={TEST_IDS.policyClassPaths}
        aria-labelledby="policy-class-paths-title"
      >
        <h3 id="policy-class-paths-title">Class paths</h3>
        {classPaths.length === 0 ? (
          <p className="status-text">No class paths configured.</p>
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

      <section
        className="detail-section"
        data-testid={TEST_IDS.policyRepos}
        aria-labelledby="policy-repos-title"
      >
        <h3 id="policy-repos-title">Repositories</h3>
        {repos.length === 0 ? (
          <p className="status-text">No gated repositories configured.</p>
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
        data-testid={TEST_IDS.policyGovernance}
        aria-labelledby="policy-governance-title"
      >
        <h3 id="policy-governance-title">Governance</h3>
        <FieldList
          fields={[
            {
              label: "Admins",
              value:
                admins.length > 0 ? peopleLine(admins, names) : "Not set (people with the admin role)",
            },
            { label: "Admin quorum", value: formatAdminQuorum(governance?.admin_quorum) },
            {
              label: "Enrollment delay",
              value: formatEnrollmentDelay(governance?.enrollment_delay_seconds),
            },
            {
              label: "Change delay",
              value: formatChangeDelay(governance?.change_delay_seconds),
            },
            {
              label: "Approval rounds to add someone",
              value: formatAddRounds(governance?.person_add_rounds),
            },
          ]}
        />
      </section>

      <section
        className="detail-section"
        data-testid={TEST_IDS.policyRelease}
        aria-labelledby="policy-release-title"
      >
        <h3 id="policy-release-title">Release rules</h3>
        <FieldList
          fields={[
            { label: "Required people", value: String(release.required) },
            {
              label: "Approvers",
              value: release.approvers.length > 0 ? peopleLine(release.approvers, names) : "None",
            },
            { label: "Allow initiators", value: String(release.allow_initiators) },
            { label: "Allow synced passkeys", value: String(release.allow_synced_passkeys) },
            { label: "Allowed key models", value: keyModelsLine(aaguids) },
            { label: "Release request TTL", value: formatRequestTtl(release.request_ttl_seconds) },
          ]}
        />
      </section>

      <TechnicalDetails>
        <FieldList
          fields={[
            {
              label: "Fingerprint",
              value: view.policy_hash,
              mono: true,
              testId: TEST_IDS.policyHash,
            },
            {
              label: "Version",
              value: String(view.policy_seq),
              mono: true,
              testId: TEST_IDS.policySeq,
            },
            {
              label: "Admin ids",
              value: admins.length > 0 ? admins.join(", ") : "None",
              mono: admins.length > 0,
            },
            {
              label: "Approver ids",
              value: release.approvers.length > 0 ? release.approvers.join(", ") : "None",
              mono: release.approvers.length > 0,
            },
            {
              label: "AAGUID allowlist",
              value: aaguids.length > 0 ? aaguids.join(", ") : "None (no AAGUID allowlist)",
              mono: aaguids.length > 0,
            },
          ]}
        />
      </TechnicalDetails>
    </>
  );
}

/** Who rejected a change and when; the login only once the names have loaded. */
function rejectedBy({ rejection }: ProposalSummary, names: Record<string, string> | null): string {
  const who = (rejection && lookup(names, rejection.person_id)) ?? "an admin";
  return `by ${who}${rejection ? `, ${formatWhen(rejection.signed_at)}` : ""}`;
}

function ProposalsSection({
  proposals,
  names,
  nextCursor,
  loading,
  loadingMore,
  error,
  onLoadMore,
}: {
  proposals: ProposalSummary[] | null;
  names: Record<string, string> | null;
  nextCursor: string | null;
  loading: boolean;
  loadingMore: boolean;
  error: string | null;
  onLoadMore?: () => void;
}) {
  return (
    <section
      className="detail-section"
      data-testid={TEST_IDS.policyProposals}
      aria-labelledby="policy-proposals-title"
    >
      <h3 id="policy-proposals-title">Proposals</h3>
      <p className="hint">
        Changes to the rules, people and keys, newest first. Open one to read its exact signed
        action and how it stands.
      </p>
      <ProblemBanner message={error} />
      {error ? <p className="hint">Choose Refresh to try again.</p> : null}
      {proposals === null ? (
        loading ? (
          <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
            Loading proposals…
          </p>
        ) : null
      ) : proposals.length === 0 ? (
        error ? null : (
          <div className="empty-state" data-testid={TEST_IDS.policyProposalsEmpty}>
            No proposals recorded yet. Changes made with Edit rules appear here.
          </div>
        )
      ) : (
        <>
          <div className="table-wrap">
            <table className="data-table" data-testid={TEST_IDS.policyProposalsTable}>
              <thead>
                <tr>
                  <th scope="col">Proposal</th>
                  <th scope="col">Action</th>
                  <th scope="col">Effect</th>
                  <th scope="col">Status</th>
                  <th scope="col">Created (UTC)</th>
                  <th scope="col">Not before (UTC)</th>
                </tr>
              </thead>
              <tbody>
                {proposals.map((proposal) => (
                  <tr key={proposal.proposal_id}>
                    <td>
                      <Link to={proposalPath(proposal.proposal_id)}>
                        <span className="mono">{shortId(proposal.proposal_id)}</span>
                      </Link>
                    </td>
                    <td className="mono">{proposal.action.action}</td>
                    <td>
                      {proposal.effect.kind}
                      {proposal.effect.egress ? " (egress)" : ""}
                    </td>
                    <td>
                      <StatusBadge status={proposal.status} />
                      {proposal.status === "rejected" ? (
                        <div className="hint" data-testid={TEST_IDS.policyProposalRejectedBy}>
                          {rejectedBy(proposal, names)}
                        </div>
                      ) : null}
                    </td>
                    <td>{formatTimestamp(proposal.created_at)}</td>
                    <td>{formatTimestamp(proposal.applies_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {nextCursor ? (
            <p className="load-more">
              <button
                type="button"
                className="button-secondary"
                data-testid={TEST_IDS.policyProposalsLoadMore}
                onClick={onLoadMore}
                disabled={loadingMore}
              >
                {loadingMore ? "Loading more…" : "Load more"}
              </button>
            </p>
          ) : null}
        </>
      )}
    </section>
  );
}

export function PolicyScreen({
  view,
  names = null,
  proposals = null,
  proposalsNextCursor = null,
  proposalsLoading = false,
  proposalsLoadingMore = false,
  proposalsError = null,
  onRefresh,
  onLoadMore,
}: PolicyScreenProps) {
  return (
    <section className="screen policy-screen" data-testid={screenTestId(TEST_IDS.policy, view.kind === "loaded" || view.kind === "empty")} aria-labelledby="policy-title">
      <div className="screen-heading">
        <div>
          <h2 id="policy-title">Rules</h2>
          <p>
            The rules this gate applies to pull requests, and who can release or change them.
          </p>
        </div>
        <div className="screen-actions">
          {onRefresh ? (
            <button
              type="button"
              className="button-secondary"
              data-testid={TEST_IDS.policyRefreshButton}
              onClick={onRefresh}
              disabled={view.kind === "loading"}
            >
              {view.kind === "loading" ? "Refreshing…" : "Refresh"}
            </button>
          ) : null}
          {view.kind === "loaded" ? (
            <Link to="/policy/edit" className="button button-secondary" data-testid={TEST_IDS.policyEditLink}>
              Edit rules
            </Link>
          ) : null}
        </div>
      </div>

      {view.kind === "loading" ? (
        <p className="status-text" role="status" data-testid={TEST_IDS.policyLoading}>
          Loading rules…
        </p>
      ) : null}
      {view.kind === "error" ? (
        <>
          <ProblemBanner message={view.message} />
          <p className="hint">Choose Refresh to try again.</p>
        </>
      ) : null}
      {view.kind === "empty" ? (
        <div className="empty-state" data-testid={TEST_IDS.policyEmpty}>
          No rules have been recorded for this organization yet.{" "}
          <Link to="/setup">Open Setup</Link> to see what&apos;s left to do.
        </div>
      ) : null}
      {view.kind === "loaded" ? <LoadedPolicy view={view.view} names={names} /> : null}

      <ProposalsSection
        proposals={proposals}
        names={names}
        nextCursor={proposalsNextCursor}
        loading={proposalsLoading}
        loadingMore={proposalsLoadingMore}
        error={proposalsError}
        onLoadMore={onLoadMore}
      />
    </section>
  );
}

export interface PolicyPageProps {
  client: ApiClient;
  onUnauthorized: () => void;
}

export function PolicyPage({ client, onUnauthorized }: PolicyPageProps) {
  const { names, refreshNames } = usePeopleNames(client);
  const [view, setView] = useState<PolicyViewState>({ kind: "loading" });
  const [proposals, setProposals] = useState<ProposalSummary[] | null>(null);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [proposalsLoading, setProposalsLoading] = useState(true);
  const [proposalsLoadingMore, setProposalsLoadingMore] = useState(false);
  const [proposalsError, setProposalsError] = useState<string | null>(null);

  const loadPolicyView = useCallback(async () => {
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

  const loadProposalsPage = useCallback(async () => {
    setProposalsLoading(true);
    setProposalsError(null);
    try {
      const page = await loadPolicyProposals(client);
      setProposals(page.items);
      setNextCursor(page.nextCursor);
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      // A failed read is "not known", never an empty list; a retry shows loading.
      setProposals(null);
      setNextCursor(null);
      setProposalsError(overviewErrorMessage(err));
    } finally {
      setProposalsLoading(false);
    }
  }, [client, onUnauthorized]);

  useEffect(() => {
    void loadPolicyView();
  }, [loadPolicyView]);

  useEffect(() => {
    void loadProposalsPage();
  }, [loadProposalsPage]);

  const refresh = useCallback(() => {
    void loadPolicyView();
    void loadProposalsPage();
  }, [loadPolicyView, loadProposalsPage]);

  const loadMore = useCallback(async () => {
    if (!nextCursor || proposalsLoadingMore) {
      return;
    }
    setProposalsLoadingMore(true);
    setProposalsError(null);
    try {
      const page = await loadPolicyProposals(client, nextCursor);
      setProposals((prev) => (prev ? [...prev, ...page.items] : page.items));
      setNextCursor(page.nextCursor);
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setProposalsError(overviewErrorMessage(err));
    } finally {
      setProposalsLoadingMore(false);
    }
  }, [client, nextCursor, proposalsLoadingMore, onUnauthorized]);

  return (
    <PolicyScreen
      view={view}
      names={names}
      proposals={proposals}
      proposalsNextCursor={nextCursor}
      proposalsLoading={proposalsLoading}
      proposalsLoadingMore={proposalsLoadingMore}
      proposalsError={proposalsError}
      onRefresh={refresh}
      onLoadMore={() => void loadMore()}
    />
  );
}
