import type { DoctorFinding, DoctorReport } from "../api/client";

export { SETUP_COPY } from "./enforce";
import { SETUP_COPY } from "./enforce";

export const PROBE_PROTECTION_PRESENT = "MC-D-001";
export const PROBE_REQUIRED_CHECK = "MC-D-002";
export const PROBE_CHECK_PINNED = "MC-D-003";
export const PROBE_BYPASS_EMPTY = "MC-D-004";
export const PROBE_FORCE_AND_DELETION = "MC-D-005";
export const PROBE_APP_INSTALLATION = "MC-D-010";
export const PROBE_PRIVATE_FREE = "MC-D-011";
export const PROBE_ORG_REPO_SCOPE = "MC-D-012";
export const PROBE_LEGACY_CHECK = "MC-D-013";
export const PROBE_BRANCH_CHECK_SCOPE = "MC-D-014";

/** The ten doctor probes a Posture card needs for a connected repo. */
export const POSTURE_PROBES = [
  "MC-D-001", "MC-D-002", "MC-D-003", "MC-D-004", "MC-D-005",
  "MC-D-010", "MC-D-011", "MC-D-012", "MC-D-013", "MC-D-014",
] as const;

export const PROBE_LABELS: Record<string, string> = {
  "MC-D-001": "Branch protection", "MC-D-002": "Required check",
  "MC-D-003": "Check pinned to this App", "MC-D-004": "Who can bypass the check",
  "MC-D-005": "Force pushes and branch deletion", "MC-D-010": "GitHub App",
  "MC-D-011": "GitHub plan", "MC-D-012": "Settings the App can read",
  "MC-D-013": "Old check name", "MC-D-014": "One ruleset per branch",
};

export type RepoDoctorStatus = "ok" | "not-readable" | "couldnt-check";

export interface RepoDoctorResult {
  status: RepoDoctorStatus;
  canContinue: boolean;
  appFinding: DoctorFinding | null;
  findings: DoctorFinding[];
}

function targetMatchesRepo(target: string, repo: string): boolean {
  const t = target.toLowerCase();
  const r = repo.toLowerCase();
  return t === r || t.startsWith(`${r}@`);
}

export function findingsForRepo(report: DoctorReport | null, repo: string): DoctorFinding[] {
  if (!report) {
    return [];
  }
  return report.findings.filter((finding) => targetMatchesRepo(finding.target, repo));
}

/**
 * Step 4 result. A missing or unknown MC-D-010 is "couldn't check" and never
 * OK; only an ok MC-D-010 allows Continue. A finding blocks Continue.
 */
export function evaluateRepoDoctor(report: DoctorReport | null, repo: string): RepoDoctorResult {
  const findings: DoctorFinding[] = report?.findings ?? [];
  const matching = findings.filter(
    (finding) => finding.id === PROBE_APP_INSTALLATION && targetMatchesRepo(finding.target, repo),
  );
  const appFinding = matching[0] ?? null;
  if (!appFinding) {
    return { status: "couldnt-check", canContinue: false, appFinding: null, findings };
  }
  if (appFinding.status === "ok") {
    return { status: "ok", canContinue: true, appFinding, findings };
  }
  if (appFinding.status === "unknown") {
    return { status: "couldnt-check", canContinue: false, appFinding, findings };
  }
  return { status: "not-readable", canContinue: false, appFinding, findings };
}

export type EnforceDoctorState =
  | { kind: "done"; findings: DoctorFinding[] }
  | { kind: "not-enforcing"; findings: DoctorFinding[] }
  | { kind: "not-pinned"; findings: DoctorFinding[] }
  | { kind: "couldnt-check"; findings: DoctorFinding[] }
  | { kind: "cannot-enforce"; finding: DoctorFinding };

function aggregateStatus(findings: DoctorFinding[]): "ok" | "finding" | "unknown" | "missing" {
  if (findings.length === 0) {
    return "missing";
  }
  if (findings.some((finding) => finding.status === "finding")) {
    return "finding";
  }
  if (findings.some((finding) => finding.status !== "ok")) {
    return "unknown";
  }
  return "ok";
}

/** Step 5 result from doctor: MC-D-002 and MC-D-003 must both be ok. */
export function evaluateEnforceDoctor(report: DoctorReport | null, repo: string): EnforceDoctorState {
  const findings: DoctorFinding[] = report?.findings ?? [];
  const free = findings.find(
    (finding) =>
      finding.id === PROBE_PRIVATE_FREE &&
      finding.status === "finding" &&
      targetMatchesRepo(finding.target, repo),
  );
  if (free) {
    return { kind: "cannot-enforce", finding: free };
  }
  const d2 = findings.filter(
    (finding) => finding.id === PROBE_REQUIRED_CHECK && targetMatchesRepo(finding.target, repo),
  );
  const d3 = findings.filter(
    (finding) => finding.id === PROBE_CHECK_PINNED && targetMatchesRepo(finding.target, repo),
  );
  const combined = [...d2, ...d3];
  const status2 = aggregateStatus(d2);
  const status3 = aggregateStatus(d3);
  if (status2 === "ok" && status3 === "ok") {
    return { kind: "done", findings: combined };
  }
  // A definite finding (the required check is not configured) is not an
  // unknown: the gate is definitely not enforcing yet.
  if (status2 === "finding") {
    return { kind: "not-enforcing", findings: combined };
  }
  // Doctor reports MC-D-003 only for a check that is required, so holds do
  // block here, but a pass that isn't the App's can count.
  if (status3 === "finding") {
    return { kind: "not-pinned", findings: combined };
  }
  return { kind: "couldnt-check", findings: combined };
}


export type PostureRowStatus = "problem" | "couldnt-check";
export interface PostureRow {
  id: string;
  label: string;
  status: PostureRowStatus;
  finding: DoctorFinding | null;
}
export interface PosturePassingRow {
  id: string;
  label: string;
}
export type PostureTone = "good" | "warning" | "bad";
export interface RepoPosture {
  headline: string;
  tone: PostureTone;
  problems: PostureRow[];
  couldntCheck: PostureRow[];
  passing: PosturePassingRow[];
  problemCount: number;
  couldntCheckCount: number;
  okCount: number;
  allTenOk: boolean;
  branch: string | null;
  enforce: EnforceDoctorState;
  /** The MC-D-010 finding when its status is `finding`, else null. */
  appFinding: DoctorFinding | null;
}

function knownStatus(status: string): "ok" | "finding" | "unknown" {
  return status === "ok" || status === "finding" ? status : "unknown";
}

/** One probe's worst status: finding over unknown over ok; missing when absent. */
function worstProbe(findings: DoctorFinding[]): {
  status: "ok" | "finding" | "unknown" | "missing";
  finding: DoctorFinding | null;
} {
  if (findings.length === 0) return { status: "missing", finding: null };
  const problem = findings.find((finding) => knownStatus(finding.status) === "finding");
  if (problem) return { status: "finding", finding: problem };
  const unknown = findings.find((finding) => knownStatus(finding.status) === "unknown");
  if (unknown) return { status: "unknown", finding: unknown };
  return { status: "ok", finding: findings[0]! };
}

function branchFromTargets(findings: DoctorFinding[], repo: string): string | null {
  const prefix = `${repo.toLowerCase()}@`;
  for (const finding of findings) {
    if (finding.target.toLowerCase().startsWith(prefix) && finding.target.length > repo.length + 1) {
      return finding.target.slice(repo.length + 1);
    }
  }
  return null;
}

/**
 * One connected repo's Posture result from a doctor report. The repo findings
 * plus the org-scope MC-D-012 finding cover ten probes; a missing probe or a
 * status other than ok/finding/unknown counts as "Couldn't check", never OK.
 */
export function repoPosture(report: DoctorReport | null, repo: string): RepoPosture {
  const repoFindings = findingsForRepo(report, repo);
  const orgFindings = (report?.findings ?? []).filter(
    (finding) => finding && finding.id === PROBE_ORG_REPO_SCOPE && finding.scope === "org",
  );
  const combined = [...repoFindings, ...orgFindings];
  const byProbe = new Map<string, DoctorFinding[]>();
  for (const finding of combined) {
    const list = byProbe.get(finding.id);
    if (list) list.push(finding);
    else byProbe.set(finding.id, [finding]);
  }
  const problems: PostureRow[] = [];
  const couldntCheck: PostureRow[] = [];
  const passing: PosturePassingRow[] = [];
  let allTenOk = true;
  let appFinding: DoctorFinding | null = null;

  for (const probe of POSTURE_PROBES) {
    const label = PROBE_LABELS[probe] ?? probe;
    const { status, finding } = worstProbe(byProbe.get(probe) ?? []);
    if (status === "missing") {
      allTenOk = false;
      couldntCheck.push({ id: probe, label, status: "couldnt-check", finding: null });
      continue;
    }
    if (probe === PROBE_APP_INSTALLATION && status === "finding") appFinding = finding;
    if (status === "ok") {
      passing.push({ id: probe, label });
      continue;
    }
    allTenOk = false;
    if (status === "finding") problems.push({ id: probe, label, status: "problem", finding });
    else couldntCheck.push({ id: probe, label, status: "couldnt-check", finding });
  }
  for (const [id, probeFindings] of byProbe) {
    if ((POSTURE_PROBES as readonly string[]).includes(id)) continue;
    const { status, finding } = worstProbe(probeFindings);
    if (status === "ok") passing.push({ id, label: id });
    else if (status === "finding") {
      problems.push({ id, label: id, status: "problem", finding });
    } else couldntCheck.push({ id, label: id, status: "couldnt-check", finding });
  }

  const enforce = evaluateEnforceDoctor(report, repo);
  const problemCount = problems.length;
  const couldntCheckCount = couldntCheck.length;
  const problemNoun = problemCount === 1 ? "problem" : "problems";
  const settingNoun = couldntCheckCount === 1 ? "setting" : "settings";
  let headline: string;
  let tone: PostureTone;
  if (enforce.kind === "cannot-enforce") [headline, tone] = [SETUP_COPY.cannotEnforce, "bad"];
  else if (enforce.kind === "not-enforcing") [headline, tone] = [SETUP_COPY.notEnforcing, "bad"];
  else if (enforce.kind === "not-pinned") [headline, tone] = [SETUP_COPY.notPinned, "bad"];
  else if (appFinding !== null) [headline, tone] = ["The GitHub App isn't set up correctly for this repo.", "bad"];
  else if (enforce.kind === "done" && problemCount > 0) {
    headline = `The check is required on GitHub, but this repo has ${problemCount} ${problemNoun} to fix.`;
    tone = "warning";
  } else if (problemCount > 0) {
    headline = `Couldn't check everything. ${problemCount} ${problemNoun} found so far.`;
    tone = "warning";
  } else if (enforce.kind === "done" && couldntCheckCount > 0) {
    headline = `The check is required on GitHub, but ${couldntCheckCount} ${settingNoun} couldn't be checked.`;
    tone = "warning";
  } else if (couldntCheckCount > 0) [headline, tone] = ["Couldn't check whether GitHub enforces the gate here.", "warning"];
  else if (allTenOk) [headline, tone] = [SETUP_COPY.done, "good"];
  else [headline, tone] = [SETUP_COPY.couldntCheck, "warning"];

  return {
    headline, tone, problems, couldntCheck, passing,
    problemCount, couldntCheckCount, okCount: passing.length, allTenOk,
    branch: branchFromTargets(combined, repo), enforce, appFinding,
  };
}
