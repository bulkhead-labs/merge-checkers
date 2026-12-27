import type { DoctorFinding, DoctorReport } from "../api/client";

export const PROBE_REQUIRED_CHECK = "MC-D-002";
export const PROBE_CHECK_PINNED = "MC-D-003";
export const PROBE_APP_INSTALLATION = "MC-D-010";
export const PROBE_PRIVATE_FREE = "MC-D-011";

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
