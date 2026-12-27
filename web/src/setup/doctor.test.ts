import { describe, expect, it } from "vitest";
import type { DoctorFinding, DoctorReport } from "../api/client";
import { evaluateEnforceDoctor, evaluateRepoDoctor } from "./doctor";

function finding(overrides: Partial<DoctorFinding>): DoctorFinding {
  return {
    id: "MC-D-010",
    scope: "repo",
    target: "local/app",
    severity: "high",
    status: "ok",
    evidence: "",
    expected: "",
    fix: "",
    person_only: false,
    ...overrides,
  };
}

function report(findings: DoctorFinding[]): DoctorReport {
  return { schema: "mc-doctor-report-v1", findings };
}

describe("S-259-8 repo doctor evaluation", () => {
  it("allows Continue only when MC-D-010 is ok", () => {
    expect(evaluateRepoDoctor(report([finding({ status: "ok" })]), "local/app").canContinue).toBe(
      true,
    );
    expect(
      evaluateRepoDoctor(report([finding({ status: "ok" })]), "local/other").canContinue,
    ).toBe(false);

    const notInstalled = evaluateRepoDoctor(
      report([finding({ status: "finding", evidence: "not installed" })]),
      "local/app",
    );
    expect(notInstalled.status).toBe("not-readable");
    expect(notInstalled.canContinue).toBe(false);

    const unknown = evaluateRepoDoctor(
      report([finding({ status: "unknown", evidence: "GitHub didn't answer" })]),
      "local/app",
    );
    expect(unknown.status).toBe("couldnt-check");
    expect(unknown.canContinue).toBe(false);
  });

  it("never treats a missing finding as ok", () => {
    expect(evaluateRepoDoctor(report([]), "local/app")).toMatchObject({
      status: "couldnt-check",
      canContinue: false,
    });
    expect(evaluateRepoDoctor(null, "local/app")).toMatchObject({
      status: "couldnt-check",
      canContinue: false,
    });
    expect(
      evaluateRepoDoctor(report([finding({ id: "MC-D-002", target: "local/app@main" })]), "local/app")
        .status,
    ).toBe("couldnt-check");
  });

  it("requires both required and pinned checks, never unknown as ok", () => {
    const ok2 = finding({ id: "MC-D-002", target: "local/app@main", status: "ok" });
    const ok3 = finding({ id: "MC-D-003", target: "local/app@main", status: "ok" });
    expect(evaluateEnforceDoctor(report([ok2, ok3]), "local/app").kind).toBe("done");

    const notRequired = finding({
      id: "MC-D-002",
      target: "local/app@main",
      status: "finding",
      evidence: "no required check",
      fix: "run mc enforce",
    });
    expect(evaluateEnforceDoctor(report([notRequired, ok3]), "local/app").kind).toBe(
      "not-enforcing",
    );

    // Required but not pinned: holds do block, so it isn't "not enforcing".
    const notPinned = finding({ id: "MC-D-003", target: "local/app@main", status: "finding" });
    expect(evaluateEnforceDoctor(report([ok2, notPinned]), "local/app").kind).toBe("not-pinned");
    expect(evaluateEnforceDoctor(report([notRequired, notPinned]), "local/app").kind).toBe(
      "not-enforcing",
    );

    const unknownPinned = finding({
      id: "MC-D-003",
      target: "local/app@main",
      status: "unknown",
      evidence: "the signer or GitHub didn't answer",
    });
    expect(evaluateEnforceDoctor(report([ok2, unknownPinned]), "local/app").kind).toBe(
      "couldnt-check",
    );

    expect(
      evaluateEnforceDoctor(report([notRequired, unknownPinned]), "local/app").kind,
    ).toBe("not-enforcing");
    expect(evaluateEnforceDoctor(report([ok2]), "local/app").kind).toBe("couldnt-check");
    expect(evaluateEnforceDoctor(report([]), "local/app").kind).toBe("couldnt-check");

    const free = finding({
      id: "MC-D-011",
      target: "local/app",
      status: "finding",
      person_only: true,
      evidence: "org plan free and repository is private",
      fix: "Upgrade to Team",
    });
    const cannot = evaluateEnforceDoctor(report([ok2, ok3, free]), "local/app");
    expect(cannot.kind).toBe("cannot-enforce");
    if (cannot.kind === "cannot-enforce") {
      expect(cannot.finding.id).toBe("MC-D-011");
    }
  });
});
