import { describe, expect, it } from "vitest";
import type { DoctorFinding, DoctorReport } from "../api/client";
import { evaluateEnforceDoctor, evaluateRepoDoctor, repoPosture, SETUP_COPY } from "./doctor";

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

describe("S-261-7 Posture per-repo result", () => {
  const REPO = "acme/app";
  const ORG = "acme";
  const PROBES = [
    "MC-D-001",
    "MC-D-002",
    "MC-D-003",
    "MC-D-004",
    "MC-D-005",
    "MC-D-010",
    "MC-D-011",
    "MC-D-012",
    "MC-D-013",
    "MC-D-014",
  ] as const;

  type Override = Partial<DoctorFinding> | null;

  function okFinding(id: string): DoctorFinding {
    if (id === "MC-D-010" || id === "MC-D-011") {
      return finding({ id, target: REPO, status: "ok" });
    }
    if (id === "MC-D-012") {
      return finding({ id, scope: "org", target: ORG, status: "ok" });
    }
    return finding({ id, target: `${REPO}@main`, status: "ok" });
  }

  function postureReport(overrides: Record<string, Override> = {}): DoctorReport {
    const findings: DoctorFinding[] = [];
    for (const id of PROBES) {
      if (id in overrides) {
        const override = overrides[id];
        if (override === null) {
          continue;
        }
        findings.push({ ...okFinding(id), ...override });
      } else {
        findings.push(okFinding(id));
      }
    }
    return report(findings);
  }

  it("writes all nine headlines in order", () => {
    const cannot = repoPosture(
      postureReport({ "MC-D-011": { status: "finding", person_only: true, evidence: "Free plan" } }),
      REPO,
    );
    expect(cannot.headline).toBe(SETUP_COPY.cannotEnforce);
    expect(cannot.tone).toBe("bad");

    const notEnforcing = repoPosture(postureReport({ "MC-D-002": { status: "finding" } }), REPO);
    expect(notEnforcing.headline).toBe(SETUP_COPY.notEnforcing);
    expect(notEnforcing.tone).toBe("bad");

    const notPinned = repoPosture(postureReport({ "MC-D-003": { status: "finding" } }), REPO);
    expect(notPinned.headline).toBe(SETUP_COPY.notPinned);
    expect(notPinned.tone).toBe("bad");

    const appBroken = repoPosture(postureReport({ "MC-D-010": { status: "finding" } }), REPO);
    expect(appBroken.headline).toBe("The GitHub App isn't set up correctly for this repo.");
    expect(appBroken.tone).toBe("bad");

    const doneWithProblem = repoPosture(
      postureReport({ "MC-D-005": { status: "finding", evidence: "force pushes allowed" } }),
      REPO,
    );
    expect(doneWithProblem.headline).toBe(
      "The check is required on GitHub, but this repo has 1 problem to fix.",
    );
    expect(doneWithProblem.tone).toBe("warning");
    expect(doneWithProblem.problems[0]?.label).toBe("Force pushes and branch deletion");
    expect(doneWithProblem.problems[0]?.status).toBe("problem");

    const problemNotDone = repoPosture(
      postureReport({
        "MC-D-002": { status: "unknown" },
        "MC-D-005": { status: "finding" },
      }),
      REPO,
    );
    expect(problemNotDone.headline).toBe(
      "Couldn't check everything. 1 problem found so far.",
    );
    expect(problemNotDone.tone).toBe("warning");

    const doneWithUnknown = repoPosture(
      postureReport({ "MC-D-001": { status: "unknown" } }),
      REPO,
    );
    expect(doneWithUnknown.headline).toBe(
      "The check is required on GitHub, but 1 setting couldn't be checked.",
    );
    expect(doneWithUnknown.tone).toBe("warning");

    const unknownNotDone = repoPosture(
      postureReport({
        "MC-D-001": { status: "unknown" },
        "MC-D-003": { status: "unknown" },
      }),
      REPO,
    );
    expect(unknownNotDone.headline).toBe(
      "Couldn't check whether GitHub enforces the gate here.",
    );
    expect(unknownNotDone.tone).toBe("warning");

    const allOk = repoPosture(postureReport(), REPO);
    expect(allOk.headline).toBe(SETUP_COPY.done);
    expect(allOk.tone).toBe("good");
    expect(allOk.allTenOk).toBe(true);
    expect(allOk.branch).toBe("main");
    expect(allOk.okCount).toBe(10);
    expect(allOk.problemCount).toBe(0);
    expect(allOk.couldntCheckCount).toBe(0);
  });

  it("includes the org-scope MC-D-012 finding", () => {
    const posture = repoPosture(postureReport(), REPO);
    expect(posture.problemCount).toBe(0);
    expect(posture.allTenOk).toBe(true);
    const withoutOrg = repoPosture(postureReport({ "MC-D-012": null }), REPO);
    expect(withoutOrg.allTenOk).toBe(false);
    expect(withoutOrg.headline).not.toBe(SETUP_COPY.done);
    expect(withoutOrg.couldntCheck.some((row) => row.id === "MC-D-012")).toBe(true);
  });

  it("never reports good when a probe is missing or has an unknown status", () => {
    for (const probe of PROBES) {
      const missing = repoPosture(postureReport({ [probe]: null }), REPO);
      expect(missing.headline, `${probe} missing`).not.toBe(SETUP_COPY.done);
      expect(missing.tone, `${probe} missing`).not.toBe("good");
      expect(missing.allTenOk, `${probe} missing`).toBe(false);
      expect(
        missing.couldntCheck.some((row) => row.id === probe && row.status === "couldnt-check"),
        `${probe} missing row`,
      ).toBe(true);

      for (const bad of ["unknown", "something-else"]) {
        const weird = repoPosture(postureReport({ [probe]: { status: bad } }), REPO);
        expect(weird.headline, `${probe} ${bad}`).not.toBe(SETUP_COPY.done);
        expect(weird.tone, `${probe} ${bad}`).not.toBe("good");
        expect(weird.allTenOk, `${probe} ${bad}`).toBe(false);
        expect(
          weird.couldntCheck.some((row) => row.id === probe && row.status === "couldnt-check"),
          `${probe} ${bad} row`,
        ).toBe(true);
      }
    }
  });

  it("shows an unknown probe id by its id and counts it by status", () => {
    const withFinding = postureReport();
    withFinding.findings.push(
      finding({ id: "MC-D-099", target: `${REPO}@main`, status: "finding" }),
    );
    const problem = repoPosture(withFinding, REPO);
    expect(problem.problems.some((row) => row.id === "MC-D-099" && row.label === "MC-D-099")).toBe(
      true,
    );
    expect(problem.problemCount).toBe(1);

    const withOk = postureReport();
    withOk.findings.push(finding({ id: "MC-D-098", target: `${REPO}@main`, status: "ok" }));
    const ok = repoPosture(withOk, REPO);
    expect(ok.headline).toBe(SETUP_COPY.done);
    expect(ok.okCount).toBe(11);

    const withUnknown = postureReport();
    withUnknown.findings.push(
      finding({ id: "MC-D-097", target: `${REPO}@main`, status: "odd" }),
    );
    const unknown = repoPosture(withUnknown, REPO);
    expect(unknown.headline).not.toBe(SETUP_COPY.done);
    expect(unknown.couldntCheck.some((row) => row.id === "MC-D-097")).toBe(true);
  });

  it("counts repeated findings for one probe by the worst status", () => {
    const withFinding = postureReport();
    withFinding.findings.push(
      finding({
        id: "MC-D-004",
        target: `${REPO}@main`,
        status: "finding",
        evidence: "bypass allows admins",
      }),
    );
    const problem = repoPosture(withFinding, REPO);
    expect(problem.headline).toBe(
      "The check is required on GitHub, but this repo has 1 problem to fix.",
    );
    expect(problem.tone).toBe("warning");
    expect(problem.allTenOk).toBe(false);
    expect(problem.problemCount).toBe(1);
    expect(problem.problems.find((row) => row.id === "MC-D-004")?.finding?.evidence).toBe(
      "bypass allows admins",
    );
    expect(problem.passing.some((row) => row.id === "MC-D-004")).toBe(false);
    expect(problem.okCount).toBe(9);

    // Order doesn't matter: a finding before an ok still wins.
    const base = postureReport().findings;
    const findingFirst = report([
      finding({ id: "MC-D-004", target: `${REPO}@main`, status: "finding" }),
      ...base.filter((item) => item.id === "MC-D-004"),
      ...base.filter((item) => item.id !== "MC-D-004"),
    ]);
    const ordered = repoPosture(findingFirst, REPO);
    expect(ordered.problemCount).toBe(1);
    expect(ordered.headline).not.toBe(SETUP_COPY.done);

    const withUnknown = postureReport();
    withUnknown.findings.push(
      finding({ id: "MC-D-002", target: `${REPO}@main`, status: "unknown", evidence: "read gap" }),
    );
    const unknown = repoPosture(withUnknown, REPO);
    expect(unknown.headline).toBe("Couldn't check whether GitHub enforces the gate here.");
    expect(unknown.tone).toBe("warning");
    expect(unknown.allTenOk).toBe(false);
    expect(unknown.couldntCheckCount).toBe(1);
    expect(unknown.couldntCheck.find((row) => row.id === "MC-D-002")?.finding?.evidence).toBe(
      "read gap",
    );
    expect(unknown.passing.some((row) => row.id === "MC-D-002")).toBe(false);

    const app = postureReport();
    app.findings.push(finding({ id: "MC-D-010", target: REPO, status: "finding" }));
    const appResult = repoPosture(app, REPO);
    expect(appResult.headline).toBe("The GitHub App isn't set up correctly for this repo.");
    expect(appResult.tone).toBe("bad");

    const twoOk = postureReport();
    twoOk.findings.push(finding({ id: "MC-D-001", target: `${REPO}@main`, status: "ok" }));
    const stillOk = repoPosture(twoOk, REPO);
    expect(stillOk.headline).toBe(SETUP_COPY.done);
    expect(stillOk.passing.filter((row) => row.id === "MC-D-001")).toHaveLength(1);
    expect(stillOk.okCount).toBe(10);
  });

  it("pluralizes counts and leaves branch null without a target @branch", () => {
    const twoProblems = repoPosture(
      postureReport({
        "MC-D-004": { status: "finding" },
        "MC-D-005": { status: "finding" },
      }),
      REPO,
    );
    expect(twoProblems.headline).toBe(
      "The check is required on GitHub, but this repo has 2 problems to fix.",
    );
    const twoUnknown = repoPosture(
      postureReport({
        "MC-D-001": { status: "unknown" },
        "MC-D-004": { status: "unknown" },
      }),
      REPO,
    );
    expect(twoUnknown.headline).toBe(
      "The check is required on GitHub, but 2 settings couldn't be checked.",
    );
    const noBranch = report(
      PROBES.map((id) => ({ ...okFinding(id), target: id === "MC-D-012" ? ORG : REPO })),
    );
    expect(repoPosture(noBranch, REPO).branch).toBeNull();
    expect(repoPosture(null, REPO).branch).toBeNull();
    expect(repoPosture(null, REPO).couldntCheckCount).toBe(10);
  });
});
