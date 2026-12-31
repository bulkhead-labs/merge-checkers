import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { EventRecord } from "../api/client";
import { auditRows, type AuditRow } from "./auditwords";
import type { ActivityContext } from "./activity";

interface SampleEvent {
  type: string;
  subject: string;
  payload: unknown;
}

const SAMPLE_PATH = fileURLToPath(new URL("./testdata/auditEvents.json", import.meta.url));
const SAMPLES = JSON.parse(readFileSync(SAMPLE_PATH, "utf8")) as SampleEvent[];

const ADA = "per_5128d922754279d385e941515bc68516";
const BEN = "per_81cbb0a4ccde1395192bf26f2acd4105";
const CAROL = "per_3558e14a27003bf4a434c2150bbf6ecd";
const ADA_KEY = "0c_kDyosxXNIOOpFsIqY0mLIU7DciHhGbJojJP4Bi6o";
const BEN_KEY = "16RvUqlLJpPhI1Ifb1eoWdiqavplbxlAebCboZ92mC8";
const CAROL_KEY = "wxgp2dFivSqZsF-PhomHKNBnd7KXLFMR9XyZ28qY_Tc";
const DECISION = "525ccf01fbbbf88a1756e6b40ee63e4a3dd921af5317c5bf834c4887f4af8ba8";
const PROPOSAL = "prp_8ca7322720004e3bf2e024b34b3ce12d";

const CONTEXT: ActivityContext = {
  names: { [ADA]: "ada", [BEN]: "ben", [CAROL]: "carol" },
  credentialOwners: { [ADA_KEY]: "ada", [BEN_KEY]: "ben", [CAROL_KEY]: "carol" },
};

let nextSeq = 1;

function event(
  type: string,
  payload: unknown,
  overrides: Partial<EventRecord> = {},
): EventRecord {
  const seq = overrides.seq ?? nextSeq++;
  return {
    v: 1,
    org: "acme",
    seq,
    at: "2026-12-28T12:00:00Z",
    type,
    actor: "app",
    subject: "subj",
    writer: "mc_app",
    payload: payload as Record<string, unknown>,
    prev_hash: "a".repeat(64),
    hash: "b".repeat(64),
    ...overrides,
  };
}

function sampleRecord(sample: SampleEvent, seq: number): EventRecord {
  return event(sample.type, sample.payload, { subject: sample.subject, seq });
}

const EXPECTED_SAMPLE_SENTENCES: Record<string, string> = {
  "api_token.issued": "An API token was issued",
  "api_token.revoked": "An API token was revoked",
  "credential.asserted": "ada used a key to approve a change",
  "credential.counter_regression": "A key of ada sent an old counter. It may have been copied.",
  "credential.enrolled": "ada created a key",
  "credential.revoked": "A key of ben was revoked",
  "decision.opened": "The gate opened a decision on app #1, with 1 check",
  "decision.recorded": "app #1 was held",
  "deny.recorded": "ada denied app #3",
  "gate.rp_configured": "Keys for this gate were set up for the address gate.example.com",
  "person.added": "ada was added",
  "person.github_linked": "ada linked GitHub",
  "person.removed": "ada was removed",
  "person.roles_set": "ada's roles were set",
  "policy.version": "New rules took effect",
  "pr.input": "The gate recorded the content of app #1 for its checks",
  "pr.snapshot": "The gate recorded which files app #1 changes",
  "proposal.applied": "A change took effect: a rules change",
  "proposal.approved": "ada approved a rules change",
  "proposal.created": "A change was proposed: a rules change",
  "proposal.rejected": "ada rejected a rules change",
  "proposal.superseded": "A change was dropped because the rules changed first",
  "release.recorded": "ada signed a release of app #3",
  "release.requested": "A release of app #3 was requested",
  "repo.identified": "The gate recorded the GitHub id of repository app",
  "run.recorded": "Check review ran on app #1 and objected",
  "session.ended": "A session ended",
  "session.started": "ada signed in",
  "signer.posting": "The signer was about to report success to GitHub for app #1",
  "signer.settled": "The signer reported success to GitHub for app #1",
  "verdict.recorded": "The result of check review on app #1 was recorded: it objected",
};

const EXPECTED_EMPTY_SENTENCES: Record<string, string> = {
  "api_token.issued": "An API token was issued",
  "api_token.revoked": "An API token was revoked",
  "credential.asserted": "A key was used",
  "credential.counter_regression": "A key sent an old counter. It may have been copied.",
  "credential.enrolled": "A key was created",
  "credential.revoked": "A key was revoked",
  "decision.opened": "The gate opened a decision on a pull request",
  "decision.recorded": "A pull request had a decision recorded",
  "deny.recorded": "A pull request was denied",
  "gate.rp_configured": "Keys for this gate were set up",
  "person.added": "A person was added",
  "person.github_linked": "A person linked GitHub",
  "person.removed": "A person was removed",
  "person.roles_set": "A person's roles were set",
  "policy.version": "New rules took effect",
  "pr.input": "The gate recorded the content of a pull request for its checks",
  "pr.snapshot": "The gate recorded which files a pull request changes",
  "proposal.applied": "A change took effect",
  "proposal.approved": "A change was approved",
  "proposal.created": "A change was proposed",
  "proposal.rejected": "A suggested change was rejected",
  "proposal.superseded": "A change was dropped",
  "release.recorded": "A release was signed with a key.",
  "release.requested": "A release was requested",
  "repo.identified": "The gate recorded a repository's GitHub id",
  "run.recorded": "A run of a check on a pull request was recorded",
  "session.ended": "A session ended",
  "session.started": "A session started",
  "signer.posting": "The signer was about to report success to GitHub",
  "signer.settled": "The signer reported a result to GitHub",
  "verdict.recorded": "The result of a check on a pull request was recorded",
};

function bySeq(rows: AuditRow[]): Map<number, AuditRow> {
  const out = new Map<number, AuditRow>();
  for (const row of rows) {
    if (row.seq !== null) {
      out.set(row.seq, row);
    }
  }
  return out;
}

function proposalEvent(
  action: Record<string, unknown>,
  proposer: string | null = ADA,
  subject = PROPOSAL,
): EventRecord {
  return event(
    "proposal.created",
    {
      proposal_id: subject,
      proposer_person_id: proposer ?? "",
      action: {
        action: action.action,
        org: "acme",
        base_policy_hash: "b".repeat(64),
        applies_at: 1800000000,
        nonce: "n".repeat(43),
        expires: 1900000000,
        ...action,
      },
    },
    { subject },
  );
}

describe("S-307-2b Audit sentences", () => {
  it("gives every sample event its exact sentence and none gives the unknown row", () => {
    const events = SAMPLES.map((sample, index) => sampleRecord(sample, index + 1));
    const rows = auditRows(events, CONTEXT);
    expect(rows).toHaveLength(SAMPLES.length);
    const map = bySeq(rows);
    for (const [index, sample] of SAMPLES.entries()) {
      const row = map.get(index + 1)!;
      expect(row.unknown, sample.type).toBe(false);
      expect(row.code, sample.type).toBeUndefined();
      expect(row.text, sample.type).toBe(EXPECTED_SAMPLE_SENTENCES[sample.type]);
      expect(row.warning, sample.type).toBe(sample.type === "credential.counter_regression");
    }
    expect(rows.some((row) => row.unknown)).toBe(false);
  });

  it("covers every sentence variant in the table", () => {
    const events: EventRecord[] = [];
    const add = (e: EventRecord): EventRecord => {
      events.push(e);
      return e;
    };

    // proposal.created: each signed action and proposer fallback.
    const member = add(proposalEvent({ action: "person.add", github_login: "carol", roles: ["member"] }));
    const admin = add(proposalEvent({ action: "person.add", github_login: "carol", roles: ["admin"] }));
    const enroll = add(proposalEvent({ action: "key.enroll", person_id: CAROL }, ADA, "prp_" + "1".repeat(32)));
    const revoke = add(
      proposalEvent({ action: "key.revoke", credential_id: CAROL_KEY }, null, "prp_" + "2".repeat(32)),
    );
    const unknownAction = add(proposalEvent({ action: "future.action" }, ADA, "prp_" + "3".repeat(32)));
    const rulesId = "prp_" + "4".repeat(32);
    const rulesChange = add(proposalEvent({ action: "policy.change" }, ADA, rulesId));

    // proposal.approved/applied with and without the created change loaded.
    const approvedKnown = add(
      event("proposal.approved", { proposal_id: rulesId, person_id: BEN }, { subject: rulesId }),
    );
    const approvedUnknown = add(
      event("proposal.approved", { proposal_id: "prp_" + "f".repeat(32), person_id: ADA }, { subject: "prp_" + "f".repeat(32) }),
    );
    const appliedKnown = add(
      event("proposal.applied", { proposal_id: rulesId, policy_hash: "h".repeat(64) }, { subject: rulesId }),
    );
    const appliedUnknown = add(
      event("proposal.applied", { proposal_id: "prp_" + "e".repeat(32) }, { subject: "prp_" + "e".repeat(32) }),
    );
    const supersededPrecondition = add(
      event("proposal.superseded", { proposal_id: rulesId, reason: "precondition" }, { subject: rulesId }),
    );
    const supersededOther = add(
      event("proposal.superseded", { proposal_id: rulesId, reason: "something_else" }, { subject: rulesId }),
    );

    // pr.snapshot and pr.input complete/readable variants.
    const snapshotIncomplete = add(
      event("pr.snapshot", { repo: "app", pr: 1, complete: false }),
    );
    const inputUnreadable = add(
      event("pr.input", { repo: "app", pr: 1, readable: false }),
    );
    const inputReadable = add(
      event("pr.input", { repo: "app", pr: 2, readable: true }),
    );

    const opened = add(
      event(
        "decision.opened",
        { decision_id: "d-two", pr: 4, key: { repo: "app" }, checks: ["a", "b"] },
        { subject: "d-two" },
      ),
    );
    const openedNoChecks = add(
      event(
        "decision.opened",
        { decision_id: "d-no-checks", pr: 5, key: { repo: "app" } },
        { subject: "d-no-checks" },
      ),
    );

    // run.recorded and verdict.recorded: every outcome and a missing PR.
    const outcomes: Array<[string, string, string]> = [
      ["pass", "passed", "it passed"],
      ["deny", "objected", "it objected"],
      ["grey", "wasn't sure", "it wasn't sure"],
      ["error", "couldn't finish", "it couldn't finish"],
    ];
    const runRows = outcomes.map(([kind]) =>
      add(event("run.recorded", { check: "first-check", decision: "d-two", outcome: kind })),
    );
    const verdictRows = outcomes.map(([kind]) =>
      add(event("verdict.recorded", { check: "first-check", decision: "d-two", kind })),
    );
    const runNoPr = add(event("run.recorded", { check: "first-check", decision: "missing", outcome: "pass" }));
    const runRateLimited = add(
      event("run.recorded", {
        check: "first-check",
        decision: "d-two",
        outcome: "error",
        error: "rate_limited",
      }),
    );
    const runLost = add(
      event("run.recorded", {
        check: "first-check",
        decision: "missing",
        outcome: "error",
        error: "run_lost",
      }),
    );
    const runNoOutcome = add(event("run.recorded", { check: "first-check", decision: "d-two" }));
    const runNoCheckNoOutcome = add(event("run.recorded", { decision: "d-two" }));
    const verdictNoPr = add(
      event("verdict.recorded", { check: "first-check", decision: "missing", kind: "error" }),
    );

    const releaseRequested = add(
      event("release.requested", { action: { action: "release", repo: "app", pr: 2 } }),
    );
    const releaseRequestedNoAction = add(event("release.requested", {}));

    // signer.settled with PR number, without PR number (key.repo), and failure.
    const settledWithPr = add(
      event(
        "signer.settled",
        {
          decision_id: "d-two",
          key: { repo: "app" },
          conclusion: "success",
        },
        { subject: "d-two" },
      ),
    );
    const settledNoPr = add(
      event(
        "signer.settled",
        { decision_id: "missing", key: { repo: "storefront" }, conclusion: "failure" },
        { subject: "missing" },
      ),
    );
    const settledNoConclusion = add(
      event("signer.settled", { decision_id: "missing", key: { repo: "storefront" } }),
    );

    // credential.asserted: every purpose variant.
    const assertedSignIn = add(event("credential.asserted", { person_id: ADA, purpose: "sign_in" }));
    const assertedReleaseWithPr = add(
      event("credential.asserted", { person_id: ADA, purpose: "release", action: "d-two" }),
    );
    const assertedReleaseNoPr = add(
      event("credential.asserted", { person_id: ADA, purpose: "release", action: "missing" }),
    );
    const assertedProposal = add(event("credential.asserted", { person_id: ADA, purpose: "proposal" }));
    const assertedEnroll = add(event("credential.asserted", { person_id: ADA, purpose: "enroll" }));
    const assertedRevoke = add(event("credential.asserted", { credential_id: BEN_KEY, purpose: "revoke" }));
    const assertedOther = add(event("credential.asserted", { person_id: ADA, purpose: "future" }));

    const sessionStartedUnknown = add(event("session.started", { person_id: "per_unknown" }));
    const configuredNoAddress = add(event("gate.rp_configured", { rp_id: "<script>" }));
    const repoNoName = add(event("repo.identified", { id: 1, name: "bad name" }));
    const rolesUnknown = add(event("person.roles_set", { person_id: "per_unknown" }));
    const removedUnknown = add(event("person.removed", { person_id: "per_unknown" }));

    const rows = bySeq(auditRows(events, CONTEXT));
    const text = (e: EventRecord) => rows.get(e.seq!)!.text;

    expect(text(member)).toBe("ada proposed adding carol as a Member");
    expect(text(admin)).toBe("ada proposed adding carol as an Admin");
    expect(text(enroll)).toBe("ada proposed letting carol add a key");
    expect(text(revoke)).toBe("A change was proposed: revoking a key of carol");
    expect(text(unknownAction)).toBe("ada proposed a change");
    expect(text(rulesChange)).toBe("ada proposed a rules change");
    expect(text(approvedKnown)).toBe("ben approved a rules change");
    expect(text(approvedUnknown)).toBe("ada approved a change");
    expect(text(appliedKnown)).toBe("A change took effect: a rules change");
    expect(text(appliedUnknown)).toBe("A change took effect");
    expect(text(supersededPrecondition)).toBe("A change was dropped because it could no longer be applied");
    expect(text(supersededOther)).toBe("A change was dropped");
    expect(text(snapshotIncomplete)).toBe(
      "The gate recorded which files app #1 changes, but the record is incomplete",
    );
    expect(text(inputUnreadable)).toBe(
      "The gate recorded the content of app #1 for its checks, but not all of it could be read",
    );
    expect(text(inputReadable)).toBe("The gate recorded the content of app #2 for its checks");
    expect(text(opened)).toBe("The gate opened a decision on app #4, with 2 checks");
    expect(text(openedNoChecks)).toBe("The gate opened a decision on app #5");
    for (const [index, [kind, runWord, verdictWord]] of outcomes.entries()) {
      expect(text(runRows[index]!), kind).toBe(
        kind === "error"
          ? "Check first-check couldn't finish on app #4"
          : `Check first-check ran on app #4 and ${runWord}`,
      );
      expect(text(verdictRows[index]!), kind).toBe(
        `The result of check first-check on app #4 was recorded: ${verdictWord}`,
      );
    }
    expect(text(runNoPr)).toBe("Check first-check ran on a pull request and passed");
    expect(text(runRateLimited)).toBe("Check first-check couldn't finish on app #4");
    expect(text(runLost)).toBe("Check first-check couldn't finish on a pull request");
    expect(text(runNoOutcome)).toBe("A run of check first-check on app #4 was recorded");
    expect(text(runNoCheckNoOutcome)).toBe("A run of a check on app #4 was recorded");
    expect(text(verdictNoPr)).toBe(
      "The result of check first-check on a pull request was recorded: it couldn't finish",
    );
    expect(text(releaseRequested)).toBe("A release of app #2 was requested");
    expect(text(releaseRequestedNoAction)).toBe("A release was requested");
    expect(text(settledWithPr)).toBe("The signer reported success to GitHub for app #4");
    expect(text(settledNoPr)).toBe("The signer reported failure to GitHub for a pull request in storefront");
    expect(text(settledNoConclusion)).toBe(
      "The signer reported a result to GitHub for a pull request in storefront",
    );
    expect(text(assertedSignIn)).toBe("ada used a key to sign in");
    expect(text(assertedReleaseWithPr)).toBe("ada used a key to sign a release of app #4");
    expect(text(assertedReleaseNoPr)).toBe("ada used a key to sign a release");
    expect(text(assertedProposal)).toBe("ada used a key to approve a change");
    expect(text(assertedEnroll)).toBe("ada used a key to confirm adding a key");
    expect(auditRows([event("credential.asserted", { purpose: "enroll" })], {})[0]!.text).toBe(
      "A key was used to confirm adding a key",
    );
    expect(text(assertedRevoke)).toBe("ben used a key");
    expect(text(assertedOther)).toBe("ada used a key");
    expect(text(sessionStartedUnknown)).toBe("A session started");
    expect(text(configuredNoAddress)).toBe("Keys for this gate were set up");
    expect(text(repoNoName)).toBe("The gate recorded a repository's GitHub id");
    expect(text(rolesUnknown)).toBe("A person's roles were set");
    expect(text(removedUnknown)).toBe("A person was removed");
  });

  it("gives every type with an empty payload a true general sentence", () => {
    for (const type of Object.keys(EXPECTED_EMPTY_SENTENCES)) {
      const row = auditRows([event(type, {})], {})[0]!;
      expect(row.unknown, type).toBe(false);
      expect(row.text, type).toBe(EXPECTED_EMPTY_SENTENCES[type]);
      expect(row.text, type).not.toContain("undefined");
      expect(row.text, type).not.toContain("null");
      expect(row.text, type).not.toContain("[object");
    }
  });
});

describe("S-356-20 Audit names a deny and never its reason", () => {
  const deny = (action: Record<string, unknown>, assertions: unknown[] = []) =>
    auditRows([event("deny.recorded", { action, assertions })], CONTEXT)[0]!;

  it("names who and which pull request", () => {
    const reason = "do not show me";
    const row = deny({ repo: "storefront", pr: 3, reason }, [{ credential_id: BEN_KEY }]);
    expect(row.text).toBe("ben denied storefront #3");
    expect(JSON.stringify({ text: row.text, code: row.code })).not.toContain(reason);
  });

  it("falls back when the person or the pull request is unknown", () => {
    expect(deny({ repo: "storefront", pr: 3 }).text).toBe("storefront #3 was denied");
    expect(deny({}, [{ credential_id: BEN_KEY }]).text).toBe("ben denied a pull request");
    expect(deny({}).text).toBe("A pull request was denied");
  });

  it("says what the key was used for", () => {
    const row = auditRows([event("credential.asserted", { person_id: ADA, purpose: "deny" })], CONTEXT)[0]!;
    expect(row.text).toBe("ada used a key to deny a pull request");
  });
});

describe("S-307-2c unknown event types", () => {
  it("shows an unknown type's name and never guesses", () => {
    for (const type of ["foo.bar", "constructor", "__proto__", "toString"]) {
      const rows = auditRows([event(type, { anything: 1 })], CONTEXT);
      expect(rows).toHaveLength(1);
      expect(rows[0]!.unknown).toBe(true);
      expect(rows[0]!.text).toBe("This page doesn't know this event type:");
      expect(rows[0]!.code).toBe(type);
    }
    const missingType = { ...event("x", {}), type: "" } as EventRecord;
    const rows = auditRows([missingType], CONTEXT);
    expect(rows[0]!.unknown).toBe(true);
    expect(rows[0]!.code).toBe("—");
  });

  it("shows the raw JSON of an unknown type's event", () => {
    const unknown = event("foo.bar", { secret: "value" }, { seq: 9 });
    const row = auditRows([unknown], CONTEXT)[0]!;
    expect(JSON.parse(JSON.stringify(row.event))).toEqual(unknown);
  });
});

describe("S-307-2d hostile text never reaches an Audit sentence", () => {
  const HOSTILE = [
    '<img src=x onerror=alert(1)>',
    "javascript:alert(1)",
    "evil\u202Egnp.exe",
    "line\u2028break",
  ];

  function poison(value: unknown, hostile: string): unknown {
    if (typeof value === "string") {
      return hostile;
    }
    if (Array.isArray(value)) {
      return value.map((item) => poison(item, hostile));
    }
    if (value && typeof value === "object") {
      return Object.fromEntries(
        Object.entries(value as Record<string, unknown>).map(([key, item]) => [
          key,
          poison(item, hostile),
        ]),
      );
    }
    return value;
  }

  it("rejects markup, javascript URLs and direction changes in every field", () => {
    for (const sample of SAMPLES) {
      for (const hostile of HOSTILE) {
        const poisoned = poison(sample.payload, hostile) as Record<string, unknown>;
        const row = auditRows(
          [
            event(sample.type, poisoned, {
              subject: hostile,
              actor: hostile,
              org: hostile,
              writer: hostile,
              at: hostile,
              hash: hostile,
              prev_hash: hostile,
            }),
          ],
          CONTEXT,
        )[0]!;
        expect(row.unknown, `${sample.type} stays known`).toBe(false);
        expect(row.text, sample.type).not.toContain("<img");
        expect(row.text, sample.type).not.toContain("javascript:");
        expect(row.text, sample.type).not.toContain("\u202E");
        expect(row.text, sample.type).not.toContain("\u2028");
        expect(row.code, sample.type).toBeUndefined();
      }
    }
  });

  it("keeps hostile event objects in the unknown row's code, not its sentence", () => {
    const hostileType = "foo.<script>alert(1)</script>\u202E";
    const row = auditRows([event(hostileType, { x: 1 })], CONTEXT)[0]!;
    expect(row.unknown).toBe(true);
    expect(row.text).toBe("This page doesn't know this event type:");
    expect(row.code).toBe(hostileType);
  });
});
