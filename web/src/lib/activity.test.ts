import { describe, expect, it } from "vitest";
import type { CredentialSummary, EventRecord, PersonEntry } from "../api/client";
import {
  activityContext,
  activityEmptyText,
  activityRows,
  type ActivityContext,
} from "./activity";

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

const CONTEXT: ActivityContext = {
  names: { per_alice: "alice", per_carol: "carol" },
  credentialOwners: { KeyAlice: "alice", KeyCarol: "carol" },
};

describe("S-259-11d Overview recent activity words", () => {
  it("words decision.recorded from its outcome and passes, with and without decision.opened", () => {
    const opened = event(
      "decision.opened",
      { decision_id: "d1", pr: 3, key: { repo: "storefront" } },
      { subject: "d1", seq: 1 },
    );
    const held = event(
      "decision.recorded",
      { decision_id: "d1", outcome: "held", passes: false },
      { subject: "d1", seq: 2 },
    );
    const pending = event(
      "decision.recorded",
      { decision_id: "d2", outcome: "pending", passes: false },
      { subject: "d2", seq: 3 },
    );
    const approved = event(
      "decision.recorded",
      { decision_id: "d3", outcome: "approved", passes: true },
      { subject: "d3", seq: 4 },
    );
    const released = event(
      "decision.recorded",
      { decision_id: "d1", outcome: "held", passes: true },
      { subject: "d1", seq: 5 },
    );
    const rows = activityRows([opened, held, pending, approved, released], CONTEXT, 8);
    // The outcome words don't depend on decision.opened; only the name and link do.
    expect(rows.map((row) => row.text)).toEqual([
      "storefront #3 was released",
      "A pull request passed its checks",
      "A pull request is waiting for a release",
      "storefront #3 was held",
    ]);
    expect(rows[3]!.link).toEqual({
      to: "/prs/acme/storefront/3",
      label: "Open pull request",
    });
    expect(rows[0]!.link?.to).toBe("/prs/acme/storefront/3");
    expect(rows[1]!.link).toBeUndefined();
    expect(rows[2]!.link).toBeUndefined();
    expect(rows.every((row) => !row.warning)).toBe(true);

    const named = activityRows(
      [
        opened,
        pending,
        event(
          "decision.opened",
          { decision_id: "d3", pr: 4, key: { repo: "storefront" } },
          { subject: "d3", seq: 6 },
        ),
        approved,
      ],
      CONTEXT,
    );
    expect(named.map((row) => row.text)).toEqual([
      "storefront #4 passed its checks",
      "A pull request is waiting for a release",
    ]);

    const pendingNamed = activityRows(
      [
        event("decision.opened", { decision_id: "d2", pr: 2, key: { repo: "storefront" } }, { subject: "d2" }),
        pending,
      ],
      CONTEXT,
    );
    expect(pendingNamed[0]!.text).toBe("storefront #2 is waiting for a release");

    const releasedUnknown = activityRows(
      [
        event(
          "decision.recorded",
          { decision_id: "d9", outcome: "pending", passes: true },
          { subject: "d9", seq: 1 },
        ),
      ],
      CONTEXT,
    );
    expect(releasedUnknown[0]!.text).toBe("A pull request was released");
    expect(releasedUnknown[0]!.link).toBeUndefined();

    const unknown = activityRows(
      [
        opened,
        event(
          "decision.recorded",
          { decision_id: "d1", outcome: "reopened", passes: false },
          { subject: "d1", seq: 2 },
        ),
        event(
          "decision.recorded",
          { decision_id: "d8", outcome: "reopened", passes: false },
          { subject: "d8", seq: 3 },
        ),
        event(
          "decision.recorded",
          { decision_id: "d10", outcome: "approved", passes: false },
          { subject: "d10", seq: 4 },
        ),
      ],
      CONTEXT,
    );
    expect(unknown.map((row) => row.text)).toEqual([
      "A pull request had a decision recorded",
      "A pull request had a decision recorded",
      "storefront #3 had a decision recorded",
    ]);
    expect(unknown[2]!.link?.to).toBe("/prs/acme/storefront/3");
  });

  it("never says released for release.recorded and words each signature event", () => {
    const first = event(
      "release.recorded",
      {
        action: { action: "release", repo: "storefront", pr: 2 },
        assertions: [{ credential_id: "KeyAlice" }],
      },
      { seq: 1 },
    );
    const second = event(
      "release.recorded",
      {
        action: { action: "release", repo: "storefront", pr: 2 },
        assertions: [{ credential_id: "KeyCarol" }],
      },
      { seq: 2 },
    );
    const rows = activityRows([first, second], CONTEXT);
    expect(rows.map((row) => row.text)).toEqual([
      "carol signed a release of storefront #2",
      "alice signed a release of storefront #2",
    ]);
    expect(rows.every((row) => !row.text.includes("released"))).toBe(true);

    const unknownKey = activityRows(
      [
        event(
          "release.recorded",
          { action: { repo: "storefront", pr: 2 }, assertions: [{ credential_id: "Other" }] },
        ),
      ],
      CONTEXT,
    );
    expect(unknownKey[0]!.text).toBe("A key signed a release of storefront #2");
    const malformed = activityRows([event("release.recorded", {})], CONTEXT);
    expect(malformed[0]!.text).toBe("A release was signed with a key.");
  });

  it("words proposals, policy, people, keys, counter regression and API tokens", () => {
    const proposalId = "prp_" + "c".repeat(32);
    const rows = activityRows(
      [
        event(
          "proposal.created",
          { proposal_id: proposalId, proposer_person_id: "per_alice", action: { action: "policy.change" } },
          { subject: proposalId, seq: 1 },
        ),
        event("policy.version", {}, { seq: 2 }),
        event("person.added", { person_id: "per_carol" }, { subject: "per_carol", seq: 3 }),
        event(
          "person.github_linked",
          { person_id: "per_carol", github_login: "carol" },
          { subject: "per_carol", seq: 4 },
        ),
        event(
          "credential.enrolled",
          { credential_id: "KeyCarol", person_id: "per_carol" },
          { subject: "KeyCarol", seq: 5 },
        ),
        event(
          "credential.revoked",
          { credential_id: "KeyAlice", person_id: "per_alice" },
          { subject: "KeyAlice", seq: 6 },
        ),
        event(
          "credential.counter_regression",
          { credential_id: "KeyCarol", person_id: "per_carol" },
          { subject: "KeyCarol", seq: 7 },
        ),
        event("api_token.issued", {}, { seq: 8 }),
        event("api_token.revoked", {}, { seq: 9 }),
        event("session.started", { person_id: "per_alice" }, { seq: 10 }),
      ],
      CONTEXT,
      20,
    );
    expect(rows.map((row) => row.text)).toEqual([
      "An API token was revoked",
      "An API token was issued",
      "A key of carol sent an old counter. It may have been copied.",
      "A key of alice was revoked",
      "carol created a key",
      "carol linked GitHub",
      "carol was added",
      "New rules took effect",
      "alice proposed a rules change",
    ]);
    expect(rows.filter((row) => row.warning)).toHaveLength(1);
    expect(rows.find((row) => row.text.includes("old counter"))!.warning).toBe(true);
    expect(rows.find((row) => row.text.includes("proposed"))!.link).toEqual({
      to: `/proposals/${proposalId}`,
      label: "Open change",
    });
  });

  it("falls back to general sentences for missing fields and keeps hostile text as text", () => {
    const rows = activityRows(
      [
        event("proposal.created", {}, { subject: "not a valid id", seq: 1 }),
        event("person.added", {}, { subject: "per_unknown", seq: 2 }),
        event("person.github_linked", {}, { seq: 4 }),
        event("credential.enrolled", {}, { seq: 5 }),
        event("credential.revoked", {}, { seq: 6 }),
        event("credential.counter_regression", {}, { seq: 7 }),
      ],
      {},
      20,
    );
    expect(rows.map((row) => row.text)).toEqual([
      "A key sent an old counter. It may have been copied.",
      "A key was revoked",
      "A key was created",
      "A person linked GitHub",
      "A person was added",
      "A change was proposed",
    ]);

    const hostile = activityRows(
      [
        event(
          "decision.opened",
          { decision_id: "d1", pr: 7, key: { repo: '"><img src=x onerror=alert(1)>' } },
          { subject: "d1", seq: 1 },
        ),
        event(
          "decision.recorded",
          { decision_id: "d1", outcome: "held", passes: false },
          { subject: "d1", seq: 2 },
        ),
        event(
          "person.github_linked",
          { github_login: "<script>alert(1)</script>" },
          { seq: 3 },
        ),
      ],
      CONTEXT,
    );
    // The repo fails the repo pattern, so the decision uses the general sentence and no link.
    expect(hostile.find((row) => row.text === "A pull request was held")!.link).toBeUndefined();
    // The login fails the login pattern, so no hostile text reaches the sentence.
    expect(hostile.find((row) => row.text === "A person linked GitHub")).toBeDefined();
    expect(hostile.some((row) => row.text.includes("<script>"))).toBe(false);
  });

  it("words each proposal action and rejects hostile repos and logins", () => {
    const proposalId = "prp_" + "d".repeat(32);
    const proposal = (action: Record<string, unknown>, proposer = "per_alice") =>
      event(
        "proposal.created",
        { proposal_id: proposalId, proposer_person_id: proposer, action },
        { subject: proposalId },
      );
    const rows = activityRows(
      [
        proposal({ action: "policy.change" }),
        proposal({ action: "person.add", github_login: "carol", roles: ["member"] }),
        proposal({ action: "person.add", github_login: "carol", roles: ["admin"] }),
        proposal({ action: "key.enroll", person_id: "per_carol" }),
        proposal({ action: "key.revoke", credential_id: "KeyCarol" }),
        proposal({ action: "person.add", github_login: "<script>", roles: ["member"] }),
        proposal({ action: "key.enroll", person_id: "per_unknown" }),
        proposal({ action: "policy.change" }, ""),
      ],
      CONTEXT,
      20,
    );
    expect(rows.map((row) => row.text)).toEqual([
      "A change was proposed: a rules change",
      "alice proposed a change",
      "alice proposed a change",
      "alice proposed revoking a key of carol",
      "alice proposed letting carol add a key",
      "alice proposed adding carol as an Admin",
      "alice proposed adding carol as a Member",
      "alice proposed a rules change",
    ]);
    expect(rows.some((row) => row.text.includes("<script>"))).toBe(false);

    const hostileRelease = activityRows(
      [
        event(
          "release.recorded",
          {
            action: { action: "release", repo: '"><img src=x>', pr: 2 },
            assertions: [{ credential_id: "Other" }],
          },
        ),
      ],
      CONTEXT,
    );
    expect(hostileRelease[0]!.text).toBe("A release was signed with a key.");
  });

  it("keeps the newest 8 rows and the empty text for a head of 0 or more", () => {
    const events = Array.from({ length: 12 }, (_, index) =>
      event("policy.version", {}, { seq: index + 1 }),
    );
    const rows = activityRows(events, {}, 8);
    expect(rows).toHaveLength(8);
    expect(rows[0]!.seq).toBe(12);
    expect(rows[7]!.seq).toBe(5);
    expect(activityRows([], CONTEXT)).toEqual([]);
    expect(activityEmptyText(0)).toBe("No activity yet.");
    expect(activityEmptyText(5)).toBe("Nothing to show from the last 100 events.");
  });

  it("builds login maps from People and Keys, including revoked keys", () => {
    const people: PersonEntry[] = [
      {
        person_id: "per_alice",
        roles: ["admin"],
        added_at: "2026-12-20T12:00:00Z",
        github_login: "alice",
        github_id: 42,
        link_status: "linked",
        linked_at: "2026-12-20T12:00:00Z",
        added_by_proposal_id: null,
        open_invite_expires_at: null,
      },
    ];
    const keys: CredentialSummary[] = [
      {
        credential_id: "KeyRevoked",
        person: { person_id: "per_alice", github_login: "alice" },
        algorithm: "ES256",
        aaguid: "01020304050607080102030405060708",
        backup_eligible: false,
        sign_count: 1,
        enrolled_at: "2026-12-20T12:00:00Z",
        usable_after: "2026-12-20T12:00:00Z",
        status: "revoked",
        revoked_at: "2026-12-21T12:00:00Z",
      },
    ];
    const context = activityContext(people, keys);
    expect(context.names).toEqual({ per_alice: "alice" });
    expect(context.credentialOwners).toEqual({ KeyRevoked: "alice" });
  });
});
