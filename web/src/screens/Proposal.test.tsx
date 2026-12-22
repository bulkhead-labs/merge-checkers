import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { Proposal } from "../api/client";
import { FlowError } from "../auth/flows";
import { TEST_IDS } from "../testids";
import {
  classifyProposalApprovalFailure,
  proposalActionJson,
  proposalActionRows,
  proposalActionType,
  proposalApprovalNotice,
  proposalDelayNote,
  ProposalScreen,
} from "./Proposal";

const PERSON_ID = "per_" + "a".repeat(32);
const OTHER_PERSON_ID = "per_" + "b".repeat(32);
const PROPOSAL_ID = "prp_" + "c".repeat(32);
const BASE_HASH = "b".repeat(64);
const POLICY_HASH = "d".repeat(64);
const DIGEST = "A".repeat(43);
const NONCE = "n".repeat(43);
const SESSION = {
  person: { person_id: PERSON_ID, github_login: "alice", github_id: 42, roles: ["admin" as const] },
  expires_at: "2026-12-21T23:00:00Z",
};

type ActionType = "policy.change" | "person.add" | "key.enroll" | "key.revoke";
type ActionOf<T extends ActionType> = Extract<Proposal["action"], { action: T }>;

const COMMON_ACTION = {
  org: "acme",
  base_policy_hash: BASE_HASH,
  applies_at: 1800000000,
  nonce: NONCE,
  expires: 1800086400,
};

function policyChangeAction(
  overrides: Partial<ActionOf<"policy.change">> = {},
): ActionOf<"policy.change"> {
  return {
    action: "policy.change",
    ...COMMON_ACTION,
    policy_hash: POLICY_HASH,
    ...overrides,
  };
}

function personAddAction(
  overrides: Partial<ActionOf<"person.add">> = {},
): ActionOf<"person.add"> {
  return {
    action: "person.add",
    ...COMMON_ACTION,
    github_login: "bob",
    roles: ["member"],
    ...overrides,
  };
}

function keyEnrollAction(
  overrides: Partial<ActionOf<"key.enroll">> = {},
): ActionOf<"key.enroll"> {
  return {
    action: "key.enroll",
    ...COMMON_ACTION,
    person_id: PERSON_ID,
    ...overrides,
  };
}

function keyRevokeAction(
  overrides: Partial<ActionOf<"key.revoke">> = {},
): ActionOf<"key.revoke"> {
  return {
    action: "key.revoke",
    ...COMMON_ACTION,
    credential_id: "CredentialToRevoke",
    ...overrides,
  };
}

function proposal(overrides: Partial<Proposal> = {}): Proposal {
  return {
    proposal_id: PROPOSAL_ID,
    action: keyEnrollAction(),
    digest: DIGEST,
    display:
      "Settings or key change proposal.\n\naction: \"key.enroll\"\norg: \"acme\"\nbase_policy_hash: \"" +
      BASE_HASH +
      "\"\nperson_id: \"" +
      PERSON_ID +
      "\"\n",
    base_policy_hash: BASE_HASH,
    applies_at: "2027-01-15T08:00:00Z",
    expires_at: "2027-01-16T08:00:00Z",
    created_at: "2026-12-21T12:00:00Z",
    status: "pending",
    approvals: [
      {
        person_id: PERSON_ID,
        credential_id: "CredentialIdOne",
        signed_at: "2026-12-21T12:05:00Z",
        seq: 99,
      },
    ],
    quorum: { required_people: 2, approved_people: 1, satisfied: false },
    approve_url: `/proposals/${PROPOSAL_ID}`,
    ...overrides,
  };
}

describe("S-59-1 proposal approval screen", () => {
  it("renders exact action fields, digest, display text, quorum and approvals for all four action types", () => {
    const cases: Array<{
      type: ActionType;
      action: Proposal["action"];
      labels: string[];
      values: string[];
    }> = [
      {
        type: "policy.change",
        action: policyChangeAction(),
        labels: ["policy_hash"],
        values: [POLICY_HASH],
      },
      {
        type: "person.add",
        action: personAddAction({ github_login: "bob", roles: ["admin", "member"] }),
        labels: ["github_login", "roles"],
        values: ["bob", '["admin","member"]'],
      },
      {
        type: "key.enroll",
        action: keyEnrollAction(),
        labels: ["person_id"],
        values: [PERSON_ID],
      },
      {
        type: "key.revoke",
        action: keyRevokeAction({ credential_id: "CredentialToRevoke" }),
        labels: ["credential_id"],
        values: ["CredentialToRevoke"],
      },
    ];

    for (const tc of cases) {
      const item = proposal({ action: tc.action });
      const html = renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: item }}
          session={SESSION}
          onApprove={() => undefined}
          onSignOut={() => undefined}
        />,
      );
      expect(html).toContain(`data-testid="${TEST_IDS.proposal}"`);
      expect(html).toContain(`data-testid="${TEST_IDS.proposalDisplay}"`);
      expect(html).toContain(`data-testid="${TEST_IDS.proposalDigest}"`);
      expect(html).toContain(`data-testid="${TEST_IDS.proposalQuorum}"`);
      expect(html).toContain(`data-testid="${TEST_IDS.proposalApproveButton}"`);
      for (const label of ["action", "org", "base_policy_hash", "applies_at", "nonce", "expires"]) {
        expect(html).toContain(`<th scope="row">${label}</th>`);
      }
      for (const label of tc.labels) {
        expect(html).toContain(`<th scope="row">${label}</th>`);
      }
      for (const value of tc.values) {
        expect(html).toContain(value.replace(/&/g, "&amp;").replace(/"/g, "&quot;"));
      }
      expect(html).toContain("acme");
      expect(html).toContain(BASE_HASH);
      expect(html).toContain(NONCE);
      expect(html).toContain("1800000000 (2027-01-15T08:00:00Z)");
      expect(html).toContain("1800086400 (2027-01-16T08:00:00Z)");
      expect(html).toContain(DIGEST);
      expect(html).toContain("Settings or key change proposal.");
      expect(html).toContain("2026-12-21T12:00:00Z");
      expect(html).toContain("2027-01-15T08:00:00Z");
      expect(html).toContain("2027-01-16T08:00:00Z");
      expect(html).toContain("1 / 2");
      expect(html).toContain("not yet satisfied");
      expect(html).toContain(PERSON_ID);
      expect(html).toContain("(You)");
      expect(html).toContain("CredentialIdOne");
      expect(html).toContain("2026-12-21T12:05:00Z");
      expect(html).toContain("99");
      expect(html).toContain(`Action type: <span class="mono">${tc.type}</span>`);
      expect(html).toContain("Exact signed action (JSON)");
      expect(html).toContain(`&quot;action&quot;: &quot;${tc.type}&quot;`);
      expect(html).toContain("Approve with your key");
      expect(html).toContain("Sign out and sign in with a different key");
      expect(html).not.toMatch(/\sstyle=/i);

      const json = proposalActionJson(item.action);
      expect(json).toContain(`"action": "${tc.type}"`);
      expect(json).toContain(`"base_policy_hash": "${BASE_HASH}"`);
      expect(json).toContain(`"nonce": "${NONCE}"`);
      expect(proposalActionType(item.action)).toBe(tc.type);
    }
  });

  it("lists the common and type-specific action row labels", () => {
    expect(proposalActionRows(policyChangeAction()).map((r) => r.label)).toEqual([
      "action",
      "org",
      "base_policy_hash",
      "applies_at",
      "nonce",
      "expires",
      "policy_hash",
    ]);
    expect(
      proposalActionRows(personAddAction({ github_login: "bob", roles: ["member"] })).map(
        (r) => r.label,
      ),
    ).toEqual([
      "action",
      "org",
      "base_policy_hash",
      "applies_at",
      "nonce",
      "expires",
      "github_login",
      "roles",
    ]);
    expect(proposalActionRows(keyEnrollAction()).map((r) => r.label)).toContain("person_id");
    expect(
      proposalActionRows(keyRevokeAction({ credential_id: "CredA" })).map((r) => r.label),
    ).toContain("credential_id");
  });

  it("escapes hostile display, action fields, JSON, approvals and problems as text only", () => {
    const hostile = '<script>alert("proposal")</script><img src=x onerror=alert(1)>';
    const item = proposal({
      action: personAddAction({
        github_login: hostile,
        roles: ["member"],
        nonce: hostile,
        org: hostile,
      }),
      display: hostile,
      approvals: [
        {
          person_id: OTHER_PERSON_ID,
          credential_id: hostile,
          signed_at: "2026-12-21T12:05:00Z",
          seq: 99,
        },
      ],
    });
    const html = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: item }}
        session={SESSION}
        error={hostile}
        notice={hostile}
        onApprove={() => undefined}
      />,
    );
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
    expect(html).not.toContain("(You)");
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("handles pending, approved, applied, expired and superseded statuses and the delay note", () => {
    const pending = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: proposal() }}
        session={SESSION}
        onApprove={() => undefined}
      />,
    );
    expect(pending).toContain("pending");
    expect(pending).toContain("Waiting for 1 more admin approval.");
    expect(pending).toContain(`data-testid="${TEST_IDS.proposalApproveButton}"`);

    const approvedProposal = proposal({
      status: "approved",
      quorum: { required_people: 2, approved_people: 2, satisfied: true },
      approvals: [
        { person_id: PERSON_ID, credential_id: "CredA", signed_at: "2026-12-21T12:05:00Z", seq: 99 },
        { person_id: OTHER_PERSON_ID, credential_id: "CredB", signed_at: "2026-12-21T12:06:00Z", seq: 100 },
      ],
    });
    const approved = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: approvedProposal }}
        session={SESSION}
        onApprove={() => undefined}
      />,
    );
    expect(approved).toContain("approved");
    expect(approved).toContain("2 / 2");
    expect(approved).toContain("satisfied");
    expect(approved).toContain("applies at 2027-01-15T08:00:00Z after quorum; awaiting delay.");
    expect(approved).not.toContain(`data-testid="${TEST_IDS.proposalApproveButton}"`);
    expect(approved).toContain("CredB");
    expect(approved).toContain("Quorum is met");

    const appliedProposal = proposal({
      status: "applied",
      quorum: { required_people: 1, approved_people: 1, satisfied: true },
    });
    const applied = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: appliedProposal }}
        session={SESSION}
        onApprove={() => undefined}
        notice="Approval recorded — proposal applied."
      />,
    );
    expect(applied).toContain("applied");
    expect(applied).toContain("Proposal applied.");
    expect(applied).toContain("Approval recorded — proposal applied.");
    expect(applied).not.toContain(`data-testid="${TEST_IDS.proposalApproveButton}"`);

    for (const status of ["expired", "superseded"] as const) {
      const closed = renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: proposal({ status }) }}
          session={SESSION}
          onApprove={() => undefined}
        />,
      );
      expect(closed).toContain(status);
      expect(closed).not.toContain(`data-testid="${TEST_IDS.proposalApproveButton}"`);
      expect(closed).toContain(
        status === "expired" ? "expired before quorum" : "superseded by a newer policy",
      );
    }

    expect(proposalDelayNote(approvedProposal)).toBe(
      "Quorum met — applies at 2027-01-15T08:00:00Z after quorum; awaiting delay.",
    );
    expect(proposalDelayNote(proposal())).toBeNull();
    expect(proposalApprovalNotice(appliedProposal)).toBe("Approval recorded — proposal applied.");
    expect(proposalApprovalNotice(approvedProposal)).toBe(
      "Approval recorded — quorum met; applies at 2027-01-15T08:00:00Z after quorum; awaiting delay.",
    );
    expect(proposalApprovalNotice(proposal())).toBe(
      "Approval recorded — waiting for 1 more person.",
    );
    expect(
      proposalApprovalNotice(
        proposal({
          quorum: { required_people: 3, approved_people: 1, satisfied: false },
        }),
      ),
    ).toBe("Approval recorded — waiting for 2 more people.");
    expect(
      proposalApprovalNotice(
        proposal({
          quorum: { required_people: 2, approved_people: 2, satisfied: true },
        }),
      ),
    ).toBe("Approval recorded — quorum met.");
    expect(proposalApprovalNotice(proposal({ status: "expired" }))).toBe(
      "Approval recorded — the proposal is no longer open.",
    );
  });

  it("renders loading and error states and classifies approval failures", () => {
    const loading = renderToStaticMarkup(
      <ProposalScreen view={{ kind: "loading" }} session={SESSION} />,
    );
    expect(loading).toContain(`data-testid="${TEST_IDS.statusBanner}"`);
    expect(loading).toContain("Loading proposal…");

    const error = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "error", message: "no such proposal" }}
        session={SESSION}
      />,
    );
    expect(error).toContain("no such proposal");

    expect(classifyProposalApprovalFailure(new FlowError("gone", 401, "unauthenticated"))).toBe(
      "unauthorized",
    );
    expect(classifyProposalApprovalFailure(new FlowError("stale", 409, "invalid_state"))).toBe(
      "invalid-state",
    );
    expect(classifyProposalApprovalFailure(new FlowError("replay", 409, "conflict"))).toBe(
      "conflict",
    );
    expect(classifyProposalApprovalFailure(new FlowError("no", 403, "forbidden"))).toBe("refused");
    expect(classifyProposalApprovalFailure(new FlowError("boom", 500, "internal"))).toBe("error");
    expect(classifyProposalApprovalFailure(new Error("network"))).toBe("error");
  });
});
