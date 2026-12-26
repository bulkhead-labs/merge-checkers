import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { EnrollmentInvite, Proposal } from "../api/client";
import { FlowError } from "../auth/flows";
import { TEST_IDS } from "../testids";
import {
  classifyProposalApprovalFailure,
  classifyProposalInviteFailure,
  proposalActionJson,
  proposalActionRows,
  proposalActionType,
  proposalApprovalNotice,
  proposalDelayNote,
  proposalInviteBusy,
  proposalInviteReducer,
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
      expect(html).toContain("If you started this change, your approval counts.");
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

describe("S-126-3 proposal enrollment invite action", () => {
  const INVITE_ID = "inv_" + "d".repeat(32);
  const INVITE_URL = `https://gate.example.com/enroll#token=${"T".repeat(43)}`;

  function invite(overrides: Partial<EnrollmentInvite> = {}): EnrollmentInvite {
    return {
      invite_id: INVITE_ID,
      url: INVITE_URL,
      expires_at: "2026-12-23T12:15:00Z",
      person: { person_id: PERSON_ID, github_login: "alice" },
      ...overrides,
    };
  }

  it("shows Create enrollment invite only for an applied key.enroll proposal with a handler", () => {
    const visible = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: proposal({ status: "applied" }) }}
        session={SESSION}
        onCreateInvite={() => undefined}
      />,
    );
    expect(visible).toContain(`data-testid="${TEST_IDS.proposalInviteCreateButton}"`);
    expect(visible).toContain("Create enrollment invite");
    expect(visible).toContain("shown once");
    expect(visible).toContain("never stored or logged");
    expect(visible).toContain("expires after 15 minutes");
    expect(visible).not.toContain(`data-testid="${TEST_IDS.proposalInvitePanel}"`);

    const cases: Array<{ label: string; item: Proposal; withHandler: boolean }> = [
      { label: "pending key.enroll", item: proposal({ status: "pending" }), withHandler: true },
      { label: "approved key.enroll", item: proposal({ status: "approved" }), withHandler: true },
      {
        label: "expired key.enroll",
        item: proposal({ status: "expired" }),
        withHandler: true,
      },
      {
        label: "superseded key.enroll",
        item: proposal({ status: "superseded" }),
        withHandler: true,
      },
      {
        label: "applied policy.change",
        item: proposal({ status: "applied", action: policyChangeAction() }),
        withHandler: true,
      },
      {
        label: "applied key.revoke",
        item: proposal({ status: "applied", action: keyRevokeAction() }),
        withHandler: true,
      },
      { label: "applied without handler", item: proposal({ status: "applied" }), withHandler: false },
    ];
    for (const tc of cases) {
      const html = renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: tc.item }}
          session={SESSION}
          onCreateInvite={tc.withHandler ? () => undefined : undefined}
        />,
      );
      expect(html, tc.label).not.toContain(TEST_IDS.proposalInviteCreateButton);
      expect(html, tc.label).not.toContain("Create enrollment invite");
    }
  });

  it("shows the returned invite URL once in component-only text with warning and metadata", () => {
    const html = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: proposal({ status: "applied" }) }}
        session={SESSION}
        inviteState={{ kind: "created", invite: invite() }}
        onCreateInvite={() => undefined}
        onDismissInvite={() => undefined}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.proposalInvitePanel}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.proposalInviteUrl}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.proposalInviteDismissButton}"`);
    expect(html.split(INVITE_URL)).toHaveLength(2);
    expect(html).toContain("shown once and is not stored or logged");
    expect(html).toContain("15 minutes after creation");
    expect(html).toContain("cannot be shown again");
    expect(html).toContain("2026-12-23T12:15:00Z");
    expect(html).toContain(INVITE_ID);
    expect(html).toContain("alice");
    expect(html).not.toContain(TEST_IDS.proposalInviteCreateButton);
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).not.toContain("<a ");
    expect(html).not.toContain("href=");

    const hostile = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: proposal({ status: "applied" }) }}
        session={SESSION}
        inviteState={{
          kind: "created",
          invite: invite({
            url: '"><script>alert("invite")</script>',
            person: { person_id: PERSON_ID, github_login: "<img src=x onerror=alert(1)>" },
          }),
        }}
        onCreateInvite={() => undefined}
        onDismissInvite={() => undefined}
      />,
    );
    expect(hostile).not.toContain("<script>alert");
    expect(hostile).not.toContain("<img src=x");
    expect(hostile).toContain("&lt;script&gt;");
    expect(hostile).toContain("&lt;img");
  });

  it("shows busy and error invite states without a URL or create button leak", () => {
    const busy = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: proposal({ status: "applied" }) }}
        session={SESSION}
        inviteState={{ kind: "busy" }}
        onCreateInvite={() => undefined}
      />,
    );
    expect(busy).toContain("Creating invite…");
    expect(busy).toContain('disabled=""');
    expect(busy).not.toContain(TEST_IDS.proposalInvitePanel);

    const failed = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: proposal({ status: "applied" }) }}
        session={SESSION}
        inviteState={{
          kind: "error",
          message: "No invite was created: an invite was already issued or this proposal is not applied.",
        }}
        onCreateInvite={() => undefined}
      />,
    );
    expect(failed).toContain(TEST_IDS.errorBanner);
    expect(failed).toContain("No invite was created");
    expect(failed).not.toContain(TEST_IDS.proposalInvitePanel);
    expect(failed).not.toContain(TEST_IDS.proposalInviteUrl);
    expect(failed).toContain(TEST_IDS.proposalInviteCreateButton);
    expect(failed).not.toContain("disabled=\"\"");
  });

  it("disables Refresh and Sign-out while an invite request is in flight and re-enables both after it settles", () => {
    const locked = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: proposal({ status: "applied" }) }}
        session={SESSION}
        inviteState={{ kind: "busy" }}
        onCreateInvite={() => undefined}
        onRefresh={() => undefined}
        onSignOut={() => undefined}
      />,
    );
    expect(locked).toMatch(/<button[^>]*disabled=""[^>]*>Refresh<\/button>/);
    expect(locked).toMatch(
      /<button[^>]*disabled=""[^>]*>Sign out and sign in with a different key<\/button>/,
    );
    expect(locked).toContain("Creating invite…");
    expect(locked).toContain(
      "Enrollment invite creation is in progress. Refresh, sign out and navigation are locked until it",
    );
    expect(locked).toContain("finishes so the one-time invite URL is not lost.");

    const settledStates = [
      { kind: "idle" as const },
      { kind: "created" as const, invite: invite() },
      { kind: "error" as const, message: "boom" },
    ];
    for (const state of settledStates) {
      const html = renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: proposal({ status: "applied" }) }}
          session={SESSION}
          inviteState={state}
          onCreateInvite={() => undefined}
          onRefresh={() => undefined}
          onSignOut={() => undefined}
        />,
      );
      expect(html, state.kind).not.toMatch(/<button[^>]*disabled=""[^>]*>Refresh<\/button>/);
      expect(html, state.kind).not.toMatch(
        /<button[^>]*disabled=""[^>]*>Sign out and sign in with a different key<\/button>/,
      );
      expect(html, state.kind).not.toContain("Refresh, sign out and navigation are locked");
    }

    const approvalBusy = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: proposal() }}
        session={SESSION}
        busy={true}
        onRefresh={() => undefined}
        onSignOut={() => undefined}
      />,
    );
    expect(approvalBusy).toMatch(/<button[^>]*disabled=""[^>]*>Refresh<\/button>/);
    expect(approvalBusy).toMatch(
      /<button[^>]*disabled=""[^>]*>Sign out and sign in with a different key<\/button>/,
    );

    expect(proposalInviteBusy({ kind: "busy" })).toBe(true);
    expect(proposalInviteBusy({ kind: "idle" })).toBe(false);
    expect(proposalInviteBusy({ kind: "created", invite: invite() })).toBe(false);
    expect(proposalInviteBusy({ kind: "error", message: "boom" })).toBe(false);
  });

  it("drops the one-time invite URL on dismiss, reset, a new attempt and failure", () => {
    const created = proposalInviteReducer({ kind: "idle" }, { type: "created", invite: invite() });
    expect(created).toEqual({ kind: "created", invite: invite() });

    const start = proposalInviteReducer(created, { type: "start" });
    expect(start).toEqual({ kind: "busy" });

    const dismissed = proposalInviteReducer(created, { type: "dismiss" });
    expect(dismissed).toEqual({ kind: "idle" });
    const reset = proposalInviteReducer(created, { type: "reset" });
    expect(reset).toEqual({ kind: "idle" });
    const failed = proposalInviteReducer(created, { type: "failed", message: "boom" });

    for (const state of [start, dismissed, reset, failed]) {
      expect(JSON.stringify(state)).not.toContain("T".repeat(43));
      expect(JSON.stringify(state)).not.toContain(INVITE_URL);
    }
    expect(proposalInviteReducer({ kind: "idle" }, { type: "dismiss" })).toEqual({ kind: "idle" });
    expect(proposalInviteReducer({ kind: "idle" }, { type: "reset" })).toEqual({ kind: "idle" });
  });

  it("classifies invite failures by status without leaking invite material", () => {
    expect(classifyProposalInviteFailure(new FlowError("gone", 401, "unauthenticated"))).toBe(
      "unauthorized",
    );
    expect(classifyProposalInviteFailure(new FlowError("no", 403, "forbidden"))).toBe("refused");
    expect(classifyProposalInviteFailure(new FlowError("missing", 404, "not_found"))).toBe(
      "not-found",
    );
    expect(classifyProposalInviteFailure(new FlowError("stale", 409, "invalid_state"))).toBe(
      "invalid-state",
    );
    expect(classifyProposalInviteFailure(new FlowError("boom", 500, "chain_invalid"))).toBe("error");
    expect(classifyProposalInviteFailure(new Error("network"))).toBe("error");
  });
});
