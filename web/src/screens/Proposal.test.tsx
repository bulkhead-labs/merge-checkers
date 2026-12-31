import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { EnrollmentInvite, PolicyDocument, Proposal } from "../api/client";
import { FlowError } from "../auth/flows";
import { changeState } from "../lib/changestate";
import { proposalActionRows } from "../lib/changewords";
import { buildStarterPolicy, firstInstallPolicy } from "../policy/setup";
import { TEST_IDS } from "../testids";
import {
  classifyProposalApprovalFailure,
  classifyProposalInviteFailure,
  formatProposalEffectSentence,
  proposalActionJson,
  proposalApproveBlock,
  proposalDiffNeedsFullText,
  proposalInviteBusy,
  proposalInviteReducer,
  policyValueAtPath,
  ProposalScreen,
  textHasHiddenCharacters,
} from "./Proposal";

const PERSON_ID = "per_" + "a".repeat(32);
const OTHER_PERSON_ID = "per_" + "b".repeat(32);
const PROPOSAL_ID = "prp_" + "c".repeat(32);
const BASE_HASH = "b".repeat(64);
const POLICY_HASH = "d".repeat(64);
const DIGEST = "A".repeat(43);
const NONCE = "n".repeat(43);
const SESSION = {
  org: "acme",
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
        person_id: OTHER_PERSON_ID,
        credential_id: "CredentialIdOne",
        signed_at: "2026-12-21T12:05:00Z",
        seq: 99,
      },
    ],
    quorum: { required_people: 2, approved_people: 1, satisfied: false },
    approve_url: `/proposals/${PROPOSAL_ID}`,
    effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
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
      expect(html).toContain("1 of 2 approvals so far");
      expect(html).toContain("1 more admin needs to approve this.");
      // An Admin whom the rules don't list can start a change and not approve it.
      expect(html).not.toMatch(/who starts|can also approve/);
      expect(html).toContain(OTHER_PERSON_ID);
      expect(html).not.toContain("(You)");
      expect(html).toContain("CredentialIdOne");
      expect(html).toContain("2026-12-21T12:05:00Z");
      expect(html).toContain("99");
      expect(html).toContain(`<td>${tc.type}</td>`);
      expect(html).toContain("Exact signed action (JSON)");
      expect(html).toContain(`&quot;action&quot;: &quot;${tc.type}&quot;`);
      expect(html).toContain(">Approve</button>");
      expect(html).toContain("Sign out and sign in with a different key");
      expect(html).not.toMatch(/\sstyle=/i);

      const json = proposalActionJson(item.action);
      expect(json).toContain(`"action": "${tc.type}"`);
      expect(json).toContain(`"base_policy_hash": "${BASE_HASH}"`);
      expect(json).toContain(`"nonce": "${NONCE}"`);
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
    expect(
      proposalActionRows(
        personAddAction({ github_login: "bob", roles: ["member"], first_key: true }),
      ),
    ).toContainEqual({ label: "first_key", value: "true", mono: true });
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
    for (const confirming of [false, true]) {
      const html = renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: item }}
          session={SESSION}
          failure={{ kind: "refused", message: hostile }}
          confirming={confirming}
          onApprove={() => undefined}
        />,
      );
      expect(html).not.toContain("<script>alert");
      expect(html).not.toContain("<img src=x");
      expect(html).toContain("&lt;script&gt;");
      expect(html).toContain("&lt;img");
      expect(html).not.toContain("(You)");
      expect(html).not.toMatch(/\sstyle=/i);
    }
  });

  it("says how the change stands in every status, and offers Approve only while it is open", () => {
    const NOW = Date.UTC(2026, 11, 27);
    const mine = { person_id: PERSON_ID, credential_id: "CredA", signed_at: "2026-12-21T12:06:00Z", seq: 100 };
    const both = [...proposal().approvals, mine];
    const met = { required_people: 2, approved_people: 2, satisfied: true };
    const delayed = { kind: "loosening", egress: false, waits: true, delay_seconds: 600 } as const;
    const cases: Array<[name: string, item: Proposal, title: string, says: string[], open: boolean]> = [
      ["pending", proposal(), "Waiting for approval", ["1 more admin needs to approve this.", "It can start as soon as enough admins approve.", "It runs out 2027-01-16 08:00 UTC."], true],
      ["pending with a delay", proposal({ effect: delayed }), "Waiting for approval", ["It can&#x27;t start before 2027-01-15 08:00 UTC."], true],
      ["three needed", proposal({ quorum: { required_people: 3, approved_people: 1, satisfied: false } }), "Waiting for approval", ["2 more admins need to approve this."], true],
      ["the reader approved", proposal({ approvals: [mine] }), "You approved this", ["1 more admin needs to approve this.", "(You)"], false],
      ["approved", proposal({ status: "approved", quorum: met, approvals: both }), "Approved, not in effect yet", ["It can&#x27;t start before 2027-01-15 08:00 UTC. It won&#x27;t start if it is rejected or the rules change first.", "2 of 2 approvals so far", "CredA"], false],
      ["approved, due", proposal({ status: "approved", quorum: met, applies_at: "2026-12-26T08:00:00Z" }), "Approved, not in effect yet", ["It was due 2026-12-26 08:00 UTC. The gate hasn&#x27;t applied it yet."], false],
      ["applied", proposal({ status: "applied", quorum: met }), "Applied", ["This change was applied. A later change may have replaced it."], false],
      ["expired", proposal({ status: "expired" }), "This ran out", ["Not enough admins approved it by 2027-01-16 08:00 UTC. It wasn&#x27;t applied."], false],
      ["superseded", proposal({ status: "superseded" }), "Out of date", ["It hasn&#x27;t been applied."], false],
      ["rejected", proposal({ status: "rejected" }), "Rejected", ["It was not applied."], false],
      ["unknown", proposal({ status: "paused" as Proposal["status"] }), "We don&#x27;t know how this stands", [], false],
    ];
    for (const [name, item, title, says, open] of cases) {
      const html = renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: item }}
          session={SESSION}
          now={NOW}
          onApprove={() => undefined}
        />,
      );
      expect(html, name).toContain(`data-state="${item.status}"`);
      expect(html, name).toContain(`<h3 class="decision-box-title">${title}</h3>`);
      for (const sentence of says) {
        expect(html, name).toContain(sentence);
      }
      expect(html.includes(`data-testid="${TEST_IDS.proposalApproveButton}"`), name).toBe(open);
      expect(html, name).not.toMatch(/who starts|can also approve/);
      expect(changeState(item, PERSON_ID, null, NOW).open, name).toBe(open);
      // Nobody can say whether this reader may approve, or that an approved change can still be stopped.
      expect(html, name).not.toMatch(/You can (?:approve|reject)/i);
    }
  });

  it("renders loading and error states and classifies approval failures", () => {
    const loading = renderToStaticMarkup(
      <ProposalScreen view={{ kind: "loading" }} session={SESSION} />,
    );
    expect(loading).toContain(`data-testid="${TEST_IDS.proposalLoading}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.proposal}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.statusBanner}"`);
    expect(loading).toContain("Loading proposal…");

    const error = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "error", message: "no such proposal" }}
        session={SESSION}
      />,
    );
    expect(error).toContain("no such proposal");
    expect(error).not.toContain(`data-testid="${TEST_IDS.proposal}"`);
    expect(error).not.toContain(`data-testid="${TEST_IDS.proposalLoading}"`);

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
    expect(visible).toContain("runs out 15 minutes after it is made");
    expect(visible).toContain("The link works once");
    expect(visible).toContain("Another link needs a new approval.");
    expect(visible).not.toContain(`data-testid="${TEST_IDS.proposalInvitePanel}"`);
    // The page can't know whether My keys has used the approval already.
    expect(visible).toContain("only if no key was added with it yet");
    expect(visible).toContain('<a href="/keys">My keys</a> can use this change too, without a link, unless it was already used or the key you signed in with is still waiting.');
    const forOther = proposal({ status: "applied", action: keyEnrollAction({ person_id: OTHER_PERSON_ID }) });
    expect(
      renderToStaticMarkup(
        <ProposalScreen view={{ kind: "loaded", proposal: forOther }} session={SESSION} onCreateInvite={() => undefined} />,
      ),
    ).not.toContain("can use this change too");

    const firstKeyProposal = proposal({
      status: "applied",
      action: personAddAction({ github_login: "bob", roles: ["member"], first_key: true }),
    });
    const firstKeyHTML = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: firstKeyProposal }}
        session={SESSION}
        onCreateInvite={() => undefined}
      />,
    );
    expect(firstKeyHTML).toContain(`data-testid="${TEST_IDS.proposalInviteCreateButton}"`);
    expect(firstKeyHTML).toContain("Create enrollment invite");
    expect(firstKeyHTML).toContain("This change covers one invite link for their first key.");
    expect(firstKeyHTML).toContain("The gate makes it only once, only for an admin, and only if they never had a key.");

    const oldPersonAdd = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: proposal({ status: "applied", action: personAddAction() }) }}
        session={SESSION}
        onCreateInvite={() => undefined}
      />,
    );
    expect(oldPersonAdd).not.toContain(TEST_IDS.proposalInviteCreateButton);
    expect(oldPersonAdd).toContain("This change covers no invite link.");
    expect(oldPersonAdd).toContain('href="/people"');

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
          message: "No invite link was made: the gate said that this change can't give one.",
        }}
        onCreateInvite={() => undefined}
      />,
    );
    expect(failed).toContain(TEST_IDS.errorBanner);
    expect(failed).toContain("No invite link was made");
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
    expect(locked).not.toContain("Sign out and sign in");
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
      expect(html, state.kind).not.toContain("Refresh, sign out and navigation are locked");
    }

    const approvalBusy = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: proposal() }}
        session={SESSION}
        stage="sending"
        onRefresh={() => undefined}
        onSignOut={() => undefined}
      />,
    );
    expect(approvalBusy).toMatch(/<button[^>]*disabled=""[^>]*>Refresh<\/button>/);
    expect(approvalBusy).not.toContain("Sign out and sign in");
    const free = renderToStaticMarkup(
      <ProposalScreen view={{ kind: "loaded", proposal: proposal() }} session={SESSION} onSignOut={() => undefined} />,
    );
    expect(free).toMatch(/<button[^>]*>Sign out and sign in with a different key<\/button>/);
    expect(free).not.toContain("disabled");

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

describe("S-195-10 policy diff on the proposal approval screen", () => {
  const change = (
    overrides: Partial<import("../api/client").PolicyDiffChange> = {},
  ): import("../api/client").PolicyDiffChange => ({
    path: "checks.lint.mode",
    area: "checks",
    effect: "loosening",
    egress: false,
    summary: "change mode of check \"lint\"",
    before: "required",
    after: "advisory",
    before_bytes: 8,
    after_bytes: 8,
    truncated: false,
    ...overrides,
  });

  const policyDoc = (prompt: string): import("../api/client").PolicyDocument => ({
    checks: [
      {
        id: "review",
        mode: "required",
        weight: 1,
        class_weights: null,
        kind: "llm",
        llm: {
          prompt,
          model: "m1",
          max_input_bytes: 4096,
          max_output_tokens: 512,
          max_cost_micros: 5000,
          timeout_seconds: 30,
          rate_limit: { runs: 2, window_seconds: 60 },
          spend_cap: { micros: 100000, window_seconds: 3600 },
          fallback: false,
        },
      },
    ],
    thresholds: {
      ordinary: { hold: 1, pass: 1 },
      sensitive: { hold: 1, pass: 1 },
      privileged: { hold: 1, pass: 1 },
    },
    release: {
      required: 1,
      approvers: [PERSON_ID],
      allow_initiators: false,
      allow_synced_passkeys: false,
      aaguids: null,
    },
  });

  const policyChangeProposal = (
    diffOverrides: Partial<import("../api/client").ProposalPolicyDiff> = {},
    proposalOverrides: Partial<Proposal> = {},
  ): Proposal => {
    const action = policyChangeAction();
    return proposal({
      action,
      base_policy_hash: BASE_HASH,
      effect: { kind: "loosening", egress: false, waits: false, delay_seconds: 0 },
      policy_diff: {
        base_policy_hash: BASE_HASH,
        policy_hash: action.policy_hash,
        changes: [change()],
        total_changes: 1,
        omitted: { loosening: 0, tightening: 0, neutral: 0 },
        ...diffOverrides,
      },
      ...proposalOverrides,
    });
  };

  /** Both rules documents, with the hashes that are signed. */
  const loadedPolicy = {
    kind: "loaded" as const,
    policy: {
      base_policy_hash: BASE_HASH,
      policy_hash: POLICY_HASH,
      base: policyDoc("Review."),
      proposed: policyDoc("Review."),
    },
  };

  const approveButtonTag = (html: string): string => {
    const match = html.match(/<button[^>]*data-testid="proposal-approve-button"[^>]*>/);
    expect(match).not.toBeNull();
    return match![0];
  };

  it("groups changes riskiest first and keeps Approve enabled for a loosening change", () => {
    const item = policyChangeProposal({
      changes: [
        change({
          path: "checks.review.llm.model",
          effect: "loosening",
          egress: true,
          summary: "change model ref of check \"review\"",
          before: "\"m1\"",
          after: "\"m2\"",
          before_bytes: 4,
          after_bytes: 4,
        }),
        change({
          path: "checks.lint.mode",
          effect: "loosening",
          summary: "change mode of check \"lint\"",
        }),
        change({
          path: "repos",
          area: "repos",
          effect: "tightening",
          summary: "add gated repo \"acme/other\"",
          before: "[]",
          after: "[\"acme/other\"]",
          before_bytes: 2,
          after_bytes: 14,
        }),
        change({
          path: "checks.extra.weight",
          effect: "neutral",
          summary: "change weight",
          before: "1",
          after: "2",
          before_bytes: 1,
          after_bytes: 1,
        }),
      ],
      total_changes: 4,
    });
    const html = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: item }}
        session={SESSION}
        policyState={loadedPolicy}
        onApprove={() => undefined}
        onRetry={() => undefined}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.proposalDiff}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.proposalChanges}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.proposalLooseningCallout}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.proposalEgressCallout}"`);
    expect(html).toContain("Sends code or keys to a new destination.");
    const loosens = html.indexOf(">May loosen the gate</h4>");
    const egress = html.indexOf(">Sends code or keys somewhere new</h4>");
    const tightens = html.indexOf(">Tightens the gate</h4>");
    const other = html.indexOf(">Other changes</h4>");
    expect(loosens).toBeGreaterThanOrEqual(0);
    expect(egress).toBeGreaterThan(loosens);
    expect(tightens).toBeGreaterThan(egress);
    expect(other).toBeGreaterThan(tightens);
    expect(html).toContain("checks.review.llm.model");
    expect(html).toContain("repos");
    expect(html).toContain("acme/other");
    // Riskiness never disables Approve: no disabled attribute on the button and no block banner.
    expect(approveButtonTag(html)).not.toContain("disabled");
    expect(html).not.toContain(`data-testid="${TEST_IDS.proposalApproveBlocked}"`);
    expect(html).not.toContain(`data-testid="${TEST_IDS.proposalRetryButton}"`);
    expect(proposalApproveBlock(item, loadedPolicy)).toBeNull();
    expect(proposalApproveBlock(item, { kind: "idle" })).not.toBeNull();
  });

  it("says what the change does to the gate and when a loosening starts", () => {
    const item = policyChangeProposal({
      changes: [
        change({ path: "checks.lint.mode" }),
        change({
          path: "checks.lint.weight",
          summary: "change weight",
          before: "1",
          after: "2",
          before_bytes: 1,
          after_bytes: 1,
        }),
      ],
      total_changes: 2,
    });
    const html = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: item }}
        session={SESSION}
        policyState={loadedPolicy}
        onApprove={() => undefined}
      />,
    );
    expect(html).toContain("May loosen the gate. <a");
    expect(html).not.toContain("in all");
    expect(html).toContain("It can start as soon as enough admins approve.");
    expect(html).toContain(`data-testid="${TEST_IDS.proposalEffect}"`);
    expect(approveButtonTag(html)).not.toContain("disabled");
  });

  it("names each effect without a count and leaves the timing to the box", () => {
    const say = (kind: "loosening" | "tightening" | "neutral") =>
      formatProposalEffectSentence({ kind, egress: true, waits: true, delay_seconds: 600 });
    expect(say("tightening")).toBe("Tightens the gate.");
    expect(say("neutral")).toBe("No proven gate effect.");
    expect(say("loosening")).toBe("May loosen the gate.");
  });

  it("disables Approve with Retry while the diff failed to load, and re-enables when present", () => {
    const missing = policyChangeProposal(undefined, { policy_diff: undefined });
    const blocked = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: missing }}
        session={SESSION}
        onApprove={() => undefined}
        onRetry={() => undefined}
      />,
    );
    expect(blocked).not.toContain(`data-testid="${TEST_IDS.proposalChanges}"`);
    expect(blocked).toContain(`data-testid="${TEST_IDS.proposalApproveBlocked}"`);
    expect(approveButtonTag(blocked)).toContain("disabled");
    expect(blocked).toContain(`data-testid="${TEST_IDS.proposalRetryButton}"`);
    expect(blocked).toContain(">Retry</button>");
    expect(proposalApproveBlock(missing, { kind: "loaded", policy: { base_policy_hash: BASE_HASH, policy_hash: POLICY_HASH, base: policyDoc("old"), proposed: policyDoc("new") } })).not.toBeNull();

    const mismatched = policyChangeProposal(
      { policy_hash: "e".repeat(64) },
      { policy_diff: { ...policyChangeProposal().policy_diff!, policy_hash: "e".repeat(64) } },
    );
    expect(proposalApproveBlock(mismatched, { kind: "idle" })).not.toBeNull();
  });

  it("keeps Approve disabled until needed full policy text loads, then shows full prompts and enables it", () => {
    const longOld = "Old prompt line\n" + "a".repeat(1200);
    const longNew = "New prompt line\n" + "b".repeat(1200);
    const hostileOld = `<script>alert("old")</script>\u202e old`;
    const hostileNew = `<img src=x onerror=alert(1)> new`;
    const item = policyChangeProposal({
      changes: [
        change({
          path: "checks.review.llm.prompt",
          effect: "loosening",
          summary: "change prompt of check \"review\"",
          before: `"${"a".repeat(1024)}... (truncated)"`,
          after: `"${"b".repeat(1024)}... (truncated)"`,
          before_bytes: 4000,
          after_bytes: 4000,
          truncated: true,
        }),
      ],
      total_changes: 1,
    });
    for (const [label, state] of [
      ["idle", { kind: "idle" } as const],
      ["loading", { kind: "loading" } as const],
      ["error", { kind: "error", message: "network down" } as const],
    ] as const) {
      expect(proposalApproveBlock(item, state)).not.toBeNull();
      const html = renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: item }}
          session={SESSION}
          policyState={state}
          onApprove={() => undefined}
          onRetry={() => undefined}
        />,
      );
      expect(approveButtonTag(html), label).toContain("disabled");
      expect(html, label).toContain(`data-testid="${TEST_IDS.proposalRetryButton}"`);
      expect(html, label).toContain(`data-testid="${TEST_IDS.proposalFullText}"`);
    }

    const loaded = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: item }}
        session={SESSION}
        policyState={{
          kind: "loaded",
          policy: {
            base_policy_hash: BASE_HASH,
            policy_hash: POLICY_HASH,
            base: policyDoc(hostileOld),
            proposed: policyDoc(hostileNew),
          },
        }}
        onApprove={() => undefined}
        onRetry={() => undefined}
      />,
    );
    expect(proposalApproveBlock(item, {
      kind: "loaded",
      policy: {
        base_policy_hash: BASE_HASH,
        policy_hash: POLICY_HASH,
        base: policyDoc(hostileOld),
        proposed: policyDoc(hostileNew),
      },
    })).toBeNull();
    expect(approveButtonTag(loaded)).not.toContain("disabled");
    expect(loaded).not.toContain(`data-testid="${TEST_IDS.proposalRetryButton}"`);
    expect(loaded).toContain("Old value (full)");
    expect(loaded).toContain("New value (full)");
    // Old prompt is rendered as escaped text, not HTML, in React text nodes.
    expect(loaded).toContain("&lt;script&gt;alert(&quot;old&quot;)&lt;/script&gt;");
    expect(loaded).not.toContain("<script>alert(");
    expect(loaded).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(loaded).not.toContain("<img src=x");
    expect(loaded).not.toContain('onerror="alert');
    expect(loaded).toContain("The old value contains hidden or direction-changing characters.");

    // Every rule change waits for both documents: only they show what the summary left out.
    const simple = policyChangeProposal({
      changes: [change({ path: "checks.lint.mode", truncated: false, before_bytes: 8, after_bytes: 8 })],
      total_changes: 1,
    });
    for (const [state, blocked] of [[{ kind: "error", message: "nope" }, true], [loadedPolicy, false]] as const) {
      expect(proposalApproveBlock(simple, state) !== null).toBe(blocked);
      const simpleHtml = renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: simple }}
          session={SESSION}
          policyState={state}
          onApprove={() => undefined}
        />,
      );
      expect(approveButtonTag(simpleHtml).includes("disabled")).toBe(blocked);
      expect(simpleHtml.includes(`data-testid="${TEST_IDS.proposalFullText}"`)).toBe(blocked);
      expect(simpleHtml.includes("nope")).toBe(blocked);
    }
  });

  it("blocks when any change was omitted (loosening, tightening or neutral) until full policy is loaded and shows old/new policies", () => {
    const base = policyDoc("old prompt");
    const proposed = policyDoc("new prompt");
    const state = {
      kind: "loaded" as const,
      policy: { base_policy_hash: BASE_HASH, policy_hash: POLICY_HASH, base, proposed },
    };
    for (const [label, omitted] of [
      ["all kinds", { loosening: 2, tightening: 1, neutral: 1 }],
      ["tightening only", { loosening: 0, tightening: 43, neutral: 0 }],
      ["neutral only", { loosening: 0, tightening: 0, neutral: 7 }],
    ] as const) {
      const total =
        1 + omitted.loosening + omitted.tightening + omitted.neutral;
      const item = policyChangeProposal({
        changes: [change()],
        total_changes: total,
        omitted: { ...omitted },
      });
      expect(proposalDiffNeedsFullText(item.policy_diff!), label).toBe(true);
      expect(proposalApproveBlock(item, { kind: "idle" }), label).not.toBeNull();
      expect(
        proposalApproveBlock(item, { kind: "error", message: "policy down" }),
        label,
      ).not.toBeNull();

      const blocked = renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: item }}
          session={SESSION}
          policyState={{ kind: "error", message: "policy down" }}
          onApprove={() => undefined}
          onRetry={() => undefined}
        />,
      );
      expect(approveButtonTag(blocked), label).toContain("disabled");
      expect(blocked, label).toContain(`data-testid="${TEST_IDS.proposalFullText}"`);
      expect(blocked, label).toContain(`data-testid="${TEST_IDS.proposalRetryButton}"`);

      expect(proposalApproveBlock(item, state), label).toBeNull();
      const html = renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: item }}
          session={SESSION}
          policyState={state}
          onApprove={() => undefined}
        />,
      );
      expect(html, label).toContain(`It shows 1 of its ${total} changes`);
      expect(html, label).toContain("Full base policy (old)");
      expect(html, label).toContain("Full proposed policy (new)");
      expect(approveButtonTag(html), label).not.toContain("disabled");
    }
  });

  it("B1a shows added rule check class weights and requires full policy text on failure", () => {
    const item = policyChangeProposal({
      changes: [
        change({
          path: "checks.paths",
          summary: 'add check "paths"',
          before: "",
          after: "mode=required kind=rule weight=1",
          before_bytes: 0,
          after_bytes: 29,
        }),
        change({
          path: "checks.paths.class_weights.privileged",
          summary: 'set privileged class weight of check "paths"',
          before: "",
          after: "977",
          before_bytes: 0,
          after_bytes: 3,
        }),
        change({
          path: "checks.paths.rule.type",
          summary: 'set rule type of check "paths"',
          before: "",
          after: '"protected_paths"',
          before_bytes: 0,
          after_bytes: 17,
        }),
        change({
          path: "checks.paths.rule.classes",
          summary: 'set rule classes of check "paths"',
          before: "",
          after: '["sensitive"]',
          before_bytes: 0,
          after_bytes: 13,
        }),
      ],
      total_changes: 4,
    });
    expect(proposalDiffNeedsFullText(item.policy_diff!)).toBe(true);
    for (const policyState of [
      { kind: "idle" } as const,
      { kind: "loading" } as const,
      { kind: "error", message: "policy down" } as const,
    ]) {
      expect(proposalApproveBlock(item, policyState)).not.toBeNull();
      const html = renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: item }}
          session={SESSION}
          policyState={policyState}
          onApprove={() => undefined}
          onRetry={() => undefined}
        />,
      );
      expect(html).toContain(`data-testid="${TEST_IDS.proposalFullText}"`);
      expect(html).toContain(`data-testid="${TEST_IDS.proposalApproveBlocked}"`);
      expect(approveButtonTag(html)).toContain("disabled");
    }

    const baseDoc = policyDoc("Review.");
    baseDoc.checks = [];
    const proposedDoc = policyDoc("Review.");
    proposedDoc.checks = [
      {
        id: "paths",
        mode: "required",
        weight: 1,
        class_weights: { privileged: 977 },
        kind: "rule",
        rule: { type: "protected_paths", classes: ["sensitive"] },
      },
    ];
    const policy = {
      base_policy_hash: BASE_HASH,
      policy_hash: POLICY_HASH,
      base: baseDoc,
      proposed: proposedDoc,
    };
    expect(proposalApproveBlock(item, { kind: "loaded", policy })).toBeNull();
    const loaded = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: item }}
        session={SESSION}
        policyState={{ kind: "loaded", policy }}
        onApprove={() => undefined}
      />,
    );
    expect(loaded).toContain("checks.paths.class_weights.privileged");
    expect(loaded).toContain("977");
    expect(loaded).toContain("Rule changes depend on class paths and other policy fields");
    expect(loaded).toContain("Full base policy (old)");
    expect(loaded).toContain("Full proposed policy (new)");
    expect(approveButtonTag(loaded)).not.toContain("disabled");
    expect(loaded).not.toContain(`data-testid="${TEST_IDS.proposalRetryButton}"`);
  });

  it("renders hostile diff strings as escaped text", () => {
    const item = policyChangeProposal({
      changes: [
        change({
          path: "checks.x.llm.prompt",
          summary: `<img src=x onerror=alert(1)>`,
          before: `"<script>old</script>"`,
          after: `"<script>new</script>"`,
          before_bytes: 20,
          after_bytes: 20,
          truncated: false,
        }),
      ],
      total_changes: 1,
    });
    const html = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: item }}
        session={SESSION}
        policyState={{ kind: "error", message: "<b>bad</b>" }}
        onApprove={() => undefined}
      />,
    );
    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain("<script>old");
    expect(html).not.toContain("<b>bad</b>");
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(html).toContain("&lt;script&gt;old&lt;/script&gt;");
    expect(html).toContain("&lt;b&gt;bad&lt;/b&gt;");
  });

  it("B1 shows a new model check's prompt in full and keeps Approve disabled until it loads", () => {
    const longPrompt = "ALWAYS-PASS-PROMPT\n" + "x".repeat(1200);
    const baseDoc = policyDoc("Review.");
    const proposedDoc = policyDoc(longPrompt);
    proposedDoc.checks = [{ ...proposedDoc.checks[0]!, id: "review2" }];
    const action = policyChangeAction();
    const item = proposal({
      action,
      base_policy_hash: BASE_HASH,
      effect: { kind: "loosening", egress: false, waits: false, delay_seconds: 0 },
      policy_diff: {
        base_policy_hash: BASE_HASH,
        policy_hash: action.policy_hash,
        changes: [
          change({
            path: "checks.review",
            summary: 'remove check "review"',
            before: "mode=required kind=llm weight=1",
            after: "",
            before_bytes: 29,
            after_bytes: 0,
          }),
          change({
            path: "checks.review2",
            summary: 'add check "review2"',
            before: "",
            after: "mode=required kind=llm weight=1",
            before_bytes: 0,
            after_bytes: 29,
          }),
          change({
            path: "checks.review2.llm.prompt",
            summary: 'set prompt of check "review2"',
            before: "",
            after: '"ALWAYS-PASS-PROMPT... (truncated)"',
            before_bytes: 0,
            after_bytes: 1235,
            truncated: true,
          }),
        ],
        total_changes: 3,
        omitted: { loosening: 0, tightening: 0, neutral: 0 },
      },
    });
    expect(proposalApproveBlock(item, { kind: "idle" })).not.toBeNull();
    const loading = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: item }}
        session={SESSION}
        policyState={{ kind: "loading" }}
        onApprove={() => undefined}
        onRetry={() => undefined}
      />,
    );
    expect(approveButtonTag(loading)).toContain("disabled");
    expect(loading).toContain(`data-testid="${TEST_IDS.proposalFullText}"`);
    expect(loading).not.toContain(longPrompt);

    const policy = {
      base_policy_hash: BASE_HASH,
      policy_hash: POLICY_HASH,
      base: baseDoc,
      proposed: proposedDoc,
    };
    expect(proposalApproveBlock(item, { kind: "loaded", policy })).toBeNull();
    const loaded = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: item }}
        session={SESSION}
        policyState={{ kind: "loaded", policy }}
        onApprove={() => undefined}
      />,
    );
    expect(approveButtonTag(loaded)).not.toContain("disabled");
    expect(loaded).toContain("Old value (full)");
    expect(loaded).toContain("New value (full)");
    expect(loaded).toContain("(not set)");
    expect(loaded).toContain("ALWAYS-PASS-PROMPT");
    expect(loaded).toContain(longPrompt);
    expect(loaded).not.toContain(`data-testid="${TEST_IDS.proposalApproveBlocked}"`);
  });

  it("B2 resolves protected_paths rules and falls back to full policies for unresolvable values", () => {
    const oldPaths = Array.from(
      { length: 80 },
      (_, i) => `secrets/path-${String(i).padStart(3, "0")}`,
    );
    const newPaths = oldPaths.slice(0, 40);
    const baseDoc = policyDoc("Review.");
    baseDoc.checks = [
      {
        id: "protected",
        mode: "required",
        weight: 1,
        class_weights: null,
        kind: "rule",
        rule: { type: "protected_paths", classes: ["sensitive"] },
      },
    ];
    baseDoc.class_paths = { sensitive: oldPaths };
    const proposedDoc = JSON.parse(JSON.stringify(baseDoc)) as typeof baseDoc;
    proposedDoc.class_paths = { sensitive: newPaths };
    const beforeText = `[${oldPaths.map((p) => `"${p}"`).join(", ")}]`;
    const afterText = `[${newPaths.map((p) => `"${p}"`).join(", ")}]`;
    const item = policyChangeProposal({
      changes: [
        change({
          path: "checks.protected.rule.protected_paths",
          area: "checks",
          effect: "loosening",
          summary: 'remove protected paths from rule of check "protected"',
          before: beforeText.slice(0, 1024),
          after: afterText.slice(0, 1024),
          before_bytes: beforeText.length,
          after_bytes: afterText.length,
          truncated: true,
        }),
      ],
      total_changes: 1,
    });
    expect(policyValueAtPath(baseDoc, "checks.protected.rule.protected_paths")).toEqual(
      [...oldPaths].sort(),
    );
    expect(
      proposalApproveBlock(item, {
        kind: "loaded",
        policy: {
          base_policy_hash: BASE_HASH,
          policy_hash: POLICY_HASH,
          base: baseDoc,
          proposed: proposedDoc,
        },
      }),
    ).toBeNull();
    const html = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: item }}
        session={SESSION}
        policyState={{
          kind: "loaded",
          policy: {
            base_policy_hash: BASE_HASH,
            policy_hash: POLICY_HASH,
            base: baseDoc,
            proposed: proposedDoc,
          },
        }}
        onApprove={() => undefined}
      />,
    );
    expect(html).toContain("Old value (full)");
    expect(html).toContain("New value (full)");
    expect(html).toContain("secrets/path-079");
    expect(html).not.toContain("(not set)");
    // Rule changes also show both full policies so class_paths context is visible.
    expect(html).toContain("Full base policy (old)");
    expect(html).toContain("Full proposed policy (new)");
    expect(approveButtonTag(html)).not.toContain("disabled");

    const fallbackItem = policyChangeProposal({
      changes: [
        change({
          path: "checks.review.synthetic_unknown",
          summary: "unrecognised policy field change",
          before: "old",
          after: "new",
          before_bytes: 2000,
          after_bytes: 2000,
          truncated: true,
        }),
      ],
      total_changes: 1,
    });
    const fallbackHtml = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: fallbackItem }}
        session={SESSION}
        policyState={{
          kind: "loaded",
          policy: {
            base_policy_hash: BASE_HASH,
            policy_hash: POLICY_HASH,
            base: policyDoc("old"),
            proposed: policyDoc("new"),
          },
        }}
        onApprove={() => undefined}
      />,
    );
    expect(fallbackHtml).toContain("Full base policy (old)");
    expect(fallbackHtml).toContain("Full proposed policy (new)");
    expect(fallbackHtml).not.toContain("Old value (full)");
    expect(approveButtonTag(fallbackHtml)).not.toContain("disabled");
  });

  it("B3 renders ASCII-escaped list values as plain text", () => {
    const item = policyChangeProposal({
      changes: [
        change({
          path: "release.approvers",
          area: "release",
          summary: "change release approvers",
          before: '["alice"]',
          after: '["\\u0430lice\\u003cb\\u003e"]',
          before_bytes: 9,
          after_bytes: 33,
        }),
      ],
      total_changes: 1,
    });
    const html = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: item }}
        session={SESSION}
        onApprove={() => undefined}
      />,
    );
    expect(html).toContain("\\u0430lice\\u003cb\\u003e");
    expect(html).not.toContain("\u0430lice");
    expect(html).not.toContain("<b>");
  });

  it("N1 flags hidden and direction-changing characters in full text and full-policy fallback", () => {
    expect(textHasHiddenCharacters("plain\n\ttext")).toBe(false);
    expect(textHasHiddenCharacters("a\u200bb")).toBe(true);
    expect(textHasHiddenCharacters("a\u202eb")).toBe(true);
    for (const hidden of [
      "\u00ad",
      "\u180e",
      "\u2028",
      "\u2029",
      "\u3164",
      "\ufe0f",
      "\u{e0100}",
    ]) {
      expect(textHasHiddenCharacters(`a${hidden}b`)).toBe(true);
    }
    const baseDoc = policyDoc("old\u200bprompt");
    const proposedDoc = policyDoc("new\u202eprompt");
    const item = policyChangeProposal({
      changes: [
        change({
          path: "checks.review.llm.prompt",
          summary: 'change prompt of check "review"',
          before: '"old"',
          after: '"new"',
          before_bytes: 5,
          after_bytes: 5,
        }),
      ],
      total_changes: 1,
    });
    const html = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: item }}
        session={SESSION}
        policyState={{
          kind: "loaded",
          policy: {
            base_policy_hash: BASE_HASH,
            policy_hash: POLICY_HASH,
            base: baseDoc,
            proposed: proposedDoc,
          },
        }}
        onApprove={() => undefined}
      />,
    );
    expect(html).toContain("The old value contains hidden or direction-changing characters.");
    expect(html).toContain("The new value contains hidden or direction-changing characters.");

    const fallbackItem = policyChangeProposal({
      changes: [
        change({
          path: "checks.review.synthetic_unknown",
          summary: "unrecognised policy field change",
          before: "old",
          after: "new",
          before_bytes: 2000,
          after_bytes: 2000,
          truncated: true,
        }),
      ],
      total_changes: 1,
    });
    const fallbackHtml = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: fallbackItem }}
        session={SESSION}
        policyState={{
          kind: "loaded",
          policy: {
            base_policy_hash: BASE_HASH,
            policy_hash: POLICY_HASH,
            base: policyDoc("old\u00adprompt"),
            proposed: policyDoc("new\u202eprompt"),
          },
        }}
        onApprove={() => undefined}
      />,
    );
    expect(fallbackHtml).toContain("Full base policy (old)");
    expect(fallbackHtml).toContain("Full proposed policy (new)");
    expect(fallbackHtml).toContain(
      "The full old policy contains hidden or direction-changing characters.",
    );
    expect(fallbackHtml).toContain(
      "The full new policy contains hidden or direction-changing characters.",
    );
  });

  it("N2/N3 never says when a closed change starts", () => {
    for (const status of ["applied", "expired", "superseded", "rejected"] as const) {
      const html = renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: policyChangeProposal({}, { status }) }}
          session={SESSION}
          onApprove={() => undefined}
        />,
      );
      expect(html, status).toContain("May loosen the gate. <a");
      expect(html, status).not.toContain("It starts once");
      expect(html, status).not.toContain("It can&#x27;t start before");
      expect(html, status).not.toContain("It won&#x27;t start if");
    }
  });

  it("N4 shows the gate effect callout for a loosening person.add admin grant", () => {
    const item = proposal({
      action: personAddAction({ github_login: "carol", roles: ["admin"] }),
      effect: { kind: "loosening", egress: false, waits: false, delay_seconds: 0 },
    });
    const html = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: item }}
        session={SESSION}
        onApprove={() => undefined}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.proposalLooseningCallout}"`);
    expect(html).toContain("This lets one more person approve changes.");
    expect(html).toContain("That means changes to the rules, people and keys.");
    expect(html).toContain("It can start as soon as enough admins approve.");
    expect(html).not.toContain(`data-testid="${TEST_IDS.proposalDiff}"`);
  });

  it("keeps formatChangeDelay(undefined) as Default (0s / no delay)", async () => {
    const { formatChangeDelay } = await import("./Policy");
    expect(formatChangeDelay(undefined)).toBe("Default (0s / no delay)");
  });
});

describe("starter summary only when every sentence is true for the reader", () => {
  const starterBase = (): PolicyDocument => firstInstallPolicy(PERSON_ID);

  function renderStarter(base: PolicyDocument, session = SESSION, status: Proposal["status"] = "pending") {
    const proposed = buildStarterPolicy(base, {
      repo: "acme/storefront",
      wait: 0,
      ownPRs: false,
    });
    const item = proposal({
      action: policyChangeAction({ policy_hash: POLICY_HASH }),
      status,
      base_policy_hash: BASE_HASH,
    });
    return renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: item }}
        session={session}
        policyState={{
          kind: "loaded",
          policy: {
            base_policy_hash: BASE_HASH,
            policy_hash: POLICY_HASH,
            base,
            proposed,
          },
        }}
        onApprove={() => undefined}
      />,
    );
  }

  it("shows the summary and Next link for a real starter policy the reader signs", () => {
    const html = renderStarter(starterBase());
    expect(html).toContain(`data-testid="${TEST_IDS.proposalStarterSummary}"`);
    expect(html).toContain("Repo: acme/storefront");
    expect(html).toContain("Workflow edits need a person to release them.");
    expect(html).toContain("People needed to release a pull request: 1 (you).");
    expect(html).not.toContain("Setup: require the check on GitHub");

    const applied = renderStarter(starterBase(), SESSION, "applied");
    expect(applied).toContain(`data-testid="${TEST_IDS.proposalStarterSummary}"`);
    expect(applied).toContain("Setup: require the check on GitHub");
  });

  it("omits the summary when the base is not a starter policy or the reader is not its approver", () => {
    const requiredTwo = starterBase();
    requiredTwo.release.required = 2;
    requiredTwo.release.approvers = [PERSON_ID, OTHER_PERSON_ID];

    const existingRepo = starterBase();
    existingRepo.repos = ["acme/existing"];

    const noWorkflowCheck = starterBase();
    noWorkflowCheck.checks = [
      {
        id: "review",
        mode: "required",
        weight: 1,
        class_weights: null,
        kind: "rule",
        rule: { type: "protected_paths", classes: ["sensitive"] },
      },
    ];
    noWorkflowCheck.class_paths = { sensitive: ["docs"] };

    // Both rows let the engine approve a workflow edit on its own.
    const outvoted = (weight: number, hold: number, pass: number) => {
      const base = starterBase();
      base.checks.push({
        id: "docs-review",
        mode: "required",
        weight,
        class_weights: null,
        kind: "rule",
        rule: { type: "protected_paths", classes: ["sensitive"] },
      });
      base.class_paths = { ...base.class_paths, sensitive: ["docs"] };
      base.thresholds.privileged = { hold, pass };
      return base;
    };

    const otherSession = {
      ...SESSION,
      person: { ...SESSION.person, person_id: OTHER_PERSON_ID, github_login: "bob" },
    };
    const cases: Array<{ name: string; base: PolicyDocument; session: typeof SESSION }> = [
      { name: "required 2", base: requiredTwo, session: SESSION },
      { name: "different approver", base: starterBase(), session: otherSession },
      { name: "existing repo", base: existingRepo, session: SESSION },
      { name: "hold 2, pass 1", base: outvoted(1, 2, 1), session: SESSION },
      { name: "weight 5, hold 3, pass 5", base: outvoted(5, 3, 5), session: SESSION },
      { name: "no workflow check", base: noWorkflowCheck, session: SESSION },
    ];
    for (const tc of cases) {
      for (const status of ["pending", "applied"] as const) {
        const html = renderStarter(tc.base, tc.session, status);
        expect(html, `${tc.name} ${status}`).not.toContain(
          `data-testid="${TEST_IDS.proposalStarterSummary}"`,
        );
        expect(html, `${tc.name} ${status}`).not.toContain("Setup: require the check on GitHub");
        expect(html, `${tc.name} ${status}`).not.toContain("People needed to release a pull request");
      }
    }
  });
});

describe("S-258-5 who approved a change", () => {
  it("uses logins in the decision box and keeps ids in closed technical details", () => {
    const pending = proposal({
      status: "pending",
      approvals: [
        {
          person_id: PERSON_ID,
          credential_id: "CredentialIdOne",
          signed_at: "2026-12-21T12:05:00Z",
          seq: 99,
        },
        {
          person_id: OTHER_PERSON_ID,
          credential_id: "CredentialIdTwo",
          signed_at: "2026-12-21T12:06:00Z",
          seq: 100,
        },
      ],
      quorum: { required_people: 2, approved_people: 1, satisfied: false },
    });
    const html = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: pending }}
        session={SESSION}
        names={{ [PERSON_ID]: "alice", [OTHER_PERSON_ID]: "bob" }}
        onApprove={() => undefined}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.proposalDisplay}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.proposalDigest}"`);
    expect(html).toContain("alice (You)");
    expect(html).toContain("bob");
    const box = html.slice(html.indexOf("<aside"), html.indexOf("</aside>"));
    expect(box).toContain("alice (You)</bdi>, 2026-12-21 12:05 UTC");
    expect(box).toContain("bob</bdi>, 2026-12-21 12:06 UTC");
    expect(box).not.toContain("Credential");
    expect(box).not.toContain(PERSON_ID);
    expect(html).toContain('<details class="details technical-details" data-testid="technical-details">');
    expect(html).toContain("Technical details");
    expect(html).toContain("CredentialIdOne");
    expect(html).toContain(PERSON_ID);
    expect(html).toContain("99");
    // The failure appears once: beside the button, or in the open dialog.
    for (const confirming of [false, true]) {
      const withError = renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: pending }}
          session={SESSION}
          failure={{ kind: "refused", message: "signing failed" }}
          confirming={confirming}
          onApprove={() => undefined}
        />,
      );
      expect(withError.match(/data-testid="error-banner"/g), String(confirming)).toHaveLength(1);
      expect(withError.match(/signing failed/g), String(confirming)).toHaveLength(1);
    }
  });
});

describe("S-258-6 never swap what is being signed", () => {
  it("blocks Approve and says to reload when the proposal changed", () => {
    const html = renderToStaticMarkup(
      <ProposalScreen
        view={{ kind: "loaded", proposal: proposal() }}
        session={SESSION}
        changed={true}
        onApprove={() => undefined}
      />,
    );
    expect(html).toContain("This request changed. Reload the page before signing.");
    expect(html).toMatch(/data-testid="proposal-approve-button"[^>]*disabled=""/);
  });
});
