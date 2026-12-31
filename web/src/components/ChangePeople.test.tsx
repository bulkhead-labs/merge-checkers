import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { CredentialSummary, PersonEntry, PolicyDocument, PolicyReleaseRule, Proposal, ProposalPolicy, Session } from "../api/client";
import { TEST_IDS } from "../testids";
import type { KeyContext } from "../lib/useRevokeFacts";
import { ProposalScreen } from "../screens/Proposal";
import { changedPeople } from "./ChangePeople";

const ALICE = "per_" + "a".repeat(32);
const BOB = "per_" + "b".repeat(32);
const GONE = "per_" + "9".repeat(32);
const NOW = Date.UTC(2026, 11, 27, 12);
const NAMES = { [ALICE]: "alice", [BOB]: "bob" };
const SESSION: Session = {
  org: "acme",
  person: { person_id: ALICE, github_login: "alice", github_id: 1, roles: ["admin"] },
  expires_at: "2030-01-01T00:00:00Z",
};
const RELEASE: PolicyReleaseRule = {
  required: 1,
  approvers: [ALICE],
  allow_initiators: false,
  allow_synced_passkeys: false,
  aaguids: null,
};

function key(id: string, person_id: string, overrides: Partial<CredentialSummary> = {}): CredentialSummary {
  return {
    credential_id: id,
    person: { person_id, github_login: "bob" },
    algorithm: "ES256",
    aaguid: "0".repeat(32),
    backup_eligible: false,
    sign_count: 0,
    enrolled_at: "2026-12-20T12:00:00Z",
    usable_after: "2026-12-20T12:00:00Z",
    status: "active",
    revoked_at: null,
    ...overrides,
  };
}

function render(
  action: Record<string, unknown>,
  { keyContext = { kind: "idle" } as KeyContext, extra = {}, names = NAMES } = {},
): string {
  const proposal = {
    action: { org: "acme", base_policy_hash: "b", applies_at: 1, nonce: "n", expires: 2, ...action },
    status: "pending",
    approvals: [],
    quorum: { required_people: 1, approved_people: 0, satisfied: false },
    effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
    created_at: "2026-12-27T11:00:00Z",
    applies_at: "2026-12-27T11:00:00Z",
    expires_at: "2026-12-28T11:00:00Z",
    ...extra,
  } as unknown as Proposal;
  // The whole page, because the words come from it: what is shown must be shown together.
  return renderToStaticMarkup(
    <ProposalScreen
      view={{ kind: "loaded", proposal }}
      names={names}
      keyContext={keyContext}
      session={SESSION}
      now={NOW}
    />,
  );
}

const UNSIGNED = "not part of what you sign";

describe("S-201-8 who a change is about", () => {
  it("names the person in plain words and says which names are unsigned", () => {
    const add = render({ action: "person.add", github_login: "carol", roles: ["admin"] });
    expect(add).toContain("Add carol as an admin");
    expect(add).not.toContain(UNSIGNED);
    const enroll = render({ action: "key.enroll", person_id: BOB });
    expect(enroll).toContain("Let bob add a key");
    expect(enroll).toContain("This gives one new key, with an invite link");
    expect(enroll).toContain(UNSIGNED);
    expect(enroll).toContain(`>${BOB}<`);
    expect(render({ action: "key.enroll", person_id: ALICE })).toContain("Add a key to your account");
    expect(render({ action: "key.enroll", person_id: GONE })).toContain("Let Unknown person (per_9999…) add a key");
  });

  it("lists the logins behind changed release and admin ids only", () => {
    const html = render(
      { action: "policy.change" },
      {
        extra: {
          policy_diff: {
            changes: [
              { path: "release.approvers", before: `["${ALICE}"]`, after: `["${ALICE}","${BOB}"]` },
              { path: "repos", before: GONE, after: "" },
            ],
            total_changes: 2,
            omitted: { loosening: 0, tightening: 0, neutral: 0 },
          },
        },
      },
    );
    expect(html).toContain(TEST_IDS.proposalPeopleNames);
    expect(html).toContain(`<strong>bob</strong>, added to the release list <span class="mono break-all">${BOB}</span>`);
    expect(html).toContain("<strong>alice (You)</strong>, stays on the release list");
    const people = html.slice(html.indexOf(TEST_IDS.proposalPeopleNames), html.indexOf(UNSIGNED));
    expect(people.match(/<li>/g)).toHaveLength(2);
    expect(people).not.toContain(GONE);
    expect(html).toContain(UNSIGNED);
    const none = render({ action: "policy.change" });
    expect(none).not.toContain(TEST_IDS.proposalPeopleNames);
    expect(none).not.toContain(UNSIGNED);
  });

  it("marks each person added, removed or unchanged on every changed list", () => {
    const change = (path: string, before: string, after: string, truncated = false) => ({
      path,
      before,
      after,
      truncated,
    });
    const proposal = (...changes: object[]) =>
      ({ action: { action: "policy.change" }, policy_diff: { changes } }) as unknown as Proposal;
    const both = proposal(
      change("release.approvers", `["${ALICE}","${BOB}"]`, `["${ALICE}"]`),
      change("governance.admins", `["${ALICE}"]`, `["${ALICE}","${BOB}"]`),
    );
    expect(changedPeople(both, null)).toEqual([
      { id: ALICE, marks: ["stays on the release list", "stays on the admin list"] },
      { id: BOB, marks: ["removed from the release list", "added to the admin list"] },
    ]);
    // A shortened list can't say who is missing from it; the full policies can.
    const cut = proposal(change("release.approvers", `["${ALICE}","per_bb`, `["${ALICE}"]`, true));
    expect(changedPeople(cut, null)).toEqual([{ id: ALICE, marks: [] }]);
    const lists = (approvers: string[]) => ({ release: { approvers } });
    const full = { base: lists([ALICE, BOB]), proposed: lists([ALICE]) } as unknown as ProposalPolicy;
    expect(changedPeople(cut, full)).toEqual([
      { id: ALICE, marks: ["stays on the release list"] },
      { id: BOB, marks: ["removed from the release list"] },
    ]);
  });

  it("shows hostile names as text", () => {
    const html = render(
      { action: "key.enroll", person_id: BOB },
      { names: { [BOB]: "<b onclick=x>bob</b>" } },
    );
    expect(html).not.toContain("<b ");
    expect(html).toContain("&lt;b onclick");
  });
});

describe("S-276-3 last key on the approval page", () => {
  const revoke = (id: string, keyContext: KeyContext, extra = {}) =>
    render({ action: "key.revoke", credential_id: id }, { keyContext, extra });
  const loaded = (keys: CredentialSummary[], release: PolicyReleaseRule | null = RELEASE): KeyContext => ({
    kind: "loaded",
    facts: {
      keys,
      people: [
        { person_id: ALICE, github_login: "alice", roles: ["admin"] },
        { person_id: BOB, github_login: "bob", roles: ["member"] },
      ] as unknown as PersonEntry[],
      policy: release && ({ release, governance: { admin_quorum: 1 } } as unknown as PolicyDocument),
    },
  });

  it("names the owner and warns only about a last usable key", () => {
    const last = revoke("K1", loaded([key("K1", BOB), key("K2", BOB, { backup_eligible: true }), key("A", ALICE)]));
    expect(last).toContain("Remove a key of bob");
    expect(last).toContain("Hardware or device key, added 2026-12-20 12:00 UTC. It stops working for good.");
    expect(last).toContain(TEST_IDS.proposalLastKeyWarning);
    expect(last).toContain("This is bob&#x27;s last usable key.");
    expect(revoke("K1", loaded([key("K1", BOB), key("K2", BOB)]))).not.toContain(
      TEST_IDS.proposalLastKeyWarning,
    );
    const own = revoke("K1", loaded([key("K1", ALICE), key("K2", BOB)]));
    expect(own).toContain("This is your last usable key.");
    expect(own).toContain("you can&#x27;t sign in, release or approve anything");
    expect(own).toContain("Not enough other admins have a usable key");
    expect(last).toContain("bob will need a new invite link that an admin approves.");
    expect(revoke("K1", loaded([key("K1", BOB)]), { status: "applied" })).not.toContain(
      TEST_IDS.proposalLastKeyWarning,
    );
  });

  it("says when it can't tell", () => {
    expect(revoke("K1", { kind: "error" })).toContain("can&#x27;t tell whether");
    expect(revoke("K1", loaded([]))).toContain("can&#x27;t tell whether");
    expect(revoke("K1", loaded([key("K1", BOB), key("K2", BOB)], null))).toContain(
      "can&#x27;t tell whether bob&#x27;s other keys",
    );
    const checking = revoke("K1", { kind: "loading" });
    expect(checking).not.toContain(TEST_IDS.proposalLastKeyWarning);
    expect(checking).toContain("Checking whether this is");
  });
});
