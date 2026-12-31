import { byTestId, click, miniWindow } from "../testing/miniDom";
import { FakeGate, PERSON_ID } from "../testing/gate";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CredentialSummary, PolicyDocument, PolicyView } from "../api/client";
import { FlowError } from "../auth/flows";
import firstPolicy from "../policy/firstPolicy.json";
import { TEST_IDS } from "../testids";
import {
  addKeyHint,
  classifyKeyRevokeFailure,
  KeysScreen,
  backupKind,
  formatTimestamp,
} from "./Keys";

const NOW = Date.parse("2026-12-21T12:00:00Z");

function credential(overrides: Partial<CredentialSummary> = {}): CredentialSummary {
  return {
    credential_id: "ZVoJ9f0_ykKAzlHb2WA5piQs3OXP-NgTbTT6Z8U7WLg",
    person: { person_id: "per_" + "a".repeat(32), github_login: "alice" },
    algorithm: "ES256",
    aaguid: "01020304050607080102030405060708",
    backup_eligible: false,
    sign_count: 3,
    enrolled_at: "2026-12-20T12:00:00Z",
    usable_after: "2026-12-20T12:00:00Z",
    status: "active",
    revoked_at: null,
    ...overrides,
  };
}

describe("S-59-1 my keys screen", () => {
  it("renders active, delayed and revoked keys with full credential ids", () => {
    const html = renderToStaticMarkup(
      <KeysScreen
        items={[
          credential(),
          credential({
            credential_id: "SecondKeyId",
            backup_eligible: true,
            aaguid: "01020304050607080102030405060709",
            usable_after: "2026-12-22T12:00:00Z",
          }),
          credential({
            credential_id: "RevokedKeyId",
            status: "revoked",
            revoked_at: "2026-12-21T01:02:03Z",
          }),
        ]}
        policy={null}
        loading={false}
        error={null}
        now={NOW}
        onRefresh={() => undefined}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.keys}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.keysTable}"`);
    expect(html).toContain(TEST_IDS.keysRefreshButton);
    expect(html).toContain("Hardware or device key");
    expect(html).toContain("Synced passkey");
    expect(html).toContain("Usable now");
    expect(html).toContain("Not yet usable until");
    expect(html).toContain("2026-12-22T12:00:00Z");
    expect(html).toContain("revoked");
    expect(html).toContain("2026-12-21T01:02:03Z");
    expect(html).toContain("ZVoJ9f0_ykKAzlHb2WA5piQs3OXP-NgTbTT6Z8U7WLg");
    expect(html).toContain("SecondKeyId");
    expect(html).toContain("RevokedKeyId");
    expect(html).toContain("ES256");
    expect(html).toContain("01020304050607080102030405060708");
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("renders empty, loading and error states", () => {
    const empty = renderToStaticMarkup(
      <KeysScreen items={[]} loading={false} error={null} now={NOW} />,
    );
    expect(empty).toContain(`data-testid="${TEST_IDS.keys}"`);
    expect(empty).toContain(`data-testid="${TEST_IDS.keysEmpty}"`);
    expect(empty).not.toContain(TEST_IDS.keysTable);

    const loading = renderToStaticMarkup(
      <KeysScreen items={null} loading={true} error={null} now={NOW} />,
    );
    expect(loading).toContain(`data-testid="${TEST_IDS.keysLoading}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.keys}"`);
    expect(loading).not.toContain(TEST_IDS.statusBanner);
    expect(loading).toContain("Loading keys");

    const failed = renderToStaticMarkup(
      <KeysScreen
        items={null}
        loading={false}
        error={'<script>alert("keys")</script>'}
        now={NOW}
      />,
    );
    expect(failed).toContain(TEST_IDS.errorBanner);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.keys}"`);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.keysLoading}"`);
    expect(failed).not.toContain("<script>");
    expect(failed).toContain("&lt;script&gt;");
  });

  it("escapes hostile key fields as text only", () => {
    const html = renderToStaticMarkup(
      <KeysScreen
        items={[
          credential({
            credential_id: '"><script>alert(1)</script>',
            aaguid: "<img src=x onerror=alert(2)>",
          }),
        ]}
        loading={false}
        error={null}
        now={NOW}
      />,
    );
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
  });

  it("formats timestamps and backup kinds deterministically", () => {
    expect(formatTimestamp("2026-12-20T12:00:00.000Z")).toBe("2026-12-20T12:00:00Z");
    expect(formatTimestamp("not-a-date")).toBe("not-a-date");
    expect(backupKind(true)).toBe("Synced passkey");
    expect(backupKind(false)).toBe("Hardware or device key");
  });
});

describe("S-126-3 My keys revoke action", () => {
  it("shows a revoke action only on active keys and keeps revoked status visible", () => {
    const html = renderToStaticMarkup(
      <KeysScreen
        items={[
          credential(),
          credential({
            credential_id: "DelayedActiveKey",
            enrolled_at: "2026-12-20T13:00:00Z",
            usable_after: "2026-12-22T12:00:00Z",
          }),
          credential({
            credential_id: "RevokedKeyId",
            enrolled_at: "2026-12-20T14:00:00Z",
            status: "revoked",
            revoked_at: "2026-12-21T01:02:03Z",
          }),
        ]}
        loading={false}
        error={null}
        now={NOW}
        onRefresh={() => undefined}
        onRevoke={() => undefined}
      />,
    );
    expect(html).toContain("Revoke key");
    expect(html).toContain("key.revoke proposal");
    expect(html.match(new RegExp(TEST_IDS.keysRevokeButton, "g"))).toHaveLength(2);
    expect(html).toContain('aria-label="Revoke key: Hardware or device key, added 2026-12-20T12:00:00Z"');
    expect(html).toContain('aria-label="Revoke key: Hardware or device key, added 2026-12-20T13:00:00Z"');
    expect(html).not.toContain('aria-label="Revoke key: Hardware or device key, added 2026-12-20T14:00:00Z"');
    expect(html).toContain("revoked");
    expect(html).toContain("2026-12-21T01:02:03Z");
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("shows a disabled busy state while a revocation proposal is being started", () => {
    const html = renderToStaticMarkup(
      <KeysScreen
        items={[credential(), credential({ credential_id: "SecondKeyId" })]}
        loading={false}
        error={null}
        now={NOW}
        revokeBusyId={"ZVoJ9f0_ykKAzlHb2WA5piQs3OXP-NgTbTT6Z8U7WLg"}
        onRevoke={() => undefined}
      />,
    );
    expect(html).toContain("Requesting revocation…");
    expect(html.match(/disabled=""/g)).toHaveLength(2);
    expect(html).toContain("Revoke key");
    expect(html).toContain("SecondKeyId");
  });

  it("renders revoke errors as escaped text only", () => {
    const html = renderToStaticMarkup(
      <KeysScreen
        items={[credential()]}
        loading={false}
        error={'Could not revoke <script>alert("revoke")</script>'}
        now={NOW}
        onRevoke={() => undefined}
      />,
    );
    expect(html).toContain(TEST_IDS.errorBanner);
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;");
  });

  it("omits the action column when no revoke handler is wired", () => {
    const html = renderToStaticMarkup(
      <KeysScreen items={[credential()]} loading={false} error={null} now={NOW} />,
    );
    expect(html).not.toContain(TEST_IDS.keysRevokeButton);
    expect(html).not.toContain(">Action<");
  });

  it("classifies revoke failures by status", () => {
    expect(classifyKeyRevokeFailure(new FlowError("gone", 401, "unauthenticated"))).toBe(
      "unauthorized",
    );
    expect(classifyKeyRevokeFailure(new FlowError("no", 403, "forbidden"))).toBe("refused");
    expect(classifyKeyRevokeFailure(new FlowError("missing", 404, "not_found"))).toBe("not-found");
    expect(classifyKeyRevokeFailure(new FlowError("revoked", 409, "invalid_state"))).toBe(
      "invalid-state",
    );
    expect(classifyKeyRevokeFailure(new FlowError("boom", 500, "internal"))).toBe("error");
    expect(classifyKeyRevokeFailure(new Error("network"))).toBe("error");
  });
});

describe("S-276-2 and S-276-3 My keys page", () => {
  let gate: FakeGate;
  const NEXT = "prp_" + "d".repeat(32);
  const change = { proposal_id: NEXT, approve_url: `/proposals/${NEXT}` };
  const clickId = (id: string) => gate.act(() => click(byTestId(gate.page, id)));
  const pathname = () => (miniWindow.location as unknown as { pathname: string }).pathname;
  const dialogText = () => byTestId(gate.page, TEST_IDS.revokeKeyDialog)?.textContent ?? null;
  const base = firstPolicy as unknown as PolicyDocument;
  const rules: PolicyView = {
    policy: { ...base, release: { ...base.release, allow_synced_passkeys: false, aaguids: null } },
    policy_hash: "a".repeat(64),
    policy_seq: 3,
  };

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"], now: NOW });
    gate = new FakeGate();
  });

  afterEach(async () => {
    await gate.close();
    vi.useRealTimers();
  });

  it("starts adding a key on the page, without a request of its own", async () => {
    await gate.open("/keys");
    await gate.request("/keys").json({ items: [credential()] });
    expect(gate.text).toContain("Checking the release rules…");
    await gate.request("/policy").json(rules);
    expect(gate.text).not.toContain("Checking the release rules…");
    expect(gate.text).toContain("Keep at least two keys");
    await clickId(TEST_IDS.keysAddButton);
    // The gate knows who asks from the session; the page names nobody.
    expect(gate.request("/keys/add/begin", "POST").body).toBeUndefined();
    expect(gate.waiting("/proposals", "POST")).toHaveLength(0);
    expect(pathname()).toBe("/keys");
  });

  it("S-331-4 never calls a key usable before the rules answered", async () => {
    const refused = credential({ backup_eligible: true });
    await gate.open("/keys");
    await gate.request("/keys").json({ items: [refused] });
    expect(gate.text).not.toContain("Usable now");
    await gate.request("/policy").problem(500, "internal");
    expect(gate.text).not.toContain("Usable now");
    expect(gate.text).toContain("Couldn't check the release rules.");
  });

  it("S-331-4 keeps a failed key list apart from a failed Add", async () => {
    await gate.open("/keys");
    await gate.request("/keys").json({ items: [] });
    await gate.request("/policy").json(rules);
    await clickId(TEST_IDS.keysRefreshButton);
    await gate.request("/keys").problem(500, "internal");
    await clickId(TEST_IDS.keysAddButton);
    await gate.request("/keys/add/begin", "POST").problem(403, "forbidden");
    expect(gate.text).toContain("problem internal");
    expect(gate.text).toContain("problem forbidden");
    expect(byTestId(gate.page, TEST_IDS.keysEmpty)).toBeNull();
  });

  it("S-331-4 says nothing about using a key once the key list failed, until a retry succeeds", async () => {
    const items = [credential(), credential({ credential_id: "Later", usable_after: "2026-12-29T12:00:00Z" })];
    const claims = /Usable now|Not yet usable|at least two keys/;
    const revoke = () => byTestId(gate.page, TEST_IDS.keysRevokeButton)!.hasAttribute("disabled");
    await gate.open("/keys");
    await gate.request("/keys").json({ items });
    await gate.request("/policy").json(rules);
    expect(gate.text).toContain("Usable now");
    expect(gate.text).toContain("Not yet usable until");
    expect(revoke()).toBe(false);
    // The question is opened while Refresh runs, so the key list it used may be out of date.
    await clickId(TEST_IDS.keysRefreshButton);
    await clickId(TEST_IDS.keysRevokeButton);
    expect(dialogText()).toContain("This is your last usable key.");
    await gate.request("/policy").json(rules);
    await gate.request("/keys").problem(500, "internal");
    expect(dialogText()).toBeNull();
    expect(gate.text).not.toMatch(claims);
    expect(revoke()).toBe(true);
    await clickId(TEST_IDS.keysRefreshButton);
    await gate.request("/policy").json(rules);
    expect(gate.text).not.toMatch(claims);
    expect(revoke()).toBe(true);
    await gate.request("/keys").json({ items });
    expect(gate.text).toContain("Usable now");
    expect(revoke()).toBe(false);
  });

  it("S-331-4 corrects an open question when the rules fail", async () => {
    await gate.open("/keys");
    await gate.request("/keys").json({ items: [credential()] });
    await gate.request("/policy").json(rules);
    await clickId(TEST_IDS.keysRefreshButton);
    await clickId(TEST_IDS.keysRevokeButton);
    expect(dialogText()).toContain("This is your last usable key.");
    await gate.request("/policy").problem(500, "internal");
    expect(dialogText()).toContain("This is your only active key.");
  });

  it("says that someone else may have to approve, and how long a new key waits", () => {
    const waits = { ...rules, policy: { ...rules.policy, governance: {} } };
    const none = { ...rules, policy: { ...rules.policy, governance: { enrollment_delay_seconds: 0 } } };
    expect(addKeyHint([credential()], waits, NOW)).toContain("If your rules need someone else to approve, that comes first.");
    expect(addKeyHint([credential()], waits, NOW)).toContain("until 24 hours after you add it");
    const two = [credential(), credential({ credential_id: "Second" })];
    expect(addKeyHint(two, none, NOW)).not.toMatch(/at least two|after you add/);
  });

  const BOB = "per_" + "b".repeat(32);
  const main = credential({ credential_id: "Main" });
  const bobKey = credential({
    credential_id: "BobKey",
    person: { person_id: BOB, github_login: "bob" },
  });
  const person = (person_id: string, github_login: string, role: string) => ({ person_id, github_login, roles: [role] });
  /** Opens My keys as alice, whose first key row is asked about. */
  async function askFirst(items: CredentialSummary[], roles: [string, string], governance: PolicyDocument["governance"]) {
    gate.holdPeople = true;
    await gate.open("/keys");
    await gate.request("/keys").json({ items });
    await gate.request("/policy").json({ ...rules, policy: { ...rules.policy, governance } });
    await gate
      .request("/people")
      .json({ items: [person(PERSON_ID, "alice", roles[0]), person(BOB, "bob", roles[1])] });
    await clickId(TEST_IDS.keysRevokeButton);
  }
  const NOT_ENOUGH = "Not enough other admins have a usable key to approve a new invite link now.";

  it.each<[string, [string, string], PolicyDocument["governance"], string]>([
    ["a member", ["member", "admin"], {}, "a new invite link that another admin approves"],
    ["an admin with a second effective admin", ["admin", "admin"], { admin_quorum: 1 }, "that another admin approves"],
    ["an admin when every admin must sign", ["admin", "admin"], {}, NOT_ENOUGH],
    ["the sole admin", ["admin", "member"], { admin_quorum: 1 }, NOT_ENOUGH],
  ])("tells %s the truth about getting back in", async (_name, roles, governance, words) => {
    await askFirst([main, bobKey], roles, governance);
    expect(gate.waiting("/keys/Main/revoke", "POST")).toHaveLength(0);
    expect(dialogText()).toContain("This is your last usable key.");
    expect(dialogText()).toContain("you can't sign in, release or approve anything");
    expect(dialogText()).toContain(words);
    expect(dialogText()!.includes(NOT_ENOUGH)).toBe(words === NOT_ENOUGH);
    expect(gate.text).not.toMatch(/no way to recover/);
    await clickId(TEST_IDS.revokeKeyConfirm);
    await gate.request("/keys/Main/revoke", "POST").json(change, 201);
    expect(pathname()).toBe(`/proposals/${NEXT}`);
  });

  it("says when a waiting key takes over, and that a refused one never does", async () => {
    const waiting = credential({ credential_id: "Other", usable_after: "2026-12-29T12:00:00Z" });
    await askFirst([main, waiting], ["admin", "member"], { admin_quorum: 1 });
    // A waiting or refused key still signs in.
    expect(dialogText()).toContain(
      "you can't release or approve anything until another key becomes usable at 2026-12-29 12:00 UTC",
    );
    expect(dialogText()).not.toMatch(/sign in|invite link/);
    await gate.close();
    gate = new FakeGate();
    const refused = credential({ credential_id: "Other", backup_eligible: true });
    await askFirst([main, refused], ["admin", "member"], { admin_quorum: 1 });
    expect(dialogText()).toContain("This is your last usable key. Without it you can't release or approve anything.");
    expect(dialogText()).toContain(NOT_ENOUGH);
  });

  it.each([
    ["waiting", { usable_after: "2026-12-29T12:00:00Z" }],
    ["refused", { backup_eligible: true }],
  ])("never calls a %s key the last usable one", async (_name, state) => {
    await askFirst([{ ...main, ...state }, bobKey], ["admin", "admin"], { admin_quorum: 1 });
    expect(dialogText()).toContain("This is your only active key.");
    expect(gate.text).not.toContain("last usable key");
  });

  it("revokes a refused key without a question while another key waits", async () => {
    const waiting = credential({ credential_id: "Other", usable_after: "2026-12-29T12:00:00Z" });
    await askFirst([{ ...main, backup_eligible: true }, waiting], ["admin", "member"], {});
    expect(dialogText()).toBeNull();
    expect(gate.waiting("/keys/Main/revoke", "POST")).toHaveLength(1);
  });

  it("asks when the rules didn't load, and doesn't ask with another usable key", async () => {
    await gate.open("/keys");
    const items = [credential({ credential_id: "Main" }), credential({ credential_id: "Other" })];
    await gate.request("/keys").json({ items });
    await gate.request("/policy").problem(500, "internal");
    await clickId(TEST_IDS.keysRevokeButton);
    expect(dialogText()).toContain("can't tell whether your other keys can release or approve");
    expect(dialogText()).toContain("depends on other admins being able to approve a new invite link");
    await clickId(TEST_IDS.revokeKeyCancel);
    expect(dialogText()).toBeNull();

    await clickId(TEST_IDS.keysRefreshButton);
    await gate.request("/keys").json({ items });
    await gate.request("/policy").json(rules);
    await clickId(TEST_IDS.keysRevokeButton);
    expect(dialogText()).toBeNull();
    expect(gate.waiting("/keys/Main/revoke", "POST")).toHaveLength(1);
  });

  it("S-331-4 doesn't say the rules failed while they load, and ends that question when they arrive", async () => {
    await gate.open("/keys");
    const items = [credential({ credential_id: "Main" }), credential({ credential_id: "Other" })];
    await gate.request("/keys").json({ items });
    await clickId(TEST_IDS.keysRevokeButton);
    expect(dialogText()).toContain("This page doesn't have the release rules, so it can't tell");
    expect(dialogText()).not.toContain("didn't load");
    await gate.request("/policy").json(rules);
    expect(dialogText()).toBeNull();
    expect(gate.waiting("/keys/Main/revoke", "POST")).toHaveLength(0);
  });
});
