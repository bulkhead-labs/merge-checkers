/**
 * S-367-3: every warning of the approval page is in view on the page and, where a person
 * could still sign, in the key confirmation. None is only in a closed section.
 */
import { byTestId, click, visibleText } from "./testing/miniDom";
import { FakeGate, PERSON_ID, SESSION } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CredentialSummary, Proposal } from "./api/client";
import { LIVE_UNHEALTHY_MESSAGE } from "./components/LiveStatus";
import { BOB, CHANGE, changeOf, FULL, keyOf, type Kind, NOW, PEOPLE, TODAY } from "./testing/changeModel";
import { readerProblem } from "./testing/readers";
import { TEST_IDS } from "./testids";

let gate: FakeGate;
beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
  gate = new FakeGate();
});
afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const el = (id: string) => byTestId(gate.page, id);
const event = () => gate.event("proposal.approved", (ms) => vi.advanceTimersByTimeAsync(ms));

interface Case {
  kind: Kind;
  change?: Partial<Proposal>;
  full?: unknown;
  keys?: CredentialSummary[] | "fail";
  rules?: "fail";
  member?: boolean;
}

async function open({ kind, change = {}, full = FULL, keys = [keyOf("K1")], rules, member }: Case): Promise<void> {
  gate.holdPeople = true;
  await gate.open(CHANGE, member ? { session: { ...SESSION, person: { ...SESSION.person, roles: ["member"] } } } : {});
  await gate.request(CHANGE).json(changeOf(kind, change));
  if (kind === "policy.change" && full !== "loading") await gate.request(`${CHANGE}/policy`).json(full);
  if (kind === "key.revoke") {
    await (rules ? gate.request("/policy").problem(500, "internal") : gate.request("/policy").json(TODAY));
    await (keys === "fail" ? gate.request("/keys").problem(500, "internal") : gate.request("/keys").json({ items: keys }));
  }
  for (const people of gate.waiting("/people")) await people.json(PEOPLE);
}

const LOOSENING = { kind: "loosening", egress: false, waits: false, delay_seconds: 0 } as const;
const NEUTRAL = { ...LOOSENING, kind: "neutral" } as const;
const addAdmin = { ...changeOf("person.add").action, roles: ["admin"] } as Proposal["action"];
const diff = changeOf("policy.change").policy_diff!;
const ofAlice = { ...changeOf("key.revoke").action, credential_id: "K1" } as Proposal["action"];
const synced = { ...keyOf("K2"), backup_eligible: true };
const later = { ...keyOf("K2"), usable_after: "2026-12-28T00:00:00Z" };
const hidden = { ...FULL, proposed: { ...FULL.proposed, repos: ["acme/a\u202epp"] } };

/** What a change risks: said twice, before the button and before the key. */
const RISKS: Array<[name: string, shown: Case, says: string[], never?: string]> = [
  ["any loosening", { kind: "policy.change" }, ["This may loosen the gate."]],
  ["a loosening whose summary didn't load", { kind: "policy.change", change: { policy_diff: undefined } }, ["This may loosen the gate."]],
  ["a loosening of a kind that has no words of its own", { kind: "key.enroll", change: { effect: LOOSENING } }, ["This may loosen the gate."]],
  ["a new admin", { kind: "person.add", change: { action: addAdmin, effect: LOOSENING } }, ["This may loosen the gate.", "This lets one more person approve changes.", "That means changes to the rules, people and keys."]],
  ["an admin that the rules don't list", { kind: "person.add", change: { action: addAdmin, effect: NEUTRAL } }, ["It doesn't let them approve changes either: the rules it was made for list who can, and it doesn't add them."], "one more person"],
  ["code or keys to a new place", { kind: "policy.change", change: { effect: { ...LOOSENING, egress: true } } }, ["Sends code or keys to a new destination.", "This may loosen the gate."]],
  ["code to a new place in one record only", { kind: "policy.change", change: { policy_diff: { ...diff, changes: [{ ...diff.changes[0]!, egress: true }] } } }, ["Sends code or keys to a new destination."]],
  ["hidden characters anywhere in the rules", { kind: "policy.change", full: hidden }, ["The rules contain hidden or direction-changing characters."]],
  ["a last key", { kind: "key.revoke", keys: [keyOf("K1"), keyOf("K3", true, PERSON_ID)] }, ["This is bob's last usable key. Without it bob can't sign in, release or approve anything.", "To get a new key, bob will need an admin to approve it."]],
  ["a last key while another one waits", { kind: "key.revoke", keys: [keyOf("K1"), later] }, ["This is bob's last usable key. Without it bob can't release or approve anything until another key becomes usable at 2026-12-28 00:00 UTC."]],
  ["the only active key, without the rules", { kind: "key.revoke", rules: "fail" }, ["This is bob's only active key. Without it bob can't sign in, release or approve anything."]],
  ["another key that may be refused", { kind: "key.revoke", keys: [keyOf("K1"), synced], rules: "fail" }, ["This page doesn't have the release rules, so it can't tell whether bob's other keys can release or approve."]],
  ["the reader's own last key", { kind: "key.revoke", change: { action: ofAlice }, keys: [keyOf("K1", true, PERSON_ID)] }, ["This is your last usable key. Without it you can't sign in, release or approve anything.", "Not enough other admins have a usable key"]],
  ["keys that didn't load", { kind: "key.revoke", keys: "fail" }, ["This page can't tell whether this is somebody's last usable key. Use Refresh to check again."]],
];

describe("S-367-3 what a change risks", () => {
  it.each(RISKS)("is on the page and in the confirmation: %s", async (_, shown, says, never) => {
    await open(shown);
    const page = visibleText(gate.page);
    for (const sentence of says) expect(page).toContain(sentence);
    if (never) expect(gate.text).not.toContain(never);
    await gate.act(() => click(el(TEST_IDS.proposalApproveButton)));
    if (shown.change && "policy_diff" in shown.change && !shown.change.policy_diff) {
      expect(el(TEST_IDS.keyConfirmation)).toBeNull(); // Can't be approved at all.
      return;
    }
    const dialog = visibleText(el(TEST_IDS.keyConfirmation)!);
    for (const sentence of says) expect(dialog).toContain(sentence);
  });

  it("isn't said where it isn't true", async () => {
    for (const [kind, keys] of [["person.add", []], ["key.enroll", []], ["key.revoke", [keyOf("K1"), keyOf("K2")]]] as const) {
      await gate.close();
      gate = new FakeGate();
      await open({ kind, keys: [...keys] });
      for (const words of ["loosen", "one more person", "new destination", "hidden", "last usable", "can't tell"]) {
        expect(gate.text, `${kind}: ${words}`).not.toContain(words);
      }
    }
  });
});

describe("S-367-3 a Member, who can't approve or make invite links", () => {
  const lines = () =>
    visibleText(gate.page, { closed: true })
      .split("\n")
      .filter((line) => readerProblem(line, "member", "change") !== null);
  const applied = { status: "applied" } as const;
  const ofReader = { ...changeOf("key.enroll").action, person_id: PERSON_ID } as Proposal["action"];
  const withKey = { ...changeOf("person.add").action, first_key: true } as Proposal["action"];

  it.each<[string, Case]>([
    ...RISKS.map(([name, shown]): [string, Case] => [name, shown]),
    ["the full text on its way", { kind: "policy.change", full: "loading" }],
    ["an applied person", { kind: "person.add", change: applied }],
    ["an applied person with a first key", { kind: "person.add", change: { ...applied, action: withKey } }],
    ["an applied key", { kind: "key.enroll", change: applied }],
    ["the reader's own applied key", { kind: "key.enroll", change: { ...applied, action: ofReader } }],
  ])("is never told that they may: %s", async (_, shown) => {
    await open({ ...shown, member: true });
    expect(lines()).toEqual([]);
    if (el(TEST_IDS.proposalApproveButton)?.hasAttribute("disabled") === false) {
      await gate.act(() => click(el(TEST_IDS.proposalApproveButton)));
      expect(el(TEST_IDS.keyConfirmation)).not.toBeNull();
      expect(lines()).toEqual([]);
    }
  });

  it.each([[403, "forbidden"], [404, "not_found"], [409, "invalid_state"], [500, "internal"]])("is never told so after an invite failed: %i", async (status, code) => {
    await open({ kind: "key.enroll", change: applied, member: true });
    await gate.act(() => click(el(TEST_IDS.proposalInviteCreateButton)));
    await gate.request("/enroll/invites", "POST").problem(status, code);
    if (status === 409) await gate.request(CHANGE).json(changeOf("key.enroll", applied));
    expect(el(TEST_IDS.errorBanner)).not.toBeNull();
    expect(lines()).toEqual([]);
  });
});

describe("S-367-3 what the page can't show or vouch for", () => {
  const truncated = { ...diff, changes: [{ ...diff.changes[0]!, truncated: true }] };
  const omitted = { ...diff, total_changes: 6, omitted: { loosening: 2, tightening: 1, neutral: 2 } };
  const approvers = { ...diff, changes: [{ ...diff.changes[0]!, path: "release.approvers", before: "[]", after: JSON.stringify([BOB]) }] };
  const rule = { ...diff, changes: [{ ...diff.changes[0]!, path: "checks.first-check.rule.type" }] };
  const unknown = { ...diff, changes: [{ ...diff.changes[0]!, path: "checks.first-check.other", truncated: true }] };
  const hiddenPrompt = { ...FULL, base: { ...FULL.base, checks: [{ ...FULL.base.checks[0]!, llm: { ...FULL.base.checks[0]!.llm!, prompt: "a\u200bb" } }] } };

  it.each<[string, Case, string[], boolean]>([
    ["a shortened value", { kind: "policy.change", change: { policy_diff: truncated } }, ["Value shortened; see full text below."], true],
    ["changes left out of the summary", { kind: "policy.change", change: { policy_diff: omitted } }, ["The gate's own list is cut short. It shows 1 of its 6 changes (omitted: 2 loosening, 1 tightening, 2 neutral).", "Some changes did not fit in the summary"], true],
    ["a rule that depends on more", { kind: "policy.change", change: { policy_diff: rule } }, ["Rule changes depend on class paths and other policy fields", "Full base policy (old)", "Full proposed policy (new)"], true],
    ["a value that isn't in the rules", { kind: "policy.change", change: { policy_diff: unknown } }, ["Some values do not map to one policy field", "Full base policy (old)"], true],
    ["hidden characters in one value", { kind: "policy.change", full: hiddenPrompt }, ["The old value contains hidden or direction-changing characters."], true],
    ["hidden characters in a full document", { kind: "policy.change", change: { policy_diff: omitted }, full: hidden }, ["The full new policy contains hidden or direction-changing characters."], true],
    ["no summary", { kind: "policy.change", change: { policy_diff: undefined } }, ["The list of changes is missing or doesn't match.\n", "The list of changes is missing or doesn't match. Approve stays off until all of the change has loaded.", "Retry"], false],
    ["a summary without its list", { kind: "policy.change", change: { policy_diff: { ...diff, changes: null as never } } }, ["The list of changes is missing or doesn't match.", "Retry"], false],
    ["a summary of something else", { kind: "policy.change", change: { policy_diff: { ...diff, policy_hash: "f".repeat(64) } } }, ["The list of changes is missing or doesn't match.", "Retry"], false],
    ["the full text on its way", { kind: "policy.change", full: "loading" }, ["Loading the full change… Approve stays off until all of it has loaded.", "Retry"], false],
    ["names that aren't signed", { kind: "key.enroll" }, ["Names come from the People list and are not part of what a key signs. The person's id is. You'll find it under Technical details."], true],
    ["a key's owner, who isn't signed", { kind: "key.revoke" }, ["Whose key this is comes from the key list and is not part of what a key signs. The key's id is. You'll find it under Technical details."], true],
    ["names on a changed list", { kind: "policy.change", change: { policy_diff: approvers }, full: "loading" }, ["bob, added to the release list " + BOB, "Names come from the People list and are not part of what a key signs. The ids beside them are."], false],
    ["whose key and account count", { kind: "person.add" }, ["Only admins can approve or reject. The gate checks when you sign. To approve, it must be the key you signed in with.", "Sign out and sign in with a different key"], true],
  ])("is said in view: %s", async (_, shown, says, approvable) => {
    await open(shown);
    const page = visibleText(gate.page);
    for (const sentence of says) expect(page).toContain(sentence);
    expect(el(TEST_IDS.proposalApproveButton)!.hasAttribute("disabled")).toBe(!approvable);
  });

  it("says in both places that the event log failed its check", async () => {
    await open({ kind: "person.add" });
    await gate.act(() => click(el(TEST_IDS.proposalApproveButton)));
    expect(gate.text).not.toContain(LIVE_UNHEALTHY_MESSAGE);
    await event();
    await gate.request(CHANGE).problem(500, "chain_invalid");
    const outside = visibleText(gate.page).replace(visibleText(el(TEST_IDS.keyConfirmation)!), "");
    expect(outside).toContain(LIVE_UNHEALTHY_MESSAGE);
    expect(visibleText(el(TEST_IDS.keyConfirmation)!)).toContain(LIVE_UNHEALTHY_MESSAGE);
    await gate.feedError("chain_invalid");
    expect(visibleText(el(TEST_IDS.keyConfirmation)!)).toContain(LIVE_UNHEALTHY_MESSAGE);
    // Said once on the page, not twice.
    expect(gate.text.split(LIVE_UNHEALTHY_MESSAGE)).toHaveLength(3);
  });

  it("says in the confirmation that live updates are off, and which key and account count", async () => {
    await open({ kind: "person.add" });
    await gate.feedOpen();
    await gate.feedError("internal");
    await gate.act(() => click(el(TEST_IDS.proposalApproveButton)));
    const dialog = visibleText(el(TEST_IDS.keyConfirmation)!);
    expect(dialog).toContain("Live updates are off, so this page may not notice a change. The gate checks again when you sign.");
    expect(dialog).toContain("If the gate accepts your approval, it is recorded as alice.");
    expect(dialog).toContain("It must be the key you signed in with.");
  });
});
