import { buttonNamed, byTestId, click, findAll, miniWindow, submit, typeInto, type MiniElement } from "../testing/miniDom";
import { FakeGate, PERSON_ID as ALICE, SESSION } from "../testing/gate";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ComponentProps } from "react";
import type { CredentialSummary, PersonEntry, PolicyDocument, PolicyView, Session } from "../api/client";
import firstPolicy from "../policy/firstPolicy.json";
import { TEST_IDS } from "../testids";
import {
  newLoginIssue,
  nextChangeAt,
  PeopleScreen,
  personStatus,
  releaseStanding,
  type GateFacts,
} from "./People";

const NOW = Date.UTC(2026, 11, 27, 12);
const PAST = "2026-12-26T12:00:00Z";
const SOON = "2026-12-27T12:10:00Z";
const BOB = "per_" + "b".repeat(32);
const CAROL = "per_" + "c".repeat(32);
const ADD_BOB = "prp_" + "b".repeat(32);
const NEXT = "prp_" + "d".repeat(32);

function person(id: string, login: string, overrides: Partial<PersonEntry> = {}): PersonEntry {
  return {
    person_id: id,
    roles: ["member"],
    added_at: PAST,
    github_login: login,
    github_id: 7,
    link_status: "linked",
    linked_at: PAST,
    added_by_proposal_id: ADD_BOB,
    open_invite_expires_at: null,
    ...overrides,
  };
}

const alice = person(ALICE, "alice", { roles: ["admin"], added_by_proposal_id: null });
const waitingBob = person(BOB, "bob", { link_status: "awaiting_link", linked_at: null, github_id: null });

function key(owner: PersonEntry, id: string, overrides: Partial<CredentialSummary> = {}): CredentialSummary {
  return {
    credential_id: id,
    person: { person_id: owner.person_id, github_login: owner.github_login },
    algorithm: "ES256",
    aaguid: "0".repeat(32),
    backup_eligible: false,
    sign_count: 1,
    enrolled_at: PAST,
    usable_after: PAST,
    status: "active",
    revoked_at: null,
    ...overrides,
  };
}

function rules(
  release: Partial<PolicyDocument["release"]> = {},
  governance: PolicyDocument["governance"] = {},
): PolicyView {
  const base = firstPolicy as unknown as PolicyDocument;
  return {
    policy: {
      ...base,
      release: { ...base.release, approvers: [ALICE], allow_synced_passkeys: false, aaguids: null, ...release },
      governance,
    },
    policy_hash: "a".repeat(64),
    policy_seq: 4,
  };
}

function screen(overrides: Partial<ComponentProps<typeof PeopleScreen>> = {}): string {
  return renderToStaticMarkup(
    <PeopleScreen
      session={SESSION}
      people={[alice]}
      facts={{ keys: [key(alice, "KeyA")], policy: rules() }}
      loading={false}
      error={null}
      now={NOW}
      onRefresh={() => undefined}
      {...overrides}
    />,
  );
}

const MEMBER: Session = { ...SESSION, person: { ...SESSION.person, roles: ["member"] } };

describe("S-201-8 people list", () => {
  it("checks a new GitHub username like the gate does", () => {
    for (const ok of ["b", "bob", "Bob-2", "a".repeat(39)]) {
      expect(newLoginIssue(ok, [alice]), ok).toBeNull();
    }
    for (const bad of ["@bob", "-bob", "bob-", "bo--b", "bo b", "bób", "a".repeat(40), "a/b"]) {
      expect(newLoginIssue(bad, [alice]), bad).toContain("isn't a GitHub username");
    }
    expect(newLoginIssue("", [alice])).toBe("Enter a GitHub username.");
    expect(newLoginIssue("ALICE", [alice])).toBe("alice is already on the People list.");
  });

  it("says what each person is waiting for", () => {
    const facts = (keys: CredentialSummary[] | undefined): GateFacts => ({ keys, policy: rules() });
    const label = (entry: PersonEntry, keys: CredentialSummary[] | undefined) =>
      personStatus(entry, facts(keys), NOW).label;
    const bob = person(BOB, "bob");
    const late = key(bob, "Later", { usable_after: "2026-12-29T12:00:00Z" });
    const soon = key(bob, "Soon", { usable_after: "2026-12-28T12:00:00Z" });
    expect(label(bob, [key(bob, "K"), late])).toBe("Active");
    expect(label(bob, [late, soon])).toBe("Key waiting until 2026-12-28 12:00 UTC");
    expect(label({ ...waitingBob, open_invite_expires_at: SOON }, [])).toBe(
      "Invite open until 2026-12-27 12:10 UTC",
    );
    expect(label({ ...waitingBob, open_invite_expires_at: PAST }, [])).toBe("No open invite link");
    expect(label(bob, [key(bob, "K", { backup_eligible: true })])).toBe("No usable key");
    expect(label(bob, [key(alice, "K")])).toBe("No usable key");
    expect(label(bob, undefined)).toBe("Keys not loaded");
    // Until the rules answer, they may refuse the only key.
    const noRules = { keys: [key(bob, "K")], policy: undefined };
    expect(personStatus(bob, noRules, NOW).label).toBe("Rules not loaded");
    const opened = screen({ people: [alice, bob], facts: noRules, expanded: new Set([BOB]) });
    expect(opened).not.toContain("Usable now");
    expect(nextChangeAt([{ ...waitingBob, open_invite_expires_at: SOON }], [soon], NOW)).toBe(
      Date.parse(SOON),
    );
    expect(nextChangeAt([waitingBob], [key(bob, "K")], NOW)).toBeNull();
  });

  it("offers the first link, a new link, or none, as the person needs", () => {
    const actions = (entry: PersonEntry, policy = rules(), keys: CredentialSummary[] = []) => {
      const html = screen({ people: [alice, entry], facts: { keys: [key(alice, "KeyA"), ...keys], policy } });
      return [TEST_IDS.peopleGetInviteLink, TEST_IDS.peopleNewInviteLink].map((id) =>
        html.includes(`data-testid="${id}"`),
      );
    };
    const bob = person(BOB, "bob");
    expect(actions(waitingBob)).toEqual([true, true]);
    expect(actions(waitingBob, rules({}, { person_add_rounds: 2 }))).toEqual([false, true]);
    expect(actions({ ...waitingBob, added_by_proposal_id: null })).toEqual([false, true]);
    expect(actions({ ...waitingBob, open_invite_expires_at: SOON })).toEqual([false, false]);
    expect(actions(bob)).toEqual([false, true]);
    expect(actions(bob, rules(), [key(bob, "K")])).toEqual([false, false]);
  });

  it("labels every value for narrow screens and offers one help line per role", () => {
    const html = screen({ form: { login: "", role: "member", issue: null } });
    for (const label of ["GitHub login", "Role", "Status", "Keys", "Can release"]) {
      expect(html).toContain(`<span class="cell-label">${label}</span>`);
      expect(html).toContain(`<th scope="col">${label}</th>`);
    }
    expect(html).toContain("Sees pull requests and rules");
    expect(html).toContain("Can also sign changes");
    expect(html).toMatch(/value="member" checked=""|checked="" value="member"/);
    expect(html).toContain("Review and sign");
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("shows loading, error, only-you and half-loaded states", () => {
    const loading = screen({ people: null, loading: true });
    expect(loading).toContain("Loading people…");
    expect(loading).toContain(`data-testid="${TEST_IDS.peopleLoading}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.people}"`);
    const failed = screen({ people: null, error: "The gate is down." });
    expect(failed).toContain("The gate is down.");
    expect(failed).toContain("Try again");
    expect(failed).not.toContain(`data-testid="${TEST_IDS.people}"`);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.peopleLoading}"`);
    const loaded = screen();
    expect(loaded).toContain("It&#x27;s only you so far");
    expect(loaded).toContain(`data-testid="${TEST_IDS.people}"`);
    const half = screen({
      people: [alice, waitingBob],
      facts: { keys: undefined, policy: undefined },
      factsError: "The keys or the rules didn't load.",
    });
    expect(half).toContain("You can&#x27;t make changes here until it loads");
    expect(half).toContain("bob");
    expect(half).not.toContain(TEST_IDS.peopleNewInviteLink);
    expect(half).toMatch(new RegExp(`<button[^>]*disabled=""[^>]*${TEST_IDS.peopleAddButton}|<button[^>]*${TEST_IDS.peopleAddButton}[^>]*disabled=""`));
  });

  it("gives members the list without any action", () => {
    const bob = person(BOB, "bob");
    const html = screen({
      session: MEMBER,
      people: [alice, waitingBob, person(CAROL, "carol")],
      facts: { keys: [key(alice, "KeyA"), key(bob, "K")], policy: rules() },
      expanded: new Set([ALICE]),
    });
    expect(html).toContain("KeyA");
    expect(html).toContain("Only admins can add people");
    for (const id of [
      TEST_IDS.peopleAddButton,
      TEST_IDS.peopleRevokeButton,
      TEST_IDS.peopleAllowButton,
      TEST_IDS.peopleNewInviteLink,
      TEST_IDS.peopleGetInviteLink,
    ]) {
      expect(html, id).not.toContain(id);
    }
  });

  it("says when an Admin can't approve and what can't be done yet", () => {
    const people = [alice, person(BOB, "bob", { roles: ["admin"] })];
    const facts = { keys: [], policy: rules({}, { admins: [ALICE] }) };
    const html = screen({ people, facts });
    expect(html.match(/Can&#x27;t approve changes yet/g)).toHaveLength(1);
    expect(screen({ people, facts: { keys: [], policy: rules() } })).not.toContain("approve changes yet");
    expect(html).toContain("People can&#x27;t be removed and roles can&#x27;t be changed yet");
  });

  it("shows hostile logins and key ids as text", () => {
    const evil = person(BOB, '<img src=x onerror="alert(1)">');
    const html = screen({
      people: [alice, evil],
      facts: { keys: [key(evil, "<script>x</script>")], policy: rules() },
      expanded: new Set([BOB]),
    });
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<script");
    expect(html).toContain("&lt;img");
  });
});

describe("S-276-1 who can release", () => {
  it("tells the four standings apart and offers to allow only with a usable key", () => {
    const bob = person(BOB, "bob");
    const standing = (keys: CredentialSummary[], approvers: string[]) =>
      releaseStanding(bob, { keys, policy: rules({ approvers }) }, NOW);
    expect(standing([key(bob, "K")], [ALICE, BOB])).toBe("yes");
    expect(standing([], [ALICE, BOB])).toBe("listed");
    expect(standing([], [ALICE])).toBe("after-key");
    expect(standing([key(bob, "K")], [ALICE])).toBe("no");
    expect(releaseStanding(bob, { keys: [], policy: undefined }, NOW)).toBe("unknown");
    const html = (keys: CredentialSummary[]) =>
      screen({ people: [alice, bob], facts: { keys: [key(alice, "KeyA"), ...keys], policy: rules() } });
    expect(html([key(bob, "K")])).toContain("Allow to release");
    expect(html([])).not.toContain("Allow to release");
    expect(html([])).toContain("After they have a key");
  });
});

describe("the People page", () => {
  let gate: FakeGate;

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
    gate = new FakeGate();
    gate.holdPeople = true;
  });

  afterEach(async () => {
    await gate.close();
    vi.useRealTimers();
  });

  const bob = person(BOB, "bob");
  const clickId = (id: string) => gate.act(() => click(byTestId(gate.page, id)));
  const at = () => miniWindow.location as unknown as { pathname: string };
  const el = (id: string) => byTestId(gate.page, id) as MiniElement;

  async function answer(people: PersonEntry[], keys: CredentialSummary[], policy: PolicyView = rules()) {
    await gate.request("/people").json({ items: people });
    await gate.request("/keys").json({ items: keys });
    await gate.request("/policy").json(policy);
  }

  it("S-201-8 adds a person: checks the name first, then opens the change", async () => {
    await gate.open("/people");
    await answer([alice], [key(alice, "KeyA")]);
    await clickId(TEST_IDS.peopleAddButton);
    await gate.act(() => typeInto(el(TEST_IDS.peopleFormLogin), "Alice"));
    await gate.act(() => submit(el(TEST_IDS.peopleForm)));
    expect(el(TEST_IDS.peopleFormError).textContent).toContain("already on the People list");
    expect(gate.waiting("/proposals", "POST")).toHaveLength(0);

    await gate.act(() => typeInto(el(TEST_IDS.peopleFormLogin), " bob "));
    // A refetch while the form is open leaves it alone.
    await gate.event("person.added", (ms) => vi.advanceTimersByTimeAsync(ms));
    await answer([alice], [key(alice, "KeyA")]);
    expect(el(TEST_IDS.peopleFormLogin).value).toBe(" bob ");

    await gate.act(() => submit(el(TEST_IDS.peopleForm)));
    const post = gate.request("/proposals", "POST");
    expect(post.body).toEqual({ action: { type: "person.add", github_login: "bob", roles: ["member"] } });
    await post.json({ proposal_id: NEXT, approve_url: "https://evil.example/x" }, 201);
    expect(at().pathname).toBe(`/proposals/${NEXT}`);
  });

  it("S-201-8 opens the first link's approval page and starts a new link", async () => {
    await gate.open("/people");
    await answer([alice, waitingBob], [key(alice, "KeyA")]);
    await clickId(TEST_IDS.peopleNewInviteLink);
    const post = gate.request("/proposals", "POST");
    expect(post.body).toEqual({ action: { type: "key.enroll", person_id: BOB } });
    await post.problem(500, "internal");
    expect(at().pathname).toBe("/people");
    await clickId(TEST_IDS.peopleGetInviteLink);
    expect(at().pathname).toBe(`/proposals/${ADD_BOB}`);
  });

  it("S-201-8 shows the list when keys fail and signs out only when the list is refused", async () => {
    await gate.open("/people");
    await gate.request("/people").json({ items: [alice, bob] });
    expect(gate.text).toContain("bob");
    await gate.request("/keys").problem(401, "unauthenticated");
    await gate.request("/policy").json(rules());
    expect(gate.text).toContain("didn't load");
    expect(gate.text).toContain("alice");
    await clickId(TEST_IDS.peopleRefreshButton);
    await gate.request("/people").problem(401, "unauthenticated");
    expect(byTestId(gate.page, TEST_IDS.signInButton)).not.toBeNull();
  });

  it.each(["/keys", "/policy"])("S-331-4 turns every action off when %s fails on Refresh", async (path) => {
    const open = async () => {
      await clickId(TEST_IDS.peopleRefreshButton);
      await gate.request("/people").json({ items: [alice, bob] });
      const other = path === "/keys" ? "/policy" : "/keys";
      await gate.request(other).json(other === "/keys" ? { items: [key(alice, "KeyA"), key(bob, "K")] } : rules());
    };
    const off = () => {
      expect(gate.text).toContain("You can't make changes here until it loads");
      expect(el(TEST_IDS.peopleFormSubmit).hasAttribute("disabled")).toBe(true);
      expect(byTestId(gate.page, TEST_IDS.peopleAllowButton)).toBeNull();
    };
    await gate.open("/people");
    await answer([alice, bob], [key(alice, "KeyA"), key(bob, "K")]);
    await clickId(TEST_IDS.peopleAddButton);
    await gate.act(() => typeInto(el(TEST_IDS.peopleFormLogin), "carol"));
    await open();
    await gate.request(path).problem(500, "internal");
    off();
    await gate.act(() => submit(el(TEST_IDS.peopleForm)));
    expect(gate.waiting("/proposals", "POST")).toHaveLength(0);
    // The notice stays while the next try runs.
    await open();
    off();
    await gate.request(path).json(path === "/keys" ? { items: [key(alice, "KeyA"), key(bob, "K")] } : rules());
    expect(gate.text).not.toContain("until it loads");
    expect(el(TEST_IDS.peopleFormSubmit).hasAttribute("disabled")).toBe(false);
    expect(el(TEST_IDS.peopleFormLogin).value).toBe("carol");
    await gate.act(() => click(buttonNamed(gate.page, "Cancel")));
    expect(el(TEST_IDS.peopleAddButton).hasAttribute("disabled")).toBe(false);
    await open();
    await gate.request(path).problem(500, "internal");
    expect(el(TEST_IDS.peopleAddButton).hasAttribute("disabled")).toBe(true);
  });

  it("S-331-4 says how many signatures adding a person takes only while the rules are loaded", async () => {
    const TWO = "Your rules then ask for a second signed change";
    const ONE = "Then you get an invite link to send them.";
    const NOT_KNOWN = "The rules aren't loaded, so this page can't say when there is an invite link.";
    const said = () => [TWO, ONE, NOT_KNOWN].filter((words) => gate.text.includes(words));
    const load = async () => {
      await gate.request("/people").json({ items: [alice] });
      await gate.request("/keys").json({ items: [key(alice, "KeyA")] });
    };
    await gate.open("/people");
    await load();
    await gate.request("/policy").json(rules({}, { person_add_rounds: 2 }));
    await clickId(TEST_IDS.peopleAddButton);
    expect(said()).toEqual([TWO]);
    await clickId(TEST_IDS.peopleRefreshButton);
    await load();
    await gate.request("/policy").problem(500, "internal");
    expect(said()).toEqual([NOT_KNOWN]);
    // Still so while the next try runs.
    await clickId(TEST_IDS.peopleRefreshButton);
    await load();
    expect(said()).toEqual([NOT_KNOWN]);
    await gate.request("/policy").json(rules({}, { person_add_rounds: 2 }));
    expect(said()).toEqual([TWO]);
  });

  it.each(["/keys", "/policy"])("S-331-4 closes an open question when %s fails on Refresh", async (path) => {
    await gate.open("/people");
    await answer([alice], [key(alice, "KeyA")]);
    await clickId(TEST_IDS.peopleKeysButton);
    await clickId(TEST_IDS.peopleRefreshButton);
    await clickId(TEST_IDS.peopleRevokeButton);
    expect(el(TEST_IDS.revokeKeyDialog).textContent).toContain("last usable key");
    await gate.request(path).problem(500, "internal");
    expect(byTestId(gate.page, TEST_IDS.revokeKeyDialog)).toBeNull();
  });

  it("S-331-4 doesn't count admins or invite links from a list that failed on Refresh", async () => {
    const all = [alice, waitingBob];
    await gate.open("/people");
    await answer(all, [key(alice, "KeyA")]);
    expect(gate.text).toContain("No open invite link");
    await clickId(TEST_IDS.peopleKeysButton);
    await clickId(TEST_IDS.peopleRevokeButton);
    expect(el(TEST_IDS.revokeKeyDialog).textContent).toContain("Not enough other admins");
    await clickId(TEST_IDS.peopleRefreshButton);
    await gate.request("/people").problem(500, "internal");
    expect(el(TEST_IDS.revokeKeyDialog).textContent).toContain("depends on other admins");
    expect(gate.text).not.toContain("No open invite link");
    expect(gate.text).toContain("Invite link not loaded");
    expect(byTestId(gate.page, TEST_IDS.peopleNewInviteLink)).toBeNull();
  });

  it("S-201-8 keeps what is shown when a live update's keys or rules fail", async () => {
    await gate.open("/people");
    await answer([alice, bob], [key(alice, "KeyA"), key(bob, "K")]);
    await gate.event("person.added", (ms) => vi.advanceTimersByTimeAsync(ms));
    await gate.request("/people").json({ items: [alice, bob] });
    await gate.request("/keys").problem(500, "internal");
    await gate.request("/policy").problem(500, "internal");
    expect(gate.text).not.toContain("not loaded");
    expect(el(TEST_IDS.peopleAddButton).hasAttribute("disabled")).toBe(false);
  });

  it("S-201-8 reloads by itself when an open invite runs out", async () => {
    await gate.open("/people");
    await answer([alice, { ...waitingBob, open_invite_expires_at: SOON }], [key(alice, "KeyA")]);
    expect(gate.text).toContain("Invite open until");
    await gate.act(() => void vi.advanceTimersByTime(10 * 60_000 + 100));
    expect(gate.text).toContain("No open invite link");
    expect(gate.waiting("/people")).toHaveLength(1);
  });

  it("S-276-1 allows a person to release, and never over newer rules", async () => {
    await gate.open("/people");
    const keys = [key(alice, "KeyA"), key(bob, "KeyB")];
    await answer([alice, bob], keys);
    await clickId(TEST_IDS.peopleAllowButton);
    await gate.request("/policy").json({ ...rules({ required: 1 }), policy_seq: 5 });
    expect(gate.waiting("/proposals", "POST")).toHaveLength(0);
    expect(gate.text).toContain("The rules changed since this page loaded them");
    await answer([alice, bob], keys, { ...rules({ approvers: [CAROL, ALICE] }), policy_seq: 5 });

    await clickId(TEST_IDS.peopleAllowButton);
    await gate.request("/policy").json({ ...rules({ approvers: [CAROL, ALICE] }), policy_seq: 5 });
    const post = gate.request("/proposals", "POST");
    const body = post.body as { action: { type: string; policy: PolicyDocument } };
    expect(body.action.type).toBe("policy.change");
    expect(body.action.policy.release.approvers).toEqual([CAROL, ALICE, BOB]);
    await post.json({ proposal_id: NEXT, approve_url: `/proposals/${NEXT}` }, 201);
    expect(at().pathname).toBe(`/proposals/${NEXT}`);
  });

  it("S-276-3 asks before revoking somebody's last usable key, and only then", async () => {
    await gate.open("/people");
    const spare = key(bob, "Spare", { usable_after: "2026-12-29T12:00:00Z" });
    await answer([alice, bob], [key(alice, "KeyA"), key(bob, "KeyB"), spare]);
    const buttons = () =>
      findAll(gate.page, (e) => e.getAttribute("data-testid") === TEST_IDS.peopleRevokeButton);
    await gate.act(() => click(findAll(gate.page, (e) => e.getAttribute("aria-label") === "Show keys of bob")[0]!));
    expect(buttons()).toHaveLength(2);

    await gate.act(() => click(buttons()[0]!));
    expect(el(TEST_IDS.revokeKeyDialog).textContent).toContain("This is bob's last usable key.");
    expect(el(TEST_IDS.revokeKeyDialog).textContent).toContain("becomes usable at 2026-12-29 12:00 UTC");
    expect(gate.waiting("/keys/KeyB/revoke", "POST")).toHaveLength(0);
    // Somebody revokes the waiting key while the question is open.
    await gate.event("credential.revoked", (ms) => vi.advanceTimersByTimeAsync(ms));
    await answer([alice, bob], [key(alice, "KeyA"), key(bob, "KeyB")]);
    expect(el(TEST_IDS.revokeKeyDialog).textContent).toContain(
      "bob will need a new invite link that an admin approves",
    );
    await gate.event("credential.enrolled", (ms) => vi.advanceTimersByTimeAsync(ms));
    await answer([alice, bob], [key(alice, "KeyA"), key(bob, "KeyB"), spare]);
    await clickId(TEST_IDS.revokeKeyCancel);
    expect(byTestId(gate.page, TEST_IDS.revokeKeyDialog)).toBeNull();

    // The waiting key isn't the last usable one.
    await gate.act(() => click(buttons()[1]!));
    await gate.request("/keys/Spare/revoke", "POST").problem(500, "internal");

    await gate.act(() => click(buttons()[0]!));
    await clickId(TEST_IDS.revokeKeyConfirm);
    await gate
      .request("/keys/KeyB/revoke", "POST")
      .json({ proposal_id: NEXT, approve_url: `/proposals/${NEXT}` }, 201);
    expect(at().pathname).toBe(`/proposals/${NEXT}`);
  });
});
