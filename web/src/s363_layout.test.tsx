/**
 * S-363: one menu with plain names on the signed-in pages, and the hashes, ids
 * and raw fields that moved under a closed "Technical details". It drives the real App
 * with the good answers of readFactRows.ts.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CredentialSummary, PolicyView } from "./api/client";
import { parseRoute } from "./routes";
import { TEST_IDS } from "./testids";
import { FakeGate, PERSON_ID, SESSION } from "./testing/gate";
import { byTestId, click, findAll, visibleText, type MiniElement } from "./testing/miniDom";
import { ProblemAnswer } from "./testing/readFacts";
import { READ_FACT_ROWS, ROWS_NOW } from "./testing/readFactRows";

let gate: FakeGate;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: ROWS_NOW });
  gate = new FakeGate();
  gate.holdPeople = true;
  gate.holdEvents = true;
});
afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

/** Opens a route's page and answers every read well, or with `answers`. */
async function openLoaded(kind: string, answers: Record<string, unknown> = {}, caseName?: string): Promise<void> {
  const row = READ_FACT_ROWS[kind]!;
  const reads = (row.cases.find((one) => one.name === caseName) ?? row.cases[0]!).reads;
  await gate.open(row.path);
  for (let step = 0; step < 50 && gate.pending.length > 0; step++) {
    const next = gate.pending[0]!;
    const path = next.path.split("?")[0]!;
    const answer = answers[path] ?? (reads[next.path] ?? reads[path])?.answer;
    if (answer === undefined || answer instanceof ProblemAnswer) {
      throw new Error(`no good answer for ${next.path}`);
    }
    await next.json(answer);
  }
  expect(byTestId(gate.page, TEST_IDS[row.screenId]), `${kind} loaded`).not.toBeNull();
}

const links = (root: MiniElement) => findAll(root, (el) => el.tagName === "A");
const name = (el: MiniElement) => el.textContent.trim();
/** What the menu and the account links mark; the pull request tabs mark their own. */
const current = () =>
  [TEST_IDS.appNav, TEST_IDS.accountMenu]
    .map((id) => byTestId(gate.page, id)!)
    .flatMap((menu) => findAll(menu, (el) => el.getAttribute("aria-current") === "page"))
    .map(name);
const sections = (testId: string = TEST_IDS.technicalDetails) =>
  findAll(gate.page, (el) => el.getAttribute("data-testid") === testId);

/** The item each page marks as the current one. */
const CURRENT: Record<string, string> = {
  home: "Home",
  prs: "Pull requests",
  pr: "Pull requests",
  "release-request": "Pull requests",
  policy: "Rules",
  "policy-edit": "Rules",
  proposal: "Rules",
  people: "People",
  posture: "Status",
  audit: "Activity log",
  keys: "My keys",
  setup: "Setup",
};

describe("S-363-1 the menu on every signed-in page", () => {
  it("knows which item every signed-in route marks", () => {
    expect(Object.keys(CURRENT).sort()).toEqual(Object.keys(READ_FACT_ROWS).sort());
  });

  it.each(Object.entries(CURRENT))("%s shows the names and groups and marks %s", async (kind, item) => {
    await openLoaded(kind);
    const nav = byTestId(gate.page, TEST_IDS.appNav)!;
    expect(links(nav).map((el) => [name(el), el.getAttribute("href")])).toEqual([
      ["Home", "/"],
      ["Pull requests", "/prs"],
      ["Rules", "/policy"],
      ["People", "/people"],
      ["Status", "/posture"],
      ["Activity log", "/audit"],
    ]);
    const group = findAll(nav, (el) => el.getAttribute("role") === "group");
    expect(group).toHaveLength(1);
    expect(links(group[0]!).map(name)).toEqual(["Status", "Activity log"]);
    const label = findAll(nav, (el) => el.getAttribute("id") === group[0]!.getAttribute("aria-labelledby"));
    expect(label.map(name)).toEqual(["Gate"]);
    const account = byTestId(gate.page, TEST_IDS.accountMenu)!;
    expect(links(account).map((el) => [name(el), el.getAttribute("href")])).toEqual([
      ["My keys", "/keys"],
      ["Setup", "/setup"],
    ]);
    expect(byTestId(gate.page, TEST_IDS.signOutButton)).not.toBeNull();
    expect(current()).toEqual([item]);
  });

  it("marks nothing on an unknown page and offers Setup only to admins", async () => {
    await gate.open("/nope", {
      session: { ...SESSION, person: { ...SESSION.person, roles: ["member"] } },
    });
    expect(current()).toEqual([]);
    expect(links(byTestId(gate.page, TEST_IDS.accountMenu)!).map(name)).toEqual(["My keys"]);
  });

  it("keeps the setup page plain until the rules list a repo, and when they can't be read", async () => {
    await gate.open("/setup");
    expect(byTestId(gate.page, TEST_IDS.appNav)).toBeNull();
    await gate.request("/policy").problem(500, "internal");
    expect(byTestId(gate.page, TEST_IDS.appNav)).toBeNull();
    expect(byTestId(gate.page, TEST_IDS.accountMenu)).not.toBeNull();
  });
});

const AAGUID = "01020304050607080102030405060708";
const HASH = "a".repeat(64);

/** The rules of the row, with an admin list and an allowlist to look for. */
function rules(): PolicyView {
  const view = READ_FACT_ROWS.policy!.cases[0]!.reads["/policy"]!.answer as PolicyView;
  return {
    ...view,
    policy_seq: 4711,
    policy: {
      ...view.policy,
      governance: { ...view.policy.governance, admins: [PERSON_ID] },
      release: { ...view.policy.release, aaguids: [AAGUID] },
    },
  };
}

const KEY = (READ_FACT_ROWS.keys!.cases[1]!.reads["/keys"]!.answer as { items: CredentialSummary[] }).items[0]!;
const TWO_KEYS = {
  items: [
    { ...KEY, sign_count: 4242 },
    { ...KEY, credential_id: "KeyTwo", backup_eligible: true, enrolled_at: "2026-12-21T12:00:00Z" },
  ],
  next_cursor: null,
};
const PEOPLE = { items: [{ person_id: PERSON_ID, github_login: "alice", roles: ["admin"] }], next_cursor: null };

/** Each value is in a closed section and nowhere a person sees before opening it. */
function expectTucked(values: string[]): void {
  const found = sections();
  expect(found).toHaveLength(1);
  const [section] = found;
  expect(section!.hasAttribute("open")).toBe(false);
  expect(findAll(section!, (el) => el.tagName === "SUMMARY").map(name)).toEqual(["Technical details"]);
  const shown = visibleText(gate.page);
  for (const value of values) {
    expect(section!.textContent, value).toContain(value);
    expect(shown, value).not.toContain(value);
  }
  section!.setAttribute("open", "");
  const opened = visibleText(gate.page);
  for (const value of values) {
    expect(opened, value).toContain(value);
  }
}

describe("S-363-2 hashes, ids and raw fields are under a closed Technical details", () => {
  it("Rules: fingerprint, version, person ids and AAGUIDs, with names in view", async () => {
    await openLoaded("policy", { "/policy": rules(), "/people": PEOPLE });
    const shown = visibleText(gate.page).split("\n");
    expect(shown.filter((line) => line === "alice")).toHaveLength(2);
    expect(shown).toContain("Only the 1 model listed under Technical details");
    expectTucked([HASH, "4711", PERSON_ID, AAGUID]);
  });

  it("Edit rules: the version the form is based on", async () => {
    await openLoaded("policy-edit", { "/policy": rules() });
    expectTucked([HASH, "4711"]);
  });

  it("Status: fingerprint, version, person ids and AAGUIDs, with names in view", async () => {
    await openLoaded("posture", { "/policy": rules(), "/people": PEOPLE });
    expect(visibleText(gate.page).split("\n").filter((line) => line === "alice")).toHaveLength(2);
    expectTucked([HASH, "4711", PERSON_ID, AAGUID]);
  });

  it("Status: says how many people while names are missing, never a raw id", async () => {
    await gate.open("/posture");
    await gate.request("/policy").json(rules());
    expect(visibleText(gate.page).split("\n").filter((line) => line === "1 person")).toHaveLength(2);
    await gate.request("/people").problem(500, "internal");
    expect(visibleText(gate.page)).not.toContain("per_");
    expect(visibleText(gate.page).split("\n").filter((line) => line === "1 person")).toHaveLength(2);
  });

  it("My keys: each key's raw fields, under the name its Revoke button uses", async () => {
    await openLoaded("keys", { "/keys": TWO_KEYS });
    const labels = [
      "Hardware or device key, added 2026-12-20T12:00:00Z",
      "Synced passkey, added 2026-12-21T12:00:00Z",
    ];
    expect(
      findAll(gate.page, (el) => el.getAttribute("data-testid") === TEST_IDS.keysRevokeButton).map((el) =>
        el.getAttribute("aria-label"),
      ),
    ).toEqual(labels.map((label) => `Revoke key: ${label}`));
    expectTucked(["KeyOne", "KeyTwo", AAGUID, "ES256", "4242", ...labels]);
  });

  it("People: the credential ids of an opened row", async () => {
    await openLoaded("people", { "/keys": TWO_KEYS });
    expect(sections()).toHaveLength(0);
    await gate.act(() => click(byTestId(gate.page, TEST_IDS.peopleKeysButton)));
    expect(
      findAll(gate.page, (el) => el.getAttribute("data-testid") === TEST_IDS.peopleRevokeButton).map((el) =>
        el.getAttribute("aria-label"),
      ),
    ).toEqual([
      "Revoke key of alice: Hardware or device key, added 2026-12-20T12:00:00Z",
      "Revoke key of alice: Synced passkey, added 2026-12-21T12:00:00Z",
    ]);
    expectTucked(["KeyOne", "KeyTwo", AAGUID]);
  });

  it.each(["policy", "policy-edit", "posture"])("%s: a failed read shows its error and no section", async (kind) => {
    await gate.open(READ_FACT_ROWS[kind]!.path);
    expect(sections()).toHaveLength(0);
    await gate.request("/policy").problem(500, "internal");
    expect(byTestId(gate.page, TEST_IDS.errorBanner)).not.toBeNull();
    expect(sections()).toHaveLength(0);
  });
});

describe("S-363-2 what a person signs stays in view", () => {
  it("Approve a change: every signed field and value in the confirmation, and on the page", async () => {
    await openLoaded("proposal");
    const proposal = READ_FACT_ROWS.proposal!.cases[0]!.reads[READ_FACT_ROWS.proposal!.path]!.answer as {
      proposal_id: string;
      digest: string;
      display: string;
      action: Record<string, unknown>;
    };
    const page = visibleText(gate.page);
    for (const value of ["Change the rules", "checks.ci-workflow-edits.rule", "Old value (full)"]) {
      expect(page, value).toContain(value);
    }
    const technical = sections()[0]!.textContent;
    await gate.act(() => click(byTestId(gate.page, TEST_IDS.proposalApproveButton)));
    const signs = byTestId(gate.page, TEST_IDS.keyConfirmationSigns)!;
    expect(visibleText(gate.page)).toContain("Exactly what your key signs");
    for (const [where, text] of [["page", technical], ["confirmation", signs.textContent]] as const) {
      expect(text, where).toContain(proposal.digest);
      expect(text, where).toContain(proposal.display);
      for (const [field, value] of Object.entries(proposal.action)) {
        expect(text, `${where} ${field}`).toContain(field);
        expect(text, `${where} ${field}`).toContain(String(value));
      }
    }
    expect(technical).toContain(`"base_policy_hash": "${HASH}"`);
    expect(technical).toContain(proposal.proposal_id);
  });

  it("Approve a change: the warning about a last key", async () => {
    await openLoaded("proposal", {}, "revoke a key");
    const shown = visibleText(gate.page);
    expect(shown).toContain("This is your last usable key.");
    expect(sections()[0]!.textContent).toContain("KeyOne");
  });

  it("Release: digest, display text and exact fields", async () => {
    await openLoaded("release-request");
    const shown = visibleText(gate.page);
    const request = READ_FACT_ROWS["release-request"]!.cases[0]!.reads[READ_FACT_ROWS["release-request"]!.path]!
      .answer as { digest: string; display: string; action: Record<string, unknown> };
    expect(shown).toContain(request.digest);
    for (const line of request.display.split("\n")) {
      expect(shown).toContain(line.trim());
    }
    for (const [field, value] of Object.entries(request.action)) {
      // Without denies there is nothing in it, and it isn't part of what is signed.
      if (field === "overrules" && value === "") continue;
      expect(shown, field).toContain(field);
      expect(shown, field).toContain(String(value));
    }
  });
});

describe("S-363-3 links that worked still work", () => {
  it.each([
    ["/", "home"],
    ["/holds", "prs"],
    ["/prs", "prs"],
    ["/prs/acme/app/12", "pr"],
    ["/people", "people"],
    ["/policy", "policy"],
    ["/policy/edit", "policy-edit"],
    ["/posture", "posture"],
    ["/audit", "audit"],
    ["/keys", "keys"],
    ["/setup", "setup"],
    [`/release-requests/rrq_${"b".repeat(32)}`, "release-request"],
    [`/proposals/prp_${"a".repeat(32)}`, "proposal"],
    ["/sign-in", "sign-in"],
    ["/enroll", "enroll"],
    ["/enroll/github/callback", "enroll-callback"],
    ["/create-organization", "create-organization"],
  ])("%s opens %s", (path, kind) => {
    expect(parseRoute(path).kind).toBe(kind);
  });
});
