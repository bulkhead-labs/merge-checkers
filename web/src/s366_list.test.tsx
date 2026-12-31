/**
 * S-366: the one pull request list. Section 4's state table, section 5's exact
 * sentences, the list's states from section 8, and the old Holds and PRs screen
 * cases, all against the real App and PullRequestsScreen.
 */
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PolicyView, PRSummary } from "./api/client";
import { LIVE_UNHEALTHY_MESSAGE, LIVE_OFF_MESSAGE } from "./components/LiveStatus";
import { PRRow } from "./components/PRRow";
import { plain } from "./lib/decisionbox";
import { prDetailPath, shortId, shortSha } from "./lib/prpaths";
import { classifyRow, PR_BADGE_LABELS } from "./lib/prlist";
import { policyKinds, rowReason, type PolicyKinds } from "./lib/prwords";
import { PullRequestsScreen } from "./screens/PullRequests";
import { TEST_IDS } from "./testids";
import { FakeGate, PERSON_ID, SESSION, flush } from "./testing/gate";
import {
  buttonNamed,
  byTestId,
  click,
  findAll,
  miniWindow,
  visibleText,
} from "./testing/miniDom";
import { prSummary } from "./testing/prSummary";

const HASH = "p".repeat(64);
const OTHER_HASH = "q".repeat(64);
const ALICE = "per_" + "a".repeat(32);
const BOB = "per_" + "b".repeat(32);
const CAROL = "per_" + "c".repeat(32);
const NAMES = { [ALICE]: "alice", [BOB]: "bob", [CAROL]: "carol" };
const PEOPLE = {
  items: [
    { person_id: ALICE, github_login: "alice", roles: ["admin"] },
    { person_id: BOB, github_login: "bob", roles: ["member"] },
    { person_id: CAROL, github_login: "carol", roles: ["member"] },
  ],
};

function policyView(
  checks: PolicyView["policy"]["checks"] = [
    { id: "ai-1", kind: "llm", mode: "required", weight: 1, class_weights: null },
    { id: "rule-1", mode: "required", weight: 1, class_weights: null },
    { id: "ai-2", kind: "llm", mode: "required", weight: 1, class_weights: null },
  ],
  hash = HASH,
): PolicyView {
  return {
    policy_hash: hash,
    policy_seq: 1,
    policy: {
      checks,
      thresholds: {
        ordinary: { hold: 1, pass: 2 },
        sensitive: { hold: 1, pass: 2 },
        privileged: { hold: 1, pass: 4 },
      },
      class_paths: {},
      repos: [],
      governance: { admins: [ALICE], admin_quorum: 1 },
      release: {
        required: 1,
        approvers: [ALICE],
        allow_initiators: true,
        allow_synced_passkeys: true,
        aaguids: null,
      },
    },
  };
}

const KINDS = policyKinds(policyView());
const RULE_KINDS = policyKinds(
  policyView([
    { id: "rule-1", mode: "required", weight: 1, class_weights: null },
    { id: "ci", mode: "required", weight: 1, class_weights: null },
  ]),
);

function row(overrides: Parameters<typeof prSummary>[0] = {}): PRSummary {
  return prSummary({
    owner: "acme",
    repo: "app",
    number: 1,
    title: "One",
    decision: { decision_id: "d".repeat(64), opened_seq: 1, policy_hash: HASH },
    ...overrides,
  });
}

function display(sentence: string): string {
  return sentence.replace(/`([^`]+)`/g, "$1");
}

function stripTags(html: string): string {
  return html
    .replace(/<[^>]*>/g, "")
    .replace(/&#x27;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function renderRow(item: PRSummary, policy: PolicyKinds | null = null, names: Record<string, string> | null = null) {
  const html = renderToStaticMarkup(
    <ul>
      <PRRow item={item} href={prDetailPath(item.owner, item.repo, item.number)} policy={policy} names={names} />
    </ul>,
  );
  return { html, text: stripTags(html) };
}

function renderList(props: Partial<Parameters<typeof PullRequestsScreen>[0]> = {}) {
  return renderToStaticMarkup(
    <PullRequestsScreen
      items={[]}
      nextCursor={null}
      needsCursor={null}
      loading={false}
      loadingMore={false}
      error={null}
      {...props}
    />,
  );
}

const ELSEWHERE =
  "The checks that count for this version were started for pull request #4, which had the same commit then. This row can't show their result.";
const DENIED_BY_ALICE = { people: [ALICE], needed: 1, reason: "Wait." };
const ONE_OF_TWO = { people: [BOB], needed: 2, reason: "Only one." };

/**
 * Another pull request holds the decision that counts (table row 1b). The row's own
 * decision is an old one, so whatever it says, the row claims no result.
 */
const decidedElsewhere = (
  [
    ["held", {}],
    ["pending", { decision: { status: "pending" } }],
    ["can't be released", { decision: { valid: false } }],
    ["passed", { passes: true, decision: { status: "approved", verdicts: [{ check: "a", kind: "pass" }] } }],
    ["released", { passes: true, released_by: [CAROL] }],
    ["checks still running", { passes: null, decision: { status: "deciding", recorded_seq: null } }],
    ["denied", { denied_by: DENIED_BY_ALICE, decision: { deny_state: "stops" } }],
    [
      "denied with hidden characters",
      { denied_by: { ...DENIED_BY_ALICE, reason: "wait\u202ehere" }, decision: { deny_state: "stops" } },
    ],
    [
      "denied by two",
      { denied_by: { people: [ALICE, BOB], needed: 2, reason: null }, decision: { deny_state: "stops" } },
    ],
    [
      "overruled",
      { passes: true, released_by: [CAROL], denied_by: DENIED_BY_ALICE, decision: { deny_state: "overruled" } },
    ],
    ["too few denies", { denied_by: ONE_OF_TWO, decision: { deny_state: "below" } }],
  ] as Array<[string, Parameters<typeof prSummary>[0]]>
).flatMap(([name, own]) => {
  // A deny is about a commit: this one after a rules change, an earlier one after a push.
  const denies: Record<string, [string, string]> = {
    denied: [" This commit was denied by alice: “Wait.”", " The version before was denied by alice."],
    "denied with hidden characters": [
      " This commit was denied by alice. Open it to read the reason.",
      " The version before was denied by alice.",
    ],
    "denied by two": [
      " This commit was denied by alice and bob.",
      " The version before was denied by alice and bob.",
    ],
    overruled: [" This commit was denied by alice: “Wait.”", " The version before was denied by alice."],
    "too few denies": [" 1 of 2 denies, by bob.", " The version before had 1 of 2 denies, by bob."],
  };
  return (["rules", "pull_request"] as const).map((outdated, index) => ({
    name: `row 1b ${outdated} changed, decided in another pull request, own decision ${name}`,
    item: row({ ...own, outdated_by: outdated, decided_in_pr: 4 }),
    names: NAMES,
    part: "waiting",
    badge: "unknown",
    sentence: ELSEWHERE + (denies[name]?.[index] ?? ""),
  }));
});

describe("S-366-1 the list's state table and sentences", () => {
  const heldAlone = () => row({ decision: { verdicts: [{ check: "rule-1", kind: "deny" }] } });
  const cases: Array<{
    name: string;
    item: PRSummary;
    policy?: PolicyKinds | null;
    names?: Record<string, string> | null;
    part: string;
    badge: string;
    sentence: string;
    review?: boolean;
  }> = [
    {
      name: "row 1 missing field",
      item: (() => {
        const bad = row();
        delete (bad as { outdated_by?: unknown }).outdated_by;
        return bad;
      })(),
      part: "waiting",
      badge: "unknown",
      sentence: "The gate's answer for this one is incomplete. Open it to see more.",
    },
    {
      name: "row 1 unknown deny_state",
      item: row({ decision: { deny_state: "maybe" as PRSummary["decision"]["deny_state"] } }),
      part: "waiting",
      badge: "unknown",
      sentence: "The gate's answer for this one is incomplete. Open it to see more.",
    },
    {
      name: "row 1 unknown outdated_by",
      item: row({ outdated_by: "branch" as PRSummary["outdated_by"] }),
      part: "waiting",
      badge: "unknown",
      sentence: "The gate's answer for this one is incomplete. Open it to see more.",
    },
    {
      name: "row 2 changed after the last decision",
      item: row({ outdated_by: "pull_request" }),
      part: "waiting",
      badge: "checking",
      sentence: "It changed after the last decision. Wait for the new checks.",
    },
    ...decidedElsewhere,
    {
      name: "row 1 missing decided_in_pr",
      item: row({ decided_in_pr: undefined }),
      part: "waiting",
      badge: "unknown",
      sentence: "The gate's answer for this one is incomplete. Open it to see more.",
    },
    {
      name: "row 2 with a deny before",
      item: row({
        outdated_by: "pull_request",
        decision: { deny_state: "stops" },
        denied_by: { people: [ALICE], needed: 1, reason: "Wait." },
      }),
      names: NAMES,
      part: "waiting",
      badge: "checking",
      sentence:
        "It changed after the last decision. Wait for the new checks. The version before was denied by alice.",
    },
    {
      name: "row 2 with names not loaded",
      item: row({
        outdated_by: "pull_request",
        decision: { deny_state: "stops" },
        denied_by: { people: [ALICE], needed: 1, reason: "Wait." },
      }),
      names: null,
      part: "waiting",
      badge: "checking",
      sentence:
        "It changed after the last decision. Wait for the new checks. The version before was denied by 1 person.",
    },
    {
      name: "row 3 denied by one",
      item: row({
        decision: { deny_state: "stops" },
        denied_by: { people: [ALICE], needed: 1, reason: "We need these tests." },
      }),
      names: NAMES,
      part: "decided",
      badge: "denied",
      sentence: "Denied by alice: “We need these tests.”",
    },
    {
      name: "row 3 denied reason with hidden characters",
      item: row({
        decision: { deny_state: "stops" },
        denied_by: { people: [ALICE], needed: 1, reason: "wait\u202ehere" },
      }),
      names: NAMES,
      part: "decided",
      badge: "denied",
      sentence: "Denied by alice. Open it to read the reason.",
    },
    {
      name: "row 3 denied by two",
      item: row({
        decision: { deny_state: "stops" },
        denied_by: { people: [ALICE, BOB], needed: 2, reason: null },
      }),
      names: NAMES,
      part: "decided",
      badge: "denied",
      sentence: "Denied by alice and bob.",
    },
    {
      name: "row 3 denied names not loaded",
      item: row({
        decision: { deny_state: "stops" },
        denied_by: { people: [ALICE, BOB], needed: 2, reason: null },
      }),
      names: null,
      part: "decided",
      badge: "denied",
      sentence: "Denied by 2 people.",
    },
    {
      name: "row 3 denied unknown person",
      item: row({
        decision: { deny_state: "stops" },
        denied_by: { people: ["per_" + "d".repeat(32)], needed: 1, reason: "No." },
      }),
      names: NAMES,
      part: "decided",
      badge: "denied",
      sentence: "Denied by Unknown person (per_dddd…): “No.”",
    },
    {
      name: "row 4 overruled",
      item: row({
        decision: { deny_state: "overruled" },
        denied_by: { people: [ALICE], needed: 1, reason: "Wait." },
        released_by: [CAROL],
      }),
      names: NAMES,
      part: "decided",
      badge: "released",
      sentence: "Released by carol, overruling a deny.",
    },
    {
      name: "row 4 overruled with no releaser",
      item: row({
        decision: { deny_state: "overruled" },
        denied_by: { people: [ALICE], needed: 1, reason: "Wait." },
        released_by: null,
      }),
      names: NAMES,
      part: "decided",
      badge: "released",
      sentence: "Released with a key, overruling a deny.",
    },
    {
      name: "row 5 deciding",
      item: row({
        passes: null,
        decision: {
          status: "deciding",
          recorded_seq: null,
          verdicts: [{ check: "rule-1", kind: "deny" }],
        },
      }),
      policy: KINDS,
      part: "waiting",
      badge: "checking",
      sentence: "Checks are still running. Rule `rule-1` found a problem.",
    },
    {
      name: "row 5 recorded_seq null",
      item: row({ passes: false, decision: { recorded_seq: null, verdicts: [] } }),
      part: "waiting",
      badge: "checking",
      sentence: "Checks are still running.",
    },
    {
      name: "row 6 released by one",
      item: row({ passes: true, released_by: [ALICE], decision: { status: "held" } }),
      names: NAMES,
      part: "decided",
      badge: "released",
      sentence: "Released by alice.",
    },
    {
      name: "row 6 released by two",
      item: row({ passes: true, released_by: [ALICE, CAROL], decision: { status: "pending" } }),
      names: NAMES,
      part: "decided",
      badge: "released",
      sentence: "Released by alice and carol.",
    },
    {
      name: "row 6 released by three, sorted by id",
      item: row({ passes: true, released_by: [ALICE, BOB, CAROL] }),
      names: { [ALICE]: "zoe", [BOB]: "amy", [CAROL]: "ken" },
      part: "decided",
      badge: "released",
      sentence: "Released by zoe, amy and ken.",
    },
    {
      name: "row 6 released with no releaser",
      item: row({ passes: true, released_by: null }),
      names: NAMES,
      part: "decided",
      badge: "released",
      sentence: "Released with a key.",
    },
    {
      name: "row 6 released names not loaded",
      item: row({ passes: true, released_by: [ALICE] }),
      names: null,
      part: "decided",
      badge: "released",
      sentence: "Released by 1 person.",
    },
    {
      name: "row 7 every check passed",
      item: row({
        passes: true,
        decision: { status: "approved", verdicts: [{ check: "a", kind: "pass" }, { check: "b", kind: "pass" }] },
      }),
      part: "decided",
      badge: "approved",
      sentence: "Every check passed.",
    },
    {
      name: "row 7 no verdicts",
      item: row({ passes: true, decision: { status: "approved", verdicts: [] } }),
      part: "decided",
      badge: "approved",
      sentence: "Passed.",
    },
    {
      name: "row 7 another verdict",
      item: row({
        passes: true,
        decision: {
          status: "approved",
          verdicts: [{ check: "ai-1", kind: "grey" }, { check: "rule-1", kind: "deny" }],
        },
      }),
      policy: KINDS,
      part: "decided",
      badge: "approved",
      sentence:
        "Passed, but not every check did. AI check `ai-1` wasn't sure. Rule `rule-1` found a problem.",
    },
    {
      name: "row 8 rules changed",
      item: row({
        outdated_by: "rules",
        decision: { status: "held", verdicts: [{ check: "rule-1", kind: "deny" }] },
      }),
      policy: RULE_KINDS,
      part: "waiting",
      badge: "held",
      sentence: "Rule `rule-1` found a problem. The rules have changed since. It has to be checked again first.",
    },
    {
      name: "row 8 rules changed with no objection",
      item: row({
        outdated_by: "rules",
        passes: false,
        decision: { status: "pending", verdicts: [{ check: "a", kind: "pass" }] },
      }),
      part: "waiting",
      badge: "held",
      sentence: "The rules have changed since. It has to be checked again first.",
    },
    {
      name: "row 9 needs a decision with check phrases",
      item: heldAlone(),
      policy: RULE_KINDS,
      part: "needs",
      badge: "held",
      sentence: "Rule `rule-1` found a problem.",
      review: true,
    },
    {
      name: "row 9 needs a decision with no check phrases",
      item: row({ decision: { verdicts: [{ check: "a", kind: "pass" }] } }),
      part: "needs",
      badge: "held",
      sentence: "The checks can't pass this on their own.",
      review: true,
    },
    {
      name: "row 9 decision cannot be released",
      item: row({ decision: { valid: false, verdicts: [] } }),
      part: "needs",
      badge: "held",
      sentence: "The gate can't accept a release for this decision. Open it to see why.",
      review: true,
    },
    {
      name: "row 9 incomplete checks still need a decision",
      item: row({ decision: { complete: false, verdicts: [] } }),
      part: "needs",
      badge: "held",
      sentence: "The checks can't pass this on their own.",
      review: true,
    },
    {
      name: "row 10 anything else",
      item: row({ passes: false, decision: { status: "approved", verdicts: [] } }),
      part: "waiting",
      badge: "unknown",
      sentence: "The gate's answer for this one is incomplete. Open it to see more.",
    },
    {
      name: "below adds the count, passed",
      item: row({
        passes: true,
        decision: { status: "approved", deny_state: "below", verdicts: [] },
        denied_by: { people: [BOB], needed: 2, reason: "Only one." },
      }),
      names: NAMES,
      part: "decided",
      badge: "approved",
      sentence: "Passed. 1 of 2 denies, by bob.",
    },
    {
      name: "below adds the count, held",
      item: row({
        decision: { deny_state: "below", verdicts: [{ check: "rule-1", kind: "deny" }] },
        denied_by: { people: [ALICE], needed: 2, reason: "Only one." },
      }),
      policy: RULE_KINDS,
      names: NAMES,
      part: "needs",
      badge: "held",
      sentence: "Rule `rule-1` found a problem. 1 of 2 denies, by alice.",
      review: true,
    },
    {
      name: "below with names not loaded",
      item: row({
        decision: { deny_state: "below", verdicts: [] },
        denied_by: { people: [ALICE, BOB], needed: 3, reason: null },
      }),
      names: null,
      part: "needs",
      badge: "held",
      sentence: "The checks can't pass this on their own. 2 of 3 denies, by 2 people.",
      review: true,
    },
  ];

  it.each(cases)("S-366-1 $name", ({ item, policy = null, names = null, part, badge, sentence, review }) => {
    const cls = classifyRow(item);
    expect(`${cls.part}/${cls.badge}`).toBe(`${part}/${badge}`);
    expect(plain(rowReason(item, policy, names))).toBe(sentence);
    const rendered = renderRow(item, policy, names);
    expect(rendered.text).toContain(display(sentence));
    expect(rendered.text).toContain(PR_BADGE_LABELS[cls.badge]);
    expect(rendered.html.includes(`aria-label="Review ${item.repo} #${item.number}"`)).toBe(Boolean(review));
    if (review) {
      expect(rendered.html).toContain(">Review</a>");
    } else {
      expect(rendered.html).not.toContain(">Review</a>");
    }
  });

  it.each(decidedElsewhere)("S-366-4 never says that nothing is left beside $name", ({ item }) => {
    // The other pull request has moved on and passed.
    const other = row({
      number: 4,
      title: "Four",
      passes: true,
      decision: { status: "approved", verdicts: [{ check: "a", kind: "pass" }] },
    });
    const html = renderList({ items: [item, other], names: NAMES });
    expect(html).not.toContain("Nothing needs a decision.");
    expect(stripTags(html)).toContain("Not decided yet, or unknown");
    // Without that row both are as before.
    const alone = renderList({ items: [row({ outdated_by: "pull_request" }), other], names: NAMES });
    expect(alone).toContain("Nothing needs a decision.");
    expect(stripTags(alone)).toContain("Not decided yet");
    expect(stripTags(alone)).not.toContain("or unknown");
    // A pull request without a decision of its own isn't listed, and the page says so.
    expect(stripTags(alone)).toContain("A pull request isn't listed until checks were started for it.");
  });

  it("S-366-1 names the check phrases with AI first, three at most, then a count", () => {
    const item = row({
      decision: {
        verdicts: [
          { check: "rule-1", kind: "grey" },
          { check: "ai-1", kind: "deny" },
          { check: "ai-2", kind: "error" },
          { check: "unknown-check", kind: "deny" },
        ],
      },
    });
    expect(plain(rowReason(item, KINDS))).toBe(
      "AI check `ai-1` found a problem. AI check `ai-2` couldn't finish. Rule `rule-1` wasn't sure. and 1 more.",
    );
  });

  it("S-366-1 words check kinds only on a matching policy hash, and check otherwise", () => {
    const item = row({
      decision: {
        verdicts: [{ check: "ai-1", kind: "deny" }, { check: "rule-1", kind: "error" }],
      },
    });
    expect(plain(rowReason(item, KINDS))).toBe(
      "AI check `ai-1` found a problem. Rule `rule-1` couldn't finish.",
    );
    expect(plain(rowReason(item, null))).toBe(
      "Check `ai-1` found a problem. Check `rule-1` couldn't finish.",
    );
    const otherPolicy = row({
      decision: { policy_hash: OTHER_HASH, verdicts: [{ check: "ai-1", kind: "deny" }] },
    });
    expect(plain(rowReason(otherPolicy, KINDS))).toBe("Check `ai-1` found a problem.");
  });

  it("S-366-1 keeps row words as untrusted text in bdi and escapes hostile values", () => {
    const hostile = '<script>alert(1)</script><img src=x onerror=alert(2)>';
    const item = row({
      title: hostile,
      decision: { deny_state: "stops" },
      denied_by: { people: [ALICE], needed: 1, reason: hostile },
    });
    const rendered = renderRow(item, null, { [ALICE]: hostile });
    expect(rendered.html).not.toContain("<script>");
    expect(rendered.html).not.toContain("<img");
    expect(rendered.html).toContain("&lt;script&gt;");
    expect(rendered.text).toContain(`Denied by ${hostile}: “${hostile}”`);
  });

  it("S-366-1 shows the row title link, repo and number, badge, sentence, and Review only when needed", () => {
    const needs = renderRow(row({ title: "Edit CI" }), RULE_KINDS, NAMES);
    expect(needs.html).toContain('href="/prs/acme/app/1"');
    expect(needs.html).toContain("app #1");
    expect(needs.html).toContain("Edit CI");
    expect(needs.html).toContain(">Held<");
    expect(needs.html).toContain('data-testid="pr-row-reason"');
    expect(needs.html).toContain('aria-label="Review app #1"');
    expect(needs.html).toContain(">Review</a>");
    const decided = renderRow(
      row({ passes: true, decision: { status: "approved", verdicts: [] } }),
      RULE_KINDS,
      NAMES,
    );
    expect(decided.html).toContain(">Passed<");
    expect(decided.html).toContain("Passed.");
    expect(decided.html).not.toContain(">Review</a>");
  });

  it("S-366-1 falls back to a plain title only for a null or empty title", () => {
    expect(row({ title: null }).title).toBeNull();
    expect(renderRow(row({ title: null })).text).toContain("Pull request #1");
    expect(renderRow(row({ title: "" })).text).toContain("Pull request #1");
    expect(shortSha("0123456789abcdef")).toBe("0123456");
    expect(shortSha("abc")).toBe("abc");
    expect(shortId("1234567890abcdef")).toBe("1234567890ab");
    expect(prDetailPath("acme", "app", 7)).toBe("/prs/acme/app/7");
  });
});

describe("S-366-2 a row held by an AI check never says denied or deny", () => {
  it("S-366-2 uses found a problem and no deny word in the row", () => {
    const item = row({
      decision: { verdicts: [{ check: "ai-1", kind: "deny" }] },
    });
    expect(classifyRow(item).part).toBe("needs");
    const rendered = renderRow(item, KINDS, NAMES);
    expect(rendered.text).toContain("AI check ai-1 found a problem.");
    expect(rendered.text.toLowerCase()).not.toMatch(/deny|denied/);
    expect(rendered.html.toLowerCase()).not.toMatch(/deny|denied/);
  });
});

let gate: FakeGate;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: Date.UTC(2026, 11, 28, 12) });
  gate = new FakeGate();
});
afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const event = (type = "decision.recorded") => gate.event(type, (ms) => vi.advanceTimersByTimeAsync(ms));
const withPolicy = async (view: PolicyView | null = policyView()) => {
  for (const request of gate.waiting("/policy")) {
    await (view ? request.json(view) : request.problem(404, "not_found"));
  }
};
const withPeople = async (answer: unknown = PEOPLE) => {
  for (const request of gate.waiting("/people")) {
    await request.json(answer);
  }
};
const page = (items: PRSummary[], next: string | null = null) => ({ items, next_cursor: next });
const titles = () =>
  findAll(byTestId(gate.page, TEST_IDS.prs)!, (el) => el.getAttribute("class") === "pr-row-name").map(
    (el) => el.textContent?.trim() ?? "",
  );
const textOf = (id: string) => {
  const el = byTestId(gate.page, id);
  return el ? visibleText(el, { buttons: false }) : null;
};
const allText = () => visibleText(gate.page);
const pathname = () => (miniWindow.location as unknown as { pathname: string }).pathname;

async function openList(
  all: PRSummary[],
  needs: PRSummary[],
  options: {
    nextAll?: string | null;
    nextNeeds?: string | null;
    policy?: PolicyView | null;
    holdPeople?: boolean;
    people?: unknown;
    answerPolicy?: boolean;
  } = {},
) {
  if (options.holdPeople) {
    gate.holdPeople = true;
  }
  await gate.open("/prs");
  await gate.request("/prs").json(page(all, options.nextAll ?? null));
  await gate.request("/prs?status=needs_release").json(page(needs, options.nextNeeds ?? null));
  if (options.answerPolicy !== false) {
    await withPolicy(options.policy === undefined ? policyView() : options.policy);
  }
  if (options.holdPeople) {
    if (options.people !== undefined) {
      await withPeople(options.people);
    }
  }
}

async function resetGate() {
  await gate.close();
  gate = new FakeGate();
}

describe("S-366-3 /holds opens the one list", () => {
  it("S-366-3 /holds opens the list at /prs and Back doesn't return to /holds", async () => {
    await gate.open("/policy");
    await withPolicy();
    await gate.act(() => {
      miniWindow.history.pushState({}, "", "/holds");
      miniWindow.history.go(0);
    });
    expect(pathname()).toBe("/prs");
    await gate.request("/prs").json(page([]));
    await gate.request("/prs?status=needs_release").json(page([]));
    await withPolicy();
    expect(byTestId(gate.page, TEST_IDS.prs)).not.toBeNull();
    expect(byTestId(gate.page, TEST_IDS.prsEmpty)?.textContent).toContain(
      "No pull requests with a decision yet.",
    );
    await gate.act(() => miniWindow.history.go(-1));
    expect(pathname()).not.toBe("/holds");
  });

  it.each(["first read", "second read"])("S-366-3b a 401 on the %s signs in and returns to /prs", async (which) => {
    await gate.open("/prs");
    if (which === "first read") {
      await gate.request("/prs").problem(401, "unauthenticated");
    } else {
      await gate.request("/prs").json(page([]));
      await gate.request("/prs?status=needs_release").problem(401, "unauthenticated");
    }
    await withPolicy();
    expect(byTestId(gate.page, TEST_IDS.signInButton)).not.toBeNull();
    expect(pathname()).toBe("/prs");
    await gate.act(() => click(byTestId(gate.page, TEST_IDS.signInButton)));
    await gate.request("/auth/sign-in/begin", "POST").json({ options: {} });
    await gate.request("/auth/sign-in/finish", "POST").json(SESSION);
    expect(pathname()).toBe("/prs");
    expect(gate.waiting("/prs").length).toBeGreaterThan(0);
  });
});

describe("S-366-4 loading and failed reads", () => {
  it("S-366-4a shows the loading line with no parts and no empty line", () => {
    const html = renderList({ items: null, loading: true });
    expect(html).toContain(TEST_IDS.prsLoading);
    expect(html).toContain("Loading pull requests…");
    expect(html).not.toContain(`data-testid="${TEST_IDS.prs}"`);
    expect(html).not.toContain(`data-testid="${TEST_IDS.prsNeeds}"`);
    expect(html).not.toContain(`data-testid="${TEST_IDS.prsDecided}"`);
    expect(html).not.toContain("Nothing needs a decision.");
    expect(html).not.toContain("No pull requests with a decision yet.");
  });

  it("S-366-4b shows only the error banner when the first read fails, and never nothing needs a decision", async () => {
    await gate.open("/prs");
    await gate.request("/prs").problem(500, "internal");
    await withPolicy();
    expect(byTestId(gate.page, TEST_IDS.errorBanner)?.textContent).toContain("The gate had an error.");
    expect(byTestId(gate.page, TEST_IDS.prs)).toBeNull();
    expect(byTestId(gate.page, TEST_IDS.prsNeeds)).toBeNull();
    expect(byTestId(gate.page, TEST_IDS.prsDecided)).toBeNull();
    expect(allText()).not.toContain("Nothing needs a decision.");
    expect(allText()).not.toContain("No pull requests with a decision yet.");
    expect(gate.waiting("/prs?status=needs_release")).toHaveLength(0);
  });

  it("S-366-4c shows only the error banner when the second read fails", async () => {
    await gate.open("/prs");
    await gate.request("/prs").json(page([row()]));
    await gate.request("/prs?status=needs_release").problem(500, "internal");
    await withPolicy();
    expect(byTestId(gate.page, TEST_IDS.errorBanner)?.textContent).toContain("The gate had an error.");
    expect(byTestId(gate.page, TEST_IDS.prs)).toBeNull();
    expect(allText()).not.toContain("Nothing needs a decision.");
    expect(allText()).not.toContain("No pull requests with a decision yet.");
    expect(allText()).not.toContain("One");
  });

  it("S-366-4d keeps the rows, banner and stale note on a failed Refresh, and drops the empty Needs line", async () => {
    await openList([row({ title: "Decided one", passes: true, decision: { status: "approved", verdicts: [] } })], []);
    expect(byTestId(gate.page, TEST_IDS.prsNeedsEmpty)?.textContent).toContain("Nothing needs a decision.");
    expect(titles()).toEqual(["Decided one"]);

    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    await gate.request("/prs").problem(500, "internal");
    await withPolicy();
    expect(titles()).toEqual(["Decided one"]);
    expect(byTestId(gate.page, TEST_IDS.errorBanner)?.textContent).toContain("The gate had an error.");
    expect(byTestId(gate.page, TEST_IDS.staleNote)).not.toBeNull();
    expect(byTestId(gate.page, TEST_IDS.prs)).not.toBeNull();
    expect(allText()).not.toContain("Nothing needs a decision.");

    await event("decision.recorded");
    await gate.request("/prs").problem(500, "internal");
    await withPolicy();
    expect(titles()).toEqual(["Decided one"]);
    expect(byTestId(gate.page, TEST_IDS.errorBanner)).not.toBeNull();
    expect(byTestId(gate.page, TEST_IDS.staleNote)).not.toBeNull();
    expect(allText()).not.toContain("Nothing needs a decision.");

    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    await gate.request("/prs").json(page([row({ title: "Fresh", passes: true, decision: { status: "approved", verdicts: [] } })]));
    await gate.request("/prs?status=needs_release").json(page([]));
    await withPolicy();
    expect(titles()).toEqual(["Fresh"]);
    expect(byTestId(gate.page, TEST_IDS.errorBanner)).toBeNull();
    expect(byTestId(gate.page, TEST_IDS.staleNote)).toBeNull();
    expect(byTestId(gate.page, TEST_IDS.prsNeedsEmpty)?.textContent).toContain("Nothing needs a decision.");
  });

  it("S-366-4d with a cursor left says none in the part loaded so far", () => {
    const html = renderList({
      items: [row({ passes: true, decision: { status: "approved", verdicts: [] } })],
      needsCursor: "more",
    });
    expect(html).toContain("None in the part loaded so far. Use Load more to see the rest.");
    expect(html).not.toContain("Nothing needs a decision.");
  });
});

describe("S-366-5 late answers and restarts", () => {
  it("S-366-5a an older answer that comes late changes nothing", async () => {
    await openList([row({ title: "First" })], [row({ title: "First" })]);
    expect(titles()).toEqual(["First"]);
    await event("decision.recorded");
    const older = gate.request("/prs");
    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    const newer = gate.waiting("/prs").find((request) => request !== older)!;
    await newer.json(page([row({ title: "Newer" })]));
    await gate.request("/prs?status=needs_release").json(page([row({ title: "Newer" })]));
    await withPolicy();
    expect(titles()).toEqual(["Newer"]);
    await older.json(page([row({ title: "Older" })]));
    expect(titles()).toEqual(["Newer"]);
    // If a new reread follows the stale one, it also shows the newer answer.
    for (let i = 0; i < 4; i++) {
      await withPolicy();
      const all = gate.waiting("/prs")[0];
      if (all) {
        await all.json(page([row({ title: "Newer" })]));
        continue;
      }
      const needs = gate.waiting("/prs?status=needs_release")[0];
      if (needs) {
        await needs.json(page([row({ title: "Newer" })]));
        continue;
      }
      break;
    }
    expect(titles()).toEqual(["Newer"]);
  });

  it("S-366-5b recovers on Refresh after a gate restart, and after live feed refetches", async () => {
    await openList([row({ title: "Before" })], [row({ title: "Before" })]);
    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    await gate.request("/prs").problem(500, "internal");
    await withPolicy();
    expect(byTestId(gate.page, TEST_IDS.errorBanner)).not.toBeNull();
    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    await gate.request("/prs").json(page([row({ title: "After" })]));
    await gate.request("/prs?status=needs_release").json(page([row({ title: "After" })]));
    await withPolicy();
    expect(titles()).toEqual(["After"]);
    expect(byTestId(gate.page, TEST_IDS.errorBanner)).toBeNull();
    expect(byTestId(gate.page, TEST_IDS.staleNote)).toBeNull();

    await event("decision.recorded");
    await gate.request("/prs").problem(500, "internal");
    await withPolicy();
    expect(byTestId(gate.page, TEST_IDS.staleNote)).not.toBeNull();
    await event("decision.recorded");
    await gate.request("/prs").json(page([row({ title: "Live" })]));
    await gate.request("/prs?status=needs_release").json(page([row({ title: "Live" })]));
    await withPolicy();
    expect(titles()).toEqual(["Live"]);
    expect(byTestId(gate.page, TEST_IDS.staleNote)).toBeNull();
  });
});

describe("S-366-6 Load more", () => {
  it("S-366-6a shows Loading more with the button off and the rows stay", async () => {
    await openList([row({ title: "One" })], [row({ title: "One" })], { nextAll: "a1", nextNeeds: "n1" });
    const button = () => byTestId(gate.page, TEST_IDS.prsLoadMoreButton)!;
    expect(button().textContent).toBe("Load more");
    await gate.act(() => click(button()));
    expect(button().textContent).toBe("Loading more…");
    expect(button().hasAttribute("disabled")).toBe(true);
    expect(titles()).toEqual(["One"]);
    expect(gate.waiting("/prs?cursor=a1")).toHaveLength(1);
    await gate.request("/prs?cursor=a1").json(page([row({ number: 2, title: "Two", decision: { opened_seq: 0 } })], null));
    await gate.request("/prs?status=needs_release&cursor=n1").json(page([], null));
    expect(titles()).toEqual(["One", "Two"]);
    expect(byTestId(gate.page, TEST_IDS.prsLoadMoreButton)).toBeNull();
  });

  it("S-366-6b drops both pages when one fails, keeps rows and button, and pressing again works", async () => {
    await openList([row({ title: "One" })], [row({ title: "One" })], { nextAll: "a1", nextNeeds: "n1" });
    await gate.act(() => click(byTestId(gate.page, TEST_IDS.prsLoadMoreButton)!));
    await gate.request("/prs?cursor=a1").json(page([row({ number: 2, title: "Two" })]));
    await gate.request("/prs?status=needs_release&cursor=n1").problem(500, "internal");
    expect(titles()).toEqual(["One"]);
    expect(byTestId(gate.page, TEST_IDS.errorBanner)?.textContent).toContain("The gate had an error.");
    expect(byTestId(gate.page, TEST_IDS.prsLoadMoreButton)).not.toBeNull();
    const retry = byTestId(gate.page, TEST_IDS.prsLoadMoreButton)!;
    expect(retry.hasAttribute("disabled")).toBe(false);

    await gate.act(() => click(retry));
    await gate.request("/prs?cursor=a1").json(page([row({ number: 2, title: "Two" })]));
    await gate.request("/prs?status=needs_release&cursor=n1").json(page([], null));
    expect(titles()).toEqual(["One", "Two"]);
    expect(byTestId(gate.page, TEST_IDS.errorBanner)).toBeNull();
  });

  it("S-366-6c a newer page replaces the row on screen and an overlapping live update doesn't turn it back", async () => {
    await openList([row({ title: "Old" })], [row({ title: "Old" })], { nextAll: "a1", nextNeeds: null });
    await gate.act(() => click(byTestId(gate.page, TEST_IDS.prsLoadMoreButton)!));
    await gate.request("/prs?cursor=a1").json(page([row({ title: "New" })]));
    expect(titles()).toEqual(["New"]);

    await event("decision.recorded");
    const live = gate.request("/prs");
    await live.json(page([row({ title: "New" })]));
    await gate.request("/prs?status=needs_release").json(page([row({ title: "New" })]));
    expect(titles()).toEqual(["New"]);
  });

  it("S-366-6d goes on after a gate restart because cursors are positions in the log", async () => {
    await openList([row({ title: "One" })], [row({ title: "One" })], { nextAll: "a1", nextNeeds: null });
    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    await gate.request("/prs").problem(500, "internal");
    await withPolicy();
    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    await gate.request("/prs").json(page([row({ title: "One" })], "a1"));
    await gate.request("/prs?status=needs_release").json(page([row({ title: "One" })], null));
    await withPolicy();
    await gate.act(() => click(byTestId(gate.page, TEST_IDS.prsLoadMoreButton)!));
    expect(gate.waiting("/prs?cursor=a1")).toHaveLength(1);
    await gate.request("/prs?cursor=a1").json(page([row({ number: 2, title: "Two" })]));
    expect(titles()).toEqual(["One", "Two"]);
  });
});

describe("S-366-7 rules (check kinds)", () => {
  it("S-366-7a says Check while the policy is pending or failed, and Rule once it matches", async () => {
    gate.holdPeople = true;
    await gate.open("/prs");
    await gate.request("/prs").json(page([row({ decision: { verdicts: [{ check: "rule-1", kind: "deny" }] } })]));
    await gate.request("/prs?status=needs_release").json(page([]));
    expect(textOf(TEST_IDS.prRowReason)).toBe("Check rule-1 found a problem.");
    await withPolicy(policyView());
    expect(textOf(TEST_IDS.prRowReason)).toBe("Rule rule-1 found a problem.");
  });

  it("S-366-7b uses kinds only when the policy hash equals the row's, and keeps known kinds on a failed refresh", async () => {
    const matching = row({
      decision: { policy_hash: HASH, verdicts: [{ check: "rule-1", kind: "deny" }] },
    });
    const other = row({
      number: 2,
      title: "Other policy",
      decision: { policy_hash: OTHER_HASH, verdicts: [{ check: "rule-1", kind: "deny" }] },
    });
    await openList([matching, other], [matching, other], { policy: policyView() });
    expect(allText()).toContain("Rule rule-1 found a problem.");
    expect(allText()).toContain("Check rule-1 found a problem.");

    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    await gate.request("/prs").json(page([matching, other]));
    await gate.request("/prs?status=needs_release").json(page([matching, other]));
    for (const request of gate.waiting("/policy")) {
      await request.problem(500, "internal");
    }
    expect(allText()).toContain("Rule rule-1 found a problem.");
  });
});

describe("S-366-8 people's names", () => {
  const released = () => row({ passes: true, released_by: [ALICE] });

  it("S-366-8a shows how many until the names answer, then the name", async () => {
    gate.holdPeople = true;
    await gate.open("/prs");
    await gate.request("/prs").json(page([released()]));
    await gate.request("/prs?status=needs_release").json(page([]));
    await withPolicy();
    expect(textOf(TEST_IDS.prRowReason)).toBe("Released by 1 person.");
    await withPeople(PEOPLE);
    expect(textOf(TEST_IDS.prRowReason)).toBe("Released by alice.");
  });

  it("S-366-8b keeps the known names on a failed refresh, and says how many after a failed first load", async () => {
    await openList([released()], [], { holdPeople: true, people: PEOPLE });
    expect(textOf(TEST_IDS.prRowReason)).toBe("Released by alice.");
    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    await gate.request("/prs").json(page([released()]));
    await gate.request("/prs?status=needs_release").json(page([]));
    await gate.request("/people").problem(500, "internal");
    await withPolicy();
    expect(textOf(TEST_IDS.prRowReason)).toBe("Released by alice.");

    await resetGate();
    await openList([released()], [], { holdPeople: true, people: PEOPLE });
    await resetGate();
    gate.holdPeople = true;
    await gate.open("/prs");
    await gate.request("/prs").json(page([released()]));
    await gate.request("/prs?status=needs_release").json(page([]));
    await gate.request("/people").problem(500, "internal");
    await withPolicy();
    expect(textOf(TEST_IDS.prRowReason)).toBe("Released by 1 person.");
  });

  it("S-366-8c says Unknown person until the names are reread", async () => {
    await openList([row({ passes: true, released_by: [CAROL] })], [], {
      holdPeople: true,
      people: { items: PEOPLE.items.filter((person) => person.person_id !== CAROL) },
    });
    expect(textOf(TEST_IDS.prRowReason)).toBe("Released by Unknown person (per_cccc…).");
    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    await gate.request("/prs").json(page([row({ passes: true, released_by: [CAROL] })]));
    await gate.request("/prs?status=needs_release").json(page([]));
    await gate.request("/people").json({
      items: [...PEOPLE.items, { person_id: CAROL, github_login: "carol", roles: ["member"] }],
    });
    await withPolicy();
    expect(textOf(TEST_IDS.prRowReason)).toBe("Released by carol.");
  });
});

describe("S-366-9 live feed states", () => {
  it("S-366-9a shows connecting, off and the unhealthy warning word for word", async () => {
    await openList([], []);
    const live = () => byTestId(gate.page, TEST_IDS.liveStatus)!;
    expect(live().textContent).toBe("Connecting to live updates…");
    await gate.feedError("internal");
    expect(live().textContent).toBe(LIVE_OFF_MESSAGE);
    await resetGate();
    await openList([], []);
    await gate.feedError("chain_invalid");
    expect(byTestId(gate.page, TEST_IDS.liveStatus)!.textContent).toBe(LIVE_UNHEALTHY_MESSAGE);
  });

  it("S-366-9b reconnects by itself and rereads the list", async () => {
    await openList([row({ title: "Old" })], [row({ title: "Old" })]);
    await gate.feedError("internal");
    expect(byTestId(gate.page, TEST_IDS.liveStatus)!.textContent).toBe(LIVE_OFF_MESSAGE);
    await gate.act(() => void vi.advanceTimersByTimeAsync(5000));
    await gate.feedOpen();
    await gate.act(() => void vi.advanceTimersByTimeAsync(300));
    await gate.request("/prs").json(page([row({ title: "Reconnected" })]));
    await gate.request("/prs?status=needs_release").json(page([row({ title: "Reconnected" })]));
    await withPolicy();
    expect(byTestId(gate.page, TEST_IDS.liveStatus)!.textContent).toBe("Live updates are on.");
    expect(titles()).toEqual(["Reconnected"]);
  });
});

describe("S-366 the screen's old list cases", () => {
  it("renders loading, empty and escaped error states, and hostile metadata as text only", () => {
    const loading = renderList({ items: null, loading: true });
    expect(loading).toContain(TEST_IDS.prsLoading);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.prs}"`);
    const empty = renderList({ items: [] });
    expect(empty).toContain(`data-testid="${TEST_IDS.prsEmpty}"`);
    expect(empty).toContain("No pull requests with a decision yet.");
    const failed = renderList({ items: null, error: '<script>alert("x")</script>' });
    expect(failed).toContain(TEST_IDS.errorBanner);
    expect(failed).not.toContain("<script>");
    expect(failed).toContain("&lt;script&gt;");

    const hostile = '<script>alert("x")</script><img src=x onerror=alert(1)>';
    const html = renderList({
      items: [
        row({
          owner: '<img src=x onerror=alert(0)>',
          repo: '<img src=x onerror=alert(1)>',
          title: hostile,
          decision: { verdicts: [{ check: "<svg onload=alert(3)>", kind: "deny" }] },
        }),
        row({ number: 3, title: null }),
      ],
    });
    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain("<script>");
    expect(html).not.toMatch(/<svg[^>]*onload/i);
    expect(html).toContain("Pull request #3");
    expect(html).toContain("&lt;script&gt;");
  });

  it("renders loading-more and refresh busy states", () => {
    const html = renderList({
      items: [row()],
      nextCursor: "next",
      loading: true,
      loadingMore: true,
      onRefresh: () => undefined,
    });
    expect(html).toContain("Loading more…");
    expect(html).toContain("Refreshing…");
    expect(html).toContain("disabled");
    expect(html).toContain("Needs a decision");
  });
});
