import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { Decision, ExplainHold, PRContent, PRDetail } from "../api/client";
import { TEST_IDS } from "../testids";
import { formatCostMicros, PRDetailScreen, providerModel } from "./PRDetail";

const DECISION_ID = "d".repeat(64);
const POLICY_HASH = "p".repeat(64);
const PERSON_ID = "per_" + "a".repeat(32);
const PERSON_ID_2 = "per_" + "b".repeat(32);

function decision(overrides: Partial<Decision> = {}): Decision {
  return {
    decision_id: DECISION_ID,
    repo: "app",
    number: 7,
    head_sha: "1".repeat(40),
    base_sha: "2".repeat(40),
    base_ref: "main",
    policy_hash: POLICY_HASH,
    class: "privileged",
    status: "held",
    complete: true,
    valid: true,
    opened_seq: 12,
    recorded_seq: 15,
    input_hash: "f".repeat(64),
    snapshot_seq: 3,
    passes: false,
    reasons: [
      { code: "deny_threshold" },
      { code: "check_error", subject: "ci-workflow-edits", run: "run-1" },
    ],
    verdicts: [
      {
        check: "ci-workflow-edits",
        kind: "deny",
        at: 100,
        seq: 16,
        run: {
          run_id: "r".repeat(64),
          attempts: 1,
          outcome: "deny",
          error: "",
          provider: "",
          model: "",
          output_digest: "o".repeat(64),
          cost_micros: 12,
          tokens_in: 3,
          tokens_out: 4,
          latency_ms: 56,
        },
      },
      {
        check: "first-check",
        kind: "deny",
        at: 101,
        seq: 17,
        run: {
          run_id: "s".repeat(64),
          attempts: 1,
          outcome: "deny",
          error: "",
          provider: "openai-compatible",
          model: "open-weight-v1",
          output_digest: "q".repeat(64),
          cost_micros: 34,
          tokens_in: 5,
          tokens_out: 6,
          latency_ms: 78,
        },
      },
    ],
    settlement: null,
    denies: { state: "none", needed: 0, people: 0, items: [] },
    ...overrides,
  };
}

function detail(overrides: Partial<PRDetail> = {}): PRDetail {
  return {
    owner: "acme",
    repo: "app",
    number: 7,
    snapshot: {
      seq: 3,
      head_sha: "1".repeat(40),
      base_sha: "2".repeat(40),
      base_ref: "main",
      complete: true,
    },
    input: { input_hash: "f".repeat(64), readable: true, reasons: [] },
    current: true,
    decision: decision(),
    history: [
      {
        deny_state: "none",
        decision_id: DECISION_ID,
        head_sha: "1".repeat(40),
        base_sha: "2".repeat(40),
        base_ref: "main",
        policy_hash: POLICY_HASH,
        class: "privileged",
        status: "held",
        complete: true,
        valid: true,
        opened_seq: 12,
        recorded_seq: 15,
        verdicts: [{ check: "ci-workflow-edits", kind: "deny" }],
      },
      {
        deny_state: "none",
        decision_id: "a".repeat(64),
        head_sha: "3".repeat(40),
        base_sha: "2".repeat(40),
        base_ref: "main",
        policy_hash: POLICY_HASH,
        class: "ordinary",
        status: "approved",
        complete: true,
        valid: true,
        opened_seq: 4,
        recorded_seq: 5,
        verdicts: [{ check: "ci-workflow-edits", kind: "pass" }],
      },
    ],
    history_truncated: true,
    viewer_deny: null,
    denies: { state: "none", needed: 0, people: 0, items: [] },
    ...overrides,
  };
}

const DIFF_TEXT = [
  "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml",
  "index 1111111..2222222 100644",
  "--- a/.github/workflows/ci.yml",
  "+++ b/.github/workflows/ci.yml",
  "@@ -1,2 +1,3 @@",
  " name: CI",
  "+run: evil",
  " on: push",
  "",
].join("\n");

function content(overrides: Partial<PRContent> = {}): PRContent {
  return {
    owner: "acme",
    repo: "app",
    number: 7,
    input_hash: "f".repeat(64),
    head: "1".repeat(40),
    base: "2".repeat(40),
    title: "Add workflow",
    body: "Body text",
    title_truncated: false,
    body_truncated: false,
    diff: { state: "ok", text: DIFF_TEXT, truncated: false },
    runs: [
      {
        check: "ci-workflow-edits",
        run_id: "r".repeat(64),
        output: '{"Outcome":"deny","Findings":[]}',
        truncated: false,
        findings: [
          {
            check: "ci-workflow-edits",
            kind: "protected-path",
            side: "new",
            status: "modified",
            path: ".github/workflows/ci.yml",
            normalized: ".github/workflows/ci.yml",
            protected: ".github/workflows",
            line: 0,
            message: "path matches protected path",
          },
        ],
        findings_truncated: false,
      },
      {
        check: "first-check",
        run_id: "s".repeat(64),
        output: '{"outcome":"deny"}',
        truncated: false,
        findings: [
          {
            check: "first-check",
            kind: "model",
            side: "",
            status: "",
            path: ".github/workflows/ci.yml",
            normalized: "",
            protected: "",
            line: 2,
            message: "workflow runs untrusted code",
          },
        ],
        findings_truncated: false,
      },
    ],
    ...overrides,
  };
}

function explain(overrides: Partial<ExplainHold> = {}): ExplainHold {
  return {
    repo: "app",
    number: 7,
    decision_id: DECISION_ID,
    outcome: "held",
    held: true,
    passes: false,
    reasons: [],
    pending_checks: [],
    requires_person: true,
    release: { allowed: true, required_approvals: 2, initiator_rule: "initiators_allowed" },
    viewer: "can_sign",
    denies: { state: "none", needed: 0, people: 0, items: [] },
    summary: "Held: the change does not pass the gate.",
    ...overrides,
  };
}

describe("S-59-1 PR detail screen", () => {
  it("renders metadata, untrusted text, diff, verdicts, findings, reasons and history", () => {
    const html = renderToStaticMarkup(
      <PRDetailScreen
        view={{
          kind: "loaded",
          detail: detail(),
          content: content(),
          explain: explain(),
          names: { [PERSON_ID]: "alice" },
        }}
        onStartRelease={() => undefined}
        onRefresh={() => undefined}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.prDetail}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.prDiff}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.prVerdicts}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.releaseStartButton}"`);
    expect(html).toContain(">Release</button>");
    expect(html).toContain("Add workflow");
    expect(html).toContain("Body text");
    expect(html).toContain("diff --git a/.github/workflows/ci.yml");
    expect(html).toContain("privileged");
    expect(html).toContain("Current");
    expect(html).toContain(DECISION_ID);
    expect(html).toContain(POLICY_HASH);
    expect(html).toContain("deny_threshold");
    expect(html).toContain("check_error");
    expect(html).toContain("rule");
    expect(html).toContain("$0.000012");
    expect(html).toContain("3 in / 4 out");
    expect(html).toContain("56 ms");
    expect(html).toContain("protected-path");
    expect(html).toContain(".github/workflows/ci.yml");
    expect(html).toContain("path matches protected path");
    expect(html).toContain("Raw output");
    expect(html).toContain("Showing the newest 20 decisions");
    expect(html).toContain("current");
    expect(html).toContain("older");
    expect(html).not.toMatch(/\sstyle=/i);
  });
});

describe("S-258-3 PR page order, copy and objections", () => {
  it("renders the planned DOM order, words, findings on lines and closed details", () => {
    const html = renderToStaticMarkup(
      <PRDetailScreen
        view={{
          kind: "loaded",
          detail: detail(),
          content: content(),
          explain: explain(),
          names: {},
        }}
        onStartRelease={() => undefined}
      />,
    );
    // Heading carries the title in bdi, repo #n, badge and the sentence.
    expect(html).toMatch(/<h2 id="pr-detail-title" class="pr-detail-title" tabindex="-1"><bdi>Add workflow<\/bdi><\/h2>/);
    expect(html).toContain("app #7");
    expect(html).toContain(`data-testid="${TEST_IDS.prSummary}"`);
    // Two checks objected, and the page can't know whether one of them is advisory.
    expect(html).toContain("<h3>Held</h3>");
    // Order: heading, state, decision box, what held it, diff, description, passed, history, technical.
    const order = [
      "pr-detail-title",
      TEST_IDS.prSummary,
      TEST_IDS.releasePanel,
      TEST_IDS.prHeldReasons,
      'data-testid="pr-diff"',
      "Author&#x27;s description (untrusted)",
      TEST_IDS.prPassingChecks,
      "pr-history-title",
      "Technical details",
    ];
    let last = -1;
    for (const needle of order) {
      const index = html.indexOf(needle);
      expect(index, needle).toBeGreaterThan(last);
      last = index;
    }
    // Words and colour choices from the design review.
    expect(html).toContain(">What the checks found</h3>");
    expect(html).toContain(">What changed</h3>");
    expect(html).not.toContain("judged");
    expect(html).not.toContain("Checks that object");
    expect(html).toContain("AI check");
    expect(html).toContain("Rule check");
    expect(html).toContain("workflow runs untrusted code");
    // Findings link to markers whose ids come from indexes only.
    expect(html).toContain('href="#finding-0"');
    expect(html).toContain('href="#finding-1"');
    expect(html).toContain('id="finding-0"');
    expect(html).toContain('id="finding-1"');
    expect(html).toContain("diff-line-finding");
    // Technical details and the author's description start closed.
    expect(html).toContain('<details class="details technical-details" data-testid="pr-technical-details">');
    expect(html).not.toContain('data-testid="pr-technical-details" open');
    expect(html).toMatch(/<details class="details">\s*<summary class="details-summary">Author&#x27;s description \(untrusted\)/);
    // The panel is first in the DOM after the heading and before the evidence.
    expect(html).toContain(`data-testid="${TEST_IDS.releasePanel}" data-state="can_sign"`);
    expect(boxWords(html)).toBe("Your decision\n2 people need to release it. You can be one of them.");
  });

  it("shows a warning and no markers when the diff is from a different commit", () => {
    const html = renderToStaticMarkup(
      <PRDetailScreen
        view={{
          kind: "loaded",
          detail: detail(),
          content: content({ head: "9".repeat(40) }),
          explain: explain(),
        }}
      />,
    );
    expect(html).not.toContain('id="finding-0"');
    expect(html).not.toContain('href="#finding-0"');
    expect(html).toContain("This diff is for a different commit, so findings aren&#x27;t marked on lines.");
    expect(html).toContain("Not marked on this diff");
  });

  it("shows a warning and no markers when the diff is against a different base", () => {
    const html = renderToStaticMarkup(
      <PRDetailScreen
        view={{
          kind: "loaded",
          detail: detail(),
          content: content({ base: "9".repeat(40) }),
          explain: explain(),
        }}
      />,
    );
    expect(html).not.toContain('id="finding-0"');
    expect(html).toContain("This diff is against a different base, so findings aren&#x27;t marked on lines.");
  });

  it("says no findings were recorded only for a run that was loaded without any", () => {
    const render = (runs: PRContent["runs"]) =>
      renderToStaticMarkup(
        <PRDetailScreen
          view={{ kind: "loaded", detail: detail(), content: content({ runs }), explain: explain() }}
        />,
      );
    const empty = render(content().runs.map((run) => ({ ...run, findings: [] })));
    expect(empty).toContain("No findings were recorded for this check.");
    expect(empty).not.toContain("loaded. Use Refresh.");
    const partial = render([content().runs[0]!]);
    expect(partial).not.toContain("No findings were recorded for this check.");
    expect(partial).toContain("Its findings aren&#x27;t loaded. Use Refresh.");
    expect(partial).toContain("path matches protected path");
  });

  it("says when a finding has no line in the diff shown", () => {
    const html = renderToStaticMarkup(
      <PRDetailScreen
        view={{
          kind: "loaded",
          detail: detail(),
          content: content({
            runs: [
              {
                ...content().runs[0]!,
                findings: [
                  { ...content().runs[0]!.findings[0]!, path: "missing.txt", line: 4 },
                ],
              },
            ],
          }),
          explain: explain(),
        }}
      />,
    );
    expect(html).toContain("Not in the diff shown");
    expect(html).not.toContain('href="#finding-0"');
  });
});

describe("S-258-3 what the page says about findings and ids", () => {
  const render = (overrides: Partial<PRContent>, detailOverrides: Partial<PRDetail> = {}) =>
    renderToStaticMarkup(
      <PRDetailScreen
        view={{
          kind: "loaded",
          detail: detail(detailOverrides),
          content: content(overrides),
          explain: explain(),
        }}
      />,
    );
  /** The page without its closed Technical details. */
  const mainView = (html: string) => html.slice(0, html.indexOf('data-testid="pr-technical-details"'));

  it("keeps full hashes, ids and event numbers in Technical details", () => {
    const html = render({ input_hash: "e".repeat(64) });
    const main = mainView(html);
    for (const value of [
      "e".repeat(64),
      "1".repeat(40),
      "2".repeat(40),
      DECISION_ID,
      "a".repeat(64),
      "recorded seq 15",
      "#12",
    ]) {
      expect(main, value).not.toContain(value);
      expect(html, value).toContain(value);
    }
    expect(main).not.toMatch(/[0-9a-f]{40}/);
    expect(main).toContain('Commit <span class="mono">1111111</span>');
  });

  it("says whole file once instead of line 0", () => {
    const html = render({});
    expect(html).toContain('<a href="#finding-0">Whole file</a>');
    expect(html).toContain('<a href="#finding-1">Line 2</a>');
    expect(html.toLowerCase()).not.toContain("line 0");
  });

  it("shows check names as code, not with backticks", () => {
    const [rule, ai] = decision().verdicts;
    const only = decision({ reasons: [{ code: "deny_threshold" }], verdicts: [{ ...rule!, kind: "pass" }, ai!] });
    const html = render({ runs: [content().runs[1]!] }, { decision: only });
    expect(html).toContain("<code>first-check</code> found 1 problem");
  });

  it("says findings can't be marked on a diff without line numbers", () => {
    const html = render({
      head: "1".repeat(40),
      diff: { state: "ok", text: DIFF_TEXT.replace("+1,3", "+1,9"), truncated: true },
    });
    expect(html).toContain("Can&#x27;t be marked on this diff");
    expect(html).not.toContain("Not in the diff shown");
    expect(html).not.toContain('href="#finding-');
  });

  it("links to a marker only when it is rendered", () => {
    const body = Array.from({ length: 11000 }, (_, i) => `+line ${i + 1}`);
    const text = ["diff --git a/big.txt b/big.txt", "--- a/big.txt", "+++ b/big.txt", "@@ -0,0 +1,11000 @@", ...body, ""].join("\n");
    const finding = { ...content().runs[1]!.findings[0]!, path: "big.txt" };
    const html = render({
      diff: { state: "ok", text, truncated: false },
      runs: [{ ...content().runs[1]!, findings: [{ ...finding, line: 2500 }, { ...finding, line: 10500 }] }],
    });
    expect(html).toContain('<a href="#finding-0">Line 2500</a>');
    expect(html).toContain('id="finding-0"');
    expect(html).not.toContain('id="finding-1"');
    expect(html).not.toContain('href="#finding-1"');
    expect(html).toContain("Past the lines shown. Use Show all in the diff.");
  });

  it("shows the findings of a check that passed next to it", () => {
    const passing = decision({
      verdicts: [decision().verdicts[0]!, { ...decision().verdicts[1]!, kind: "pass" }],
    });
    const html = mainView(render({}, { decision: passing }));
    const section = html.slice(html.indexOf('data-testid="pr-passing-checks"'));
    expect(section).toContain("workflow runs untrusted code");
    expect(section).toContain('href="#finding-1"');
  });

  it("warns about hidden characters in the title and description", () => {
    const html = render({ title: "Fix\u202e typo", body: "a\u2800b" });
    expect(html).toContain("The title has hidden or direction-changing characters.");
    expect(html).toContain("The description has hidden or direction-changing characters.");
    expect(render({})).not.toContain("hidden or direction-changing");
  });

  it("ignores a released summary that belongs to another decision", () => {
    const html = renderToStaticMarkup(
      <PRDetailScreen
        view={{
          kind: "loaded",
          detail: detail({
            decision: decision({ passes: true }),
            history: [{ ...detail().history[0]!, decision_id: "e".repeat(64) }],
          }),
          content: content(),
          explain: explain({ decision_id: "e".repeat(64), summary: "Released: by someone else." }),
        }}
      />,
    );
    expect(boxWords(html)).toContain("Signed with a key.");
    expect(html).not.toContain("by someone else");
  });
});

/** What the decision box says, one line per block. */
function boxWords(html: string): string {
  const words = /<div class="decision-box-words" role="status">(.*?)<\/div>/s.exec(html)![1]!;
  return words
    .replace(/<\/(h3|p)>/g, "\n")
    .replace(/<[^>]*>/g, "")
    .replace(/&#x27;/g, "'")
    .trim();
}

describe("S-258-4 decision box states", () => {
  const cases: Array<{
    name: string;
    detail: PRDetail;
    explain: ExplainHold | null;
    state: string;
    text: string;
    button?: string;
    variant?: "primary" | "secondary";
  }> = [
    {
      name: "none",
      detail: detail({ decision: null }),
      explain: null,
      state: "none",
      text: "Not checked yet\nThe gate hasn't checked this pull request yet.",
    },
    {
      name: "released without settlement",
      detail: detail({ decision: decision({ passes: true, status: "held", settlement: null }) }),
      explain: explain({ summary: "Released: a person released this decision with a key." }),
      state: "released",
      text: "Released\nSigned with a key.\nGitHub hasn't been updated yet.",
    },
    {
      name: "released settled",
      detail: detail({
        decision: decision({
          passes: true,
          status: "held",
          settlement: { conclusion: "success", check_run_id: 9, seq: 20 },
        }),
      }),
      explain: explain({ summary: "Released: a person released this decision with a key." }),
      state: "released",
      text: "Released\nSigned with a key.",
    },
    {
      name: "approved",
      detail: detail({ decision: decision({ status: "approved", passes: true }) }),
      explain: explain({ outcome: "approved", held: false, passes: true }),
      state: "approved",
      text: "Passed\nThe gate lets it merge.",
    },
    {
      name: "deciding",
      detail: detail({ decision: decision({ status: "deciding", recorded_seq: null, passes: null }) }),
      explain: null,
      state: "deciding",
      text: "Checking now\nUsually takes a minute. There's nothing to decide yet.",
    },
    {
      name: "stale",
      detail: detail({ current: false }),
      explain: explain(),
      state: "stale",
      text: "A newer version is waiting\nThere's a newer commit, base or set of rules. Wait for the new checks.",
    },
    {
      name: "invalid",
      detail: detail({ decision: decision({ complete: false, valid: false }) }),
      explain: explain(),
      state: "invalid",
      text: "This can't be released\nThe gate couldn't work out a result for it.",
    },
    {
      name: "waiting",
      detail: detail({ decision: decision({ complete: false }) }),
      explain: null,
      state: "waiting",
      text: "Waiting for the other checks\nStill waiting for at least one check.\nA release has to wait until every check finishes.",
    },
    {
      name: "can_sign",
      detail: detail(),
      explain: explain({ viewer: "can_sign" }),
      state: "can_sign",
      text: "Your decision\n2 people need to release it. You can be one of them.",
      button: "Release",
      variant: "primary",
    },
    {
      name: "already_signed",
      detail: detail(),
      explain: explain({ viewer: "already_signed" }),
      state: "already_signed",
      text: "1 of 2 people released this\nYou've signed. One more person on the release list has to.",
      button: "Open the request",
      variant: "secondary",
    },
    {
      name: "key_waiting",
      detail: detail(),
      explain: explain({ viewer: "key_waiting" }),
      state: "key_waiting",
      text: "Your key is still waiting\nNew keys wait before they can be used here. See My keys.",
      button: "Open a request for someone else",
      variant: "secondary",
    },
    {
      name: "key_type_refused",
      detail: detail(),
      explain: explain({ viewer: "key_type_refused" }),
      state: "key_type_refused",
      text: "Your key can't release here\nThe rules don't accept your type of key.",
      button: "Open a request for someone else",
      variant: "secondary",
    },
    {
      name: "not_on_release_list",
      detail: detail(),
      explain: explain({ viewer: "not_on_release_list" }),
      state: "not_on_release_list",
      text: "You can't release yet\nAsk an admin to add you on People.",
      button: "Open a request for someone else",
      variant: "secondary",
    },
    {
      name: "worked_on_pr",
      detail: detail(),
      explain: explain({ viewer: "worked_on_pr" }),
      state: "worked_on_pr",
      text: "You can't release your own work\nYou worked on this pull request. Someone else on the release list has to release it.",
      button: "Open a request for someone else",
      variant: "secondary",
    },
    {
      name: "authors_unknown",
      detail: detail(),
      explain: explain({ viewer: "authors_unknown" }),
      state: "authors_unknown",
      text: "Nobody can release this\nThe gate can't tell who worked on it. Push a new commit.",
    },
    {
      name: "unknown without viewer",
      detail: detail(),
      explain: explain({ viewer: undefined }),
      state: "unknown",
      text: "Needs a person\nA person with a key can release it.",
      button: "Release",
      variant: "primary",
    },
    {
      name: "unknown when explain failed",
      detail: detail(),
      explain: null,
      state: "unknown",
      text: "Couldn't check who can release it\nUse Refresh.",
      button: "Release",
      variant: "primary",
    },
    {
      name: "unknown when explain is for an older decision",
      detail: detail({ history: [{ ...detail().history[0]!, decision_id: "e".repeat(64) }] }),
      explain: explain({ decision_id: "e".repeat(64), viewer: "can_sign" }),
      state: "unknown",
      text: "Couldn't check who can release it\nUse Refresh.",
      button: "Release",
      variant: "primary",
    },
    {
      name: "changed when explain is for a newer decision",
      detail: detail(),
      explain: explain({ decision_id: "e".repeat(64), viewer: "can_sign" }),
      state: "changed",
      text: "This changed while you were reading\nThere's a new commit, base or set of rules. Read it before you decide.",
    },
  ];

  for (const testCase of cases) {
    it(`renders the ${testCase.name} state`, () => {
      const html = renderToStaticMarkup(
        <PRDetailScreen
          view={{
            kind: "loaded",
            detail: testCase.detail,
            content: content(),
            explain: testCase.explain,
          }}
          onStartRelease={() => undefined}
        />,
      );
      expect(html).toContain(`data-state="${testCase.state}"`);
      // The rest of what it can say: that no AI check looked (S-365-5).
      const [title, ...lines] = boxWords(html).split("\n");
      expect([title, ...lines.filter((line) => !line.startsWith("No AI opinion."))].join("\n")).toBe(testCase.text);
      const buttonMatch = html.match(
        /<button[^>]*data-testid="release-start-button"[^>]*>([^<]*)<\/button>/,
      );
      if (testCase.button) {
        expect(buttonMatch, testCase.name).not.toBeNull();
        expect(buttonMatch![1]).toBe(testCase.button);
        expect(html).toContain(
          testCase.variant === "primary" ? "button button-primary" : "button button-secondary",
        );
      } else {
        expect(buttonMatch, testCase.name).toBeNull();
      }
      if (testCase.state === "key_waiting") {
        expect(html).toContain('href="/keys"');
      }
    });
  }

  it("replaces released person ids with logins and falls back when unresolved", () => {
    const released = detail({
      decision: decision({
        passes: true,
        status: "held",
        settlement: { conclusion: "success", check_run_id: 9, seq: 20 },
      }),
    });
    const named = renderToStaticMarkup(
      <PRDetailScreen
        view={{
          kind: "loaded",
          detail: released,
          content: content(),
          explain: explain({
            summary: `Released: a person released this decision with a key (by ${PERSON_ID}, ${PERSON_ID_2} at 2026-12-27T09:30:00Z).`,
          }),
          names: { [PERSON_ID]: "alice", [PERSON_ID_2]: "bob" },
        }}
      />,
    );
    expect(boxWords(named)).toBe("Released\nSigned by alice and bob, the last at 2026-12-27 09:30 UTC.");
    expect(named).not.toContain(PERSON_ID);
    const unknown = renderToStaticMarkup(
      <PRDetailScreen
        view={{
          kind: "loaded",
          detail: released,
          content: content(),
          explain: explain({
            summary: `Released: a person released this decision with a key (by ${PERSON_ID} at 2026-12-27T09:30:00Z).`,
          }),
          names: {},
        }}
      />,
    );
    expect(boxWords(unknown)).toBe("Released\nSigned with a key.");
  });
});

describe("S-258-10 hostile PR page text stays text", () => {
  it("escapes title, body, diff, finding, reason and problem text", () => {
    const hostile = '<script>alert("x")</script><img src=x onerror=alert(1)>';
    const html = renderToStaticMarkup(
      <PRDetailScreen
        view={{
          kind: "loaded",
          detail: detail({
            decision: decision({
              reasons: [{ code: hostile, subject: hostile, run: hostile }],
              verdicts: [
                {
                  ...decision().verdicts[0]!,
                  check: hostile,
                  run: { ...decision().verdicts[0]!.run!, provider: "p", model: hostile, error: hostile },
                },
              ],
            }),
          }),
          content: content({
            title: hostile,
            body: hostile,
            diff: { state: "ok", text: hostile, truncated: true },
            runs: [
              {
                check: hostile,
                run_id: "r".repeat(64),
                output: hostile,
                truncated: true,
                findings: [
                  {
                    check: hostile,
                    kind: hostile,
                    side: hostile,
                    status: hostile,
                    path: hostile,
                    normalized: hostile,
                    protected: hostile,
                    line: 0,
                    message: hostile,
                  },
                ],
                findings_truncated: true,
              },
            ],
          }),
          explain: explain(),
        }}
        releaseError={hostile}
      />,
    );
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
    expect(html).toContain("truncated for display");
    expect(html).toContain("Findings were capped");
    expect(html).toContain("<bdi>&lt;script&gt;");
    expect(html).toContain('data-testid="pr-diff"');
  });

  it("shows state messages for binary, too_large and unavailable diffs and missing content", () => {
    for (const [state, needle] of [
      ["binary", "binary"],
      ["too_large", "too large"],
      ["unavailable", "unavailable"],
    ] as const) {
      const html = renderToStaticMarkup(
        <PRDetailScreen
          view={{
            kind: "loaded",
            detail: detail(),
            content: content({ diff: { state, text: "hidden", truncated: false } }),
          }}
        />,
      );
      expect(html).toContain(needle);
      expect(html).not.toContain(`data-testid="${TEST_IDS.prDiff}"`);
    }
    const missing = renderToStaticMarkup(
      <PRDetailScreen
        view={{ kind: "loaded", detail: detail({ input: null, decision: null }), content: null }}
      />,
    );
    expect(missing).toContain("No recorded input for this pull request.");
    // getPR names an input, so a missing content read is not "no input".
    const notLoaded = renderToStaticMarkup(
      <PRDetailScreen view={{ kind: "loaded", detail: detail(), content: null }} />,
    );
    expect(notLoaded).not.toContain("No recorded input for this pull request.");
    expect(notLoaded).toContain("The diff isn&#x27;t loaded. Use Refresh.");
  });

  it("renders loading and escaped error states", () => {
    const loading = renderToStaticMarkup(<PRDetailScreen view={{ kind: "loading" }} />);
    expect(loading).toContain(`data-testid="${TEST_IDS.prDetailLoading}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.prDetail}"`);
    expect(loading).not.toContain(TEST_IDS.statusBanner);
    expect(loading).toContain("Loading pull request");
    const failed = renderToStaticMarkup(
      <PRDetailScreen view={{ kind: "error", message: '<script>alert("x")</script>' }} />,
    );
    expect(failed).toContain(TEST_IDS.errorBanner);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.prDetail}"`);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.prDetailLoading}"`);
    expect(failed).not.toContain("<script>alert");
    expect(failed).toContain("&lt;script&gt;");
  });
});

describe("PR detail helpers", () => {
  it("formats cost and provider/model deterministically", () => {
    expect(formatCostMicros(12)).toBe("$0.000012");
    expect(formatCostMicros(0)).toBe("$0.000000");
    expect(formatCostMicros(Number.NaN)).toBe("—");
    expect(providerModel(null)).toBe("No run recorded");
    expect(providerModel(decision().verdicts[0]!.run)).toBe("rule");
    expect(
      providerModel({ ...decision().verdicts[0]!.run!, provider: "anthropic", model: "claude" }),
    ).toBe("anthropic / claude");
  });
});
