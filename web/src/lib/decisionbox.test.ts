/**
 * S-365-5: the words of the decision box and the state banner, one case per row of
 * section 2 of the #365 plan. What makes each state true is in releasefacts.test.ts and
 * in the random walks; here it is only what the reader is told, and offered.
 */
import { describe, expect, it } from "vitest";
import type { DenyView, ExplainHold, PRDetail } from "../api/client";
import { PERSON_ID } from "../testing/gate";
import { BOB, CONTENT, DECISION, DENIED, DETAIL, EXPLAIN, RELEASE } from "../testing/readFactRows";
import { decisionBox, plain, stateBanners, type BoxView } from "./decisionbox";
import { matchContent } from "./prcontent";
import { knownFrom, learn, nothingKnown, type Known } from "./releasefacts";
import type { ReleaseLine } from "./releasewords";

const CAROL = "per_" + "c".repeat(32);
const NAMES = { [PERSON_ID]: "alice", [BOB]: "ben", [CAROL]: "carol" };
const OLD_HEAD = "7".repeat(40);
const DENY = DENIED.items[0]!;
const SECOND = { ...DENY, deny_id: "f".repeat(64), person_id: CAROL, reason: "It is untested." };
const EARLIER: DenyView = { ...DENIED, items: [{ ...DENY, head_sha: OLD_HEAD }] };
const OVERRULED: DenyView = { ...DENIED, state: "overruled", items: [{ ...DENY, overruled: true }] };
const ONE_OF_TWO: DenyView = { ...DENIED, state: "below", needed: 2 };
const TWO: DenyView = { ...DENIED, people: 2, items: [DENY, SECOND] };
const NONE = DETAIL.denies;

type Decision = NonNullable<PRDetail["decision"]>;
type Verdict = Decision["verdicts"][number];

const verdict = (check: string, kind: string, provider: string | null): Verdict =>
  ({
    check,
    kind,
    seq: 3,
    run:
      provider === null
        ? null
        : { run_id: check, provider, model: provider && "model-1", error: kind === "error" ? "timed out" : "" },
  }) as unknown as Verdict;

function page(denies: DenyView = NONE, decision: Partial<Decision> = {}, detail: Partial<PRDetail> = {}): PRDetail {
  return { ...DETAIL, denies, decision: { ...DETAIL.decision!, denies, ...decision }, ...detail };
}
const hint = (viewer: string | undefined, required = 1, denies: DenyView = NONE): ExplainHold => ({
  ...EXPLAIN,
  denies,
  viewer: viewer as ExplainHold["viewer"],
  release: { ...EXPLAIN.release, required_approvals: required },
});
const PASSED = { status: "approved", passes: true } as const;
const RELEASED = { status: "held", passes: true } as const;
const RUNNING = { status: "deciding", passes: null, recorded_seq: null, complete: false } as const;
const released = (ids: string[], denies: DenyView = NONE): ExplainHold => ({
  ...hint(undefined, 1, denies),
  passes: true,
  requires_person: false,
  release: { ...EXPLAIN.release, allowed: false },
  summary: `Released: a person released this decision with a key (by ${ids.join(", ")} at 2026-12-27T09:30:00Z).`,
});
const line = (state: ReleaseLine["state"], text = "", complete = false): ReleaseLine => ({
  decision: DECISION,
  request: RELEASE,
  state,
  text,
  complete,
});

/** [title, sentences, notes, button] */
function box(detail: PRDetail, explain: ExplainHold | null = null, view: BoxView = {}) {
  return boxOf(knownFrom(detail, explain, PERSON_ID), view);
}
function boxOf(known: Known, view: BoxView = {}) {
  const { state, title, text, notes, buttons } = decisionBox(known, { names: NAMES, ...view });
  return {
    state,
    says: [title, ...text.map(plain)],
    notes: notes.map((note) => [note.strong, note.text].filter(Boolean).join(" ")),
    button: buttons.map(({ label, does }) => `${label} (${does})`).join(", ") || null,
  };
}
const banners = (detail: PRDetail, explain: ExplainHold | null = null, view: BoxView = {}) =>
  stateBanners(knownFrom(detail, explain, PERSON_ID), matchContent(detail, null), { names: NAMES, ...view }).map(
    ({ tone, title, text }) => [tone, plain(title), ...text.map(plain)],
  );

const NEWER = "There's a newer commit, base or set of rules. Wait for the new checks.";
const WAITS = "It can't be released until its checks finish.";
const BAD_LOG = [
  "Don't release anything",
  "The activity log failed its check: it has been damaged or changed. Tell whoever runs this server.",
];
const LOST = [
  "We can't tell if that went through",
  "Your key signed, but we lost the answer. Check the state shown here before you try again.",
];

describe("S-365-5 box-log: a failed event log comes before everything", () => {
  it.each([
    ["held", page(), hint("can_sign")],
    ["denied", page(DENIED), hint("can_sign", 1, DENIED)],
    ["released", page(NONE, RELEASED), released([PERSON_ID])],
    ["passed", page(NONE, PASSED), null],
  ])("%s: no button at all", (_name, detail, explain) => {
    expect(box(detail, explain, { badLog: true, changed: true })).toEqual({
      state: "log",
      says: BAD_LOG,
      notes: [],
      button: null,
    });
  });

  it("still says what became of a signature, and that a person denied it", () => {
    expect(box(page(), null, { badLog: true, line: line("unconfirmed") }).notes).toEqual([
      "We can't tell if that went through. Your key signed, but we lost the answer.",
    ]);
    expect(banners(page(), null, { badLog: true })).toEqual([["bad", "Don't release anything"]]);
    expect(banners(page(DENIED), null, { badLog: true })[0]!.slice(0, 2)).toEqual(["denied", "Denied by ben"]);
  });
});

describe("S-365-5 box-lost: the lines about an attempt", () => {
  it("a lost answer offers Refresh and never a second signature", () => {
    const lost = box(page(), hint("can_sign"), { line: line("unconfirmed") });
    expect(lost).toEqual({ state: "unconfirmed", says: LOST, notes: [], button: "Refresh (reload)" });
    expect(lost.says.join(" ")).not.toContain("othing was signed");
  });

  it.each([
    ["sent", line("sent", "Your signature was sent. Waiting for the gate's answer."), ["Waiting for the gate", "Your signature was sent. Waiting for the gate's answer."], null],
    ["recorded", line("recorded", "Release recorded.", true), ["Release recorded"], null],
    ["more to sign", line("recorded", "Approval recorded — waiting for 1 more people."), ["Your signature is recorded", "Approval recorded — waiting for 1 more people."], null],
    ["replaced", line("stale", "This pull request changed."), ["This can't be signed any more", "This pull request changed."], "Refresh (reload)"],
  ])("%s takes the place of the state", (_name, said, says, button) => {
    expect(box(page(), hint("can_sign"), { line: said })).toMatchObject({ says, button });
  });

  it("a closed prompt is a note, and only offers another try beside the button", () => {
    const cancelled = { line: line("cancelled") };
    expect(box(page(), hint("can_sign"), cancelled)).toMatchObject({
      says: ["Your decision", "One person needs to release it. You can."],
      notes: ["Nothing was signed. The key prompt was closed or timed out. Try again when you're ready."],
      button: "Release (dialog)",
    });
    expect(box(page(NONE, RUNNING), null, cancelled).notes).toEqual([
      "Nothing was signed. The key prompt was closed or timed out.",
    ]);
  });

  it("a request that ran out is a note; a failure is the page's own error", () => {
    expect(box(page(), hint("can_sign"), { line: line("notice", "This request expired.") }).notes).toEqual([
      "This request expired.",
    ]);
    expect(box(page(), hint("can_sign"), { line: line("failed", "Nothing was released.") }).notes).toEqual([]);
  });
});

describe("S-365-5 box-changed: something newer than what the reader read", () => {
  const CHANGED = ["This changed while you were reading", "There's a new commit, base or set of rules. Read it before you decide."];

  it("takes the button away until the reader asks for the new version", () => {
    expect(box(page(), hint("can_sign"), { changed: true })).toEqual({
      state: "changed",
      says: CHANGED,
      notes: [],
      button: "Show the new version (reload)",
    });
    expect(banners(page(), null, { changed: true })).toEqual([["neutral", CHANGED[0]]]);
  });

  it("also when only explainHold names the new decision, and says that a denied one is denied", () => {
    const other = { ...hint("can_sign"), decision_id: "e".repeat(64) };
    expect(box(page(), other)).toMatchObject({ says: CHANGED, button: "Show the new version (reload)" });
    expect(box(page(DENIED), hint("can_sign", 1, DENIED), { changed: true })).toMatchObject({
      says: ["Denied", CHANGED[1]],
      button: "Show the new version (reload)",
    });
  });
});

describe("S-365-5 before anyone can decide", () => {
  it.each([
    ["none", { ...DETAIL, decision: null }, ["Not checked yet", "The gate hasn't checked this pull request yet."]],
    ["deciding", page(NONE, RUNNING), ["Checking now", "Usually takes a minute. There's nothing to decide yet."]],
    ["stale", page(NONE, {}, { current: false }), ["A newer version is waiting", NEWER]],
  ] as Array<[string, PRDetail, string[]]>)("%s", (state, detail, says) => {
    expect(box(detail)).toEqual({ state, says, notes: [], button: null });
    // The banner says no more than the box's title.
    expect(banners(detail)).toEqual([["neutral", says[0]]]);
    const denied = { ...detail, denies: DENIED, decision: detail.decision && { ...detail.decision, denies: DENIED } };
    expect(box(denied)).toEqual({ state, says: ["Denied", says[1], WAITS], notes: [], button: null });
    expect(banners(denied)).toHaveLength(1);
    expect(banners(denied)[0]!.slice(0, 2)).toEqual(["denied", "Denied by ben"]);
  });

  it("the checks have finished, and only the hint knows", () => {
    expect(box(page(NONE, RUNNING), hint("can_sign"))).toMatchObject({
      says: ["The checks have finished", "The checks have finished. Use Refresh to see the result."],
      button: "Refresh (reload)",
    });
  });

  it("a decision that isn't valid", () => {
    for (const complete of [true, false]) {
      expect(box(page(NONE, { complete, valid: false }), hint("can_sign"))).toEqual({
        state: "invalid",
        says: ["This can't be released", "The gate couldn't work out a result for it."],
        notes: [],
        button: null,
      });
    }
  });
});

describe("held before every check has a verdict", () => {
  const EARLY: Partial<Decision> = { complete: false, verdicts: [verdict("ci-workflow-edits", "deny", "")] };
  const RULE = "A release has to wait until every check finishes.";
  /** What the gate answers while these checks still run. */
  const waits = (pending: string[], denies: DenyView = NONE): ExplainHold => ({
    ...hint(undefined, 1, denies),
    requires_person: false,
    release: { ...EXPLAIN.release, allowed: false },
    reasons: [{ check_id: "ci-workflow-edits", verdict: "deny", weight: 1 }],
    pending_checks: pending,
  });

  it.each<[string, string[], string]>([
    ["one check", ["first-check"], "Still waiting for `first-check`."],
    ["two checks", ["first-check", "slow"], "Still waiting for `first-check` and `slow`."],
    ["three checks", ["a", "b", "c"], "Still waiting for `a`, `b` and `c`."],
  ])("S-457-2 names what it waits for: %s", (_name, pending, waiting) => {
    expect(box(page(NONE, EARLY), waits(pending))).toEqual({
      state: "waiting",
      says: ["Waiting for the other checks", waiting, RULE],
      notes: [],
      button: null,
    });
    expect(banners(page(NONE, EARLY), waits(pending))).toEqual([["held", "Held"]]);
  });

  it("S-457-2 says so without names when explainHold failed", () => {
    expect(box(page(NONE, EARLY))).toMatchObject({
      state: "waiting",
      says: ["Waiting for the other checks", "Still waiting for at least one check.", RULE],
      button: null,
    });
  });

  it("S-457-2 a denied one is Denied first, and offers no overrule yet", () => {
    expect(box(page(DENIED, EARLY), waits(["first-check"], DENIED))).toMatchObject({
      says: ["Denied", "Still waiting for `first-check`.", RULE],
      button: null,
    });
    expect(banners(page(DENIED, EARLY), waits(["first-check"], DENIED))[0]!.slice(0, 2)).toEqual(["denied", "Denied by ben"]);
  });

  it("S-457-1 offers the release once every check has a verdict", () => {
    const verdicts = [...EARLY.verdicts!, verdict("first-check", "pass", "p")];
    expect(box(page(NONE, { verdicts, complete: true }), hint("can_sign"))).toMatchObject({
      state: "can_sign",
      button: "Release (dialog)",
    });
  });
});

describe("S-365-5 box-decided", () => {
  it("passed", () => {
    expect(box(page(NONE, PASSED))).toMatchObject({ says: ["Passed", "The gate lets it merge."], button: null });
    expect(banners(page(NONE, PASSED))).toEqual([["good", "Passed"]]);
  });

  it("released: names who signed only when every name is known, and says when GitHub waits", () => {
    const settled = { ...RELEASED, settlement: { check_run_id: 1, conclusion: "success" as const, seq: 20 } };
    const PENDING = "GitHub hasn't been updated yet.";
    const both = released([PERSON_ID, BOB]);
    expect(box(page(NONE, settled), released([PERSON_ID])).says).toEqual(["Released", "Signed by alice at 2026-12-27 09:30 UTC."]);
    expect(box(page(NONE, settled), both).says[1]).toBe("Signed by alice and ben, the last at 2026-12-27 09:30 UTC.");
    expect(box(page(NONE, settled), both, { names: { [BOB]: "ben" } }).says).toEqual(["Released", "Signed with a key."]);
    expect(box(page(NONE, RELEASED)).says).toEqual(["Released", "Signed with a key.", PENDING]);
    const failure = { check_run_id: 1, conclusion: "failure" as const, seq: 20 };
    expect(box(page(NONE, { ...RELEASED, settlement: failure })).says).toContain(PENDING);
    expect(box(page(NONE, RELEASED)).button).toBeNull();
  });

  it("the released banner says whether it overruled a deny", () => {
    const MERGES = "The gate lets it merge into main. A new push is checked again.";
    expect(banners(page(NONE, RELEASED), released([PERSON_ID]))).toEqual([["released", "Released by alice", MERGES]]);
    expect(banners(page(OVERRULED, RELEASED), released([PERSON_ID, CAROL], OVERRULED))).toEqual([
      ["released", "Released by alice and carol", `This overruled the earlier deny. ${MERGES}`],
    ]);
    expect(banners(page(NONE, { ...RELEASED, base_ref: "" }))[0]).toContain(
      "The gate lets it merge. A new push is checked again.",
    );
  });

  it.each([
    [1, ["You've signed", "Waiting for someone else."]],
    [2, ["1 of 2 people released this", "You've signed. One more person on the release list has to."]],
    [3, ["You've signed", "It needs 3 people on the release list."]],
  ])("already signed, %i needed", (needed, says) => {
    expect(box(page(), hint("already_signed", needed))).toMatchObject({ says, button: "Open the request (page)" });
  });

  it("signed, by a request, when explainHold failed", () => {
    const known = learn(
      knownFrom(page(), null, PERSON_ID),
      {
        kind: "request",
        request: {
          release_request_id: RELEASE,
          status: "open",
          created_at: "2026-12-27T09:00:00Z",
          action: { decision: DECISION, overrules: "" },
          overrules: [],
          approvals: [{ person_id: PERSON_ID }],
          quorum: { required_people: 2, approved_people: 1, satisfied: false },
        } as never,
      },
      1,
    );
    expect(boxOf(known)).toMatchObject({ says: ["You've signed", "Waiting for someone else."], button: "Open the request (page)" });
  });
});

describe("S-365-5 it needs a release", () => {
  it.each([
    ["can_sign", ["Your decision", "One person needs to release it. You can."], "Release (dialog)"],
    ["worked_on_pr", ["You can't release your own work", "You worked on this pull request. Someone else on the release list has to release it."], "Open a request for someone else (page)"],
    ["not_on_release_list", ["You can't release yet", "Ask an admin to add you on People."], "Open a request for someone else (page)"],
    ["key_waiting", ["Your key is still waiting", "New keys wait before they can be used here. See My keys."], "Open a request for someone else (page)"],
    ["key_type_refused", ["Your key can't release here", "The rules don't accept your type of key."], "Open a request for someone else (page)"],
    ["authors_unknown", ["Nobody can release this", "The gate can't tell who worked on it. Push a new commit."], null],
    [undefined, ["Needs a person", "A person with a key can release it."], "Release (dialog)"],
  ])("%s", (viewer, says, button) => {
    expect(box(page(), hint(viewer))).toMatchObject({ says, button });
    // The banner is about the pull request, never about the reader.
    expect(banners(page(), hint(viewer))).toEqual([["held", "Held"]]);
  });

  it("says how many people it takes", () => {
    expect(box(page(), hint("can_sign", 2)).says[1]).toBe("2 people need to release it. You can be one of them.");
    expect(box(page(), hint("can_sign", 0)).says[1]).toBe("You can release it.");
  });

  /** The banner over a decision whose rule and AI check both have a finding. */
  const cause = (reason: string | null, ...verdicts: Verdict[]) => {
    const detail = page(NONE, { verdicts, reasons: reason === null ? null : [{ code: reason }] });
    const run = (check: string, finding: object) => ({
      run_id: check,
      check,
      output: "",
      truncated: false,
      findings_truncated: false,
      findings: [{ check, line: 0, protected: "", path: ".github/workflows/ci.yml", ...finding }],
    });
    const content = matchContent(detail, {
      ...CONTENT,
      runs: [
        run("ci-workflow-edits", { kind: "protected-path", protected: ".github/workflows" }),
        run("first-check", { kind: "model" }),
      ],
    } as never);
    const [banner] = stateBanners(knownFrom(detail, null), content);
    return [plain(banner!.title), ...banner!.text.map(plain)];
  };
  const rule = (kind: string) => verdict("ci-workflow-edits", kind, "");
  const ai = (kind: string) => verdict("first-check", kind, "p");
  const WORKFLOW = [
    "Held: it edits a workflow",
    "Workflow files can run code with your secrets, so your rules ask a person.",
  ];
  const PROBLEM = ["Held: `first-check` found 1 problem"];

  it.each<[string, string | null, Verdict[], string[]]>([
    ["the only objection", "deny_threshold", [rule("deny"), ai("pass")], WORKFLOW],
    ["the only objection, beside a check that wasn't sure", "deny_threshold", [rule("grey"), ai("deny")], PROBLEM],
    ["the only check that didn't pass, under the threshold", "needs_person", [rule("pass"), ai("deny")], PROBLEM],
    ["the only check that didn't pass, not sure", "needs_person", [rule("grey"), ai("pass")], WORKFLOW],
  ])("the banner names the cause when it is %s", (_name, reason, verdicts, says) => {
    expect(cause(reason, ...verdicts)).toEqual(says);
  });

  it.each<[string, string | null, Verdict[]]>([
    ["two objections, and either can be advisory", "deny_threshold", [rule("deny"), ai("deny")]],
    ["an objection and a check that wasn't sure, under the threshold", "needs_person", [rule("deny"), ai("grey")]],
    ["another check couldn't finish, and that holds it", "check_error", [rule("deny"), ai("error")]],
    ["the check that couldn't finish has a finding", "check_error", [rule("pass"), ai("error")]],
    ["no reason is known", null, [rule("deny")]],
  ])("the banner names no cause when it can't know it: %s", (_name, reason, verdicts) => {
    expect(cause(reason, ...verdicts)).toEqual(["Held"]);
  });
});

describe("S-365-5 box-hint: an answer that can't be trusted never says who can release it", () => {
  const LISTED = page(NONE, {}, { history: [{ decision_id: "0".repeat(64) }] as never });
  it.each([
    ["failed", page(), null],
    ["about another decision", LISTED, { ...hint("can_sign"), decision_id: "0".repeat(64) }],
    ["from before a deny", page(DENIED), hint("can_sign")],
  ])("%s", (_name, detail, explain) => {
    expect(box(detail, explain)).toMatchObject({
      state: "unknown",
      says: ["Couldn't check who can release it", "Use Refresh."],
    });
  });

  it("can still be tried until the gate refuses a start", () => {
    const known = knownFrom(page(), null, PERSON_ID);
    expect(boxOf(known).button).toBe("Release (dialog)");
    expect(boxOf(learn(known, { kind: "start refused", decision: DECISION }, 1)).button).toBeNull();
  });
});

describe("S-365-5 box-denied", () => {
  it.each([
    ["one deny, one person", DENIED, 1, "You can overrule the deny and release it."],
    ["two denies, one person", TWO, 1, "You can overrule the denies and release it."],
    ["one deny, two people", DENIED, 2, "It takes 2 people to overrule the deny and release it. You can be one of them."],
    ["two denies, two people", TWO, 2, "It takes 2 people to overrule the denies and release it. You can be one of them."],
  ])("on this commit: %s", (_name, denies, needed, text) => {
    expect(box(page(denies), hint("can_sign", needed, denies))).toMatchObject({
      says: ["Denied", text],
      button: "Overrule and release (dialog)",
    });
  });

  it("only on an earlier commit: who, why, and whether every check passes now", () => {
    const TITLE = "Denied before, so a person decides";
    const BEN = "ben denied an earlier version: “It logs the token.”";
    const passes = verdict("ci-workflow-edits", "pass", "");
    const said = (...verdicts: Verdict[]) =>
      box(page(EARLIER, { ...PASSED, passes: false, verdicts }), hint("can_sign", 1, EARLIER));
    expect(said(passes, verdict("first-check", "pass", "p"))).toMatchObject({
      says: [TITLE, BEN, "Every check passes on this one."],
      button: "Overrule and release (dialog)",
    });
    // "approved" only means that enough passed. This is an advisory check, or a required one
    // whose weight is under the threshold: the page isn't told which.
    for (const kind of ["deny", "grey"]) {
      expect(said(passes, verdict("first-check", kind, "p")), kind).toMatchObject({
        says: [TITLE, BEN, "Not every check passes on this one."],
        button: "Overrule and release (dialog)",
      });
    }
    expect(said().says).toEqual([TITLE, BEN]);
    expect(box(page(EARLIER), hint("can_sign", 2, EARLIER)).says).toEqual([TITLE, BEN, "It takes 2 people to release it."]);
    // One on this commit, or on another pull request, isn't "an earlier version".
    const mixed: DenyView = { ...TWO, items: [EARLIER.items[0]!, SECOND] };
    expect(box(page(mixed), hint("can_sign", 1, mixed)).says[0]).toBe("Denied");
    const elsewhere: DenyView = { ...EARLIER, items: [{ ...EARLIER.items[0]!, pr: 8 }] };
    expect(box(page(elsewhere), hint("can_sign", 1, elsewhere)).says[0]).toBe("Denied");
  });

  it("the banner quotes at most three, and warns about a reason that isn't what it looks like", () => {
    const items = [0, 1, 2, 3].map((n) => ({
      ...DENY,
      deny_id: String(n).repeat(64),
      person_id: "per_" + String(n).repeat(32),
      reason: n === 2 ? "ok\u202e" : `Reason ${n}`,
    }));
    const [banner] = banners(page({ ...DENIED, people: 4, items }));
    expect(banner).toEqual([
      "denied",
      "Denied by 4 people",
      "“Reason 0”",
      "“Reason 1”",
      "“ok\u202e”",
      "The reason for a deny has hidden or direction-changing characters.",
      "The gate won't let it merge. After a new push it is checked again, and still needs a person to release it.",
    ]);
  });

  it("says when GitHub may still show it as passed", () => {
    const settled = { ...PASSED, settlement: { check_run_id: 1, conclusion: "success" as const, seq: 20 } };
    expect(banners(page(DENIED, settled))[0]!.at(-1)).toContain("GitHub hasn't been updated yet, so it may still show as passed.");
    expect(banners(page(DENIED, PASSED))[0]!.at(-1)).not.toContain("GitHub");
  });

  it.each([
    ["held", {}, " Until then it stays held."],
    ["passed", PASSED, " Until then the gate still lets it merge."],
    ["released", RELEASED, " Until then the gate still lets it merge."],
    ["checking", RUNNING, ""],
  ])("S-365-3 one of two, %s: beside the state, which isn't Denied", (_name, change, until) => {
    const [state, few, ...more] = banners(page(ONE_OF_TWO, change), null);
    expect(state![1]).not.toMatch(/denied/i);
    expect(few).toEqual([
      "denied",
      "1 of 2 denies",
      "ben denied this: “It logs the token.”",
      `One more person has to deny it.${until}`,
    ]);
    expect(more).toEqual([]);
  });

  it("a release overrules a deny on its own commit only: on a newer one every deny counts (seed 8265)", () => {
    const over = { ...DENY, overruled: true };
    const few = (items: DenyView["items"], current: boolean) =>
      banners(page({ ...OVERRULED, needed: 2, people: items.length, items }, RELEASED, { current }))[1]?.slice(1, 3);
    expect(few([over], true)).toBeUndefined();
    expect(few([over], false)).toEqual(["1 of 2 denies", "ben denied this: “It logs the token.”"]);
    expect(few([over, SECOND], true)).toEqual(["1 of 2 denies", "carol denied this: “It is untested.”"]);
    // Two of two: that isn't "too few" any more.
    expect(few([over, SECOND], false)).toBeUndefined();
  });

  it("a deny undid the release and no answer names it yet", () => {
    let known = nothingKnown(PERSON_ID);
    known = learn(known, { kind: "page", detail: page(), explain: null }, 0);
    known = learn(
      known,
      {
        kind: "request",
        request: {
          release_request_id: RELEASE,
          status: "superseded",
          created_at: "2026-12-27T09:00:00Z",
          action: { decision: DECISION, overrules: "" },
          overrules: [],
          approvals: [],
          quorum: { required_people: 1, approved_people: 1, satisfied: false },
        } as never,
      },
      1,
    );
    expect(boxOf(known)).toMatchObject({
      state: "undone",
      says: ["Denied", "Someone denied this, so the release doesn't count. Use Refresh to read the deny."],
      button: "Refresh (reload)",
    });
  });
});

describe("S-365-5 what the AI checks could say", () => {
  const STUCK = "The AI review couldn't finish.";
  const READ = "Read the change yourself before you decide.";
  const NO_AI = "No AI opinion. No AI check looked at this change. An admin can add one in Rules.";
  const rule = verdict("ci-workflow-edits", "deny", "");
  const passes = verdict("ci-workflow-edits", "pass", "");
  const stuck = verdict("first-check", "error", "anthropic");
  const notes = (verdicts: Verdict[], change: Partial<Decision> = {}, denies = NONE) =>
    box(page(denies, { verdicts, ...change }), hint("can_sign", 1, denies)).notes;

  it("an AI check that couldn't finish", () => {
    expect(notes([passes, stuck])).toEqual([`${STUCK} So this is held. ${READ}`]);
    // Something else holds it too, or nothing does.
    expect(notes([rule, stuck])).toEqual([`${STUCK} ${READ}`]);
    expect(notes([passes, stuck], PASSED)).toEqual([`${STUCK} ${READ}`]);
    expect(notes([passes, stuck], {}, DENIED)).toEqual([`${STUCK} ${READ}`]);
  });

  it("no AI check looked", () => {
    expect(notes([rule])).toEqual([NO_AI]);
    expect(notes([passes], PASSED)).toEqual([NO_AI]);
    expect(notes([rule, verdict("first-check", "pass", "anthropic")])).toEqual([]);
  });

  it("says neither when the page can't know", () => {
    expect(notes([])).toEqual([]);
    expect(notes([rule, verdict("other", "pass", null)])).toEqual([]);
    // A run that failed before it named its model may have been an AI check's.
    expect(notes([rule, verdict("other", "error", "")])).toEqual([]);
    expect(notes([rule], { complete: false })).toEqual([]);
    expect(notes([rule], RUNNING)).toEqual([]);
  });
});

it("S-365-5 nothing says that the reader can deny: there is no Deny button yet", () => {
  const said: string[] = [];
  for (const denies of [NONE, ONE_OF_TWO, DENIED, EARLIER, OVERRULED]) {
    for (const change of [{}, PASSED, RELEASED, RUNNING]) {
      for (const viewer of ["can_sign", "worked_on_pr", "already_signed", undefined]) {
        const detail = page(denies, change);
        const explain = hint(viewer, 2, denies);
        said.push(...box(detail, explain).says, ...banners(detail, explain).flat(), box(detail, explain).button ?? "");
      }
    }
  }
  expect(said.join("\n")).not.toMatch(/you can (still )?deny|to decide\. You|\bDeny\b/);
});

describe("S-436-2 where the box offers Deny", () => {
  const can = (denies: DenyView = NONE, decision: Partial<Decision> = {}, detail: Partial<PRDetail> = {}) =>
    page(denies, decision, { viewer_deny: { state: "can_deny" }, ...detail });
  const buttons = (detail: PRDetail, explain: ExplainHold | null = null, view: BoxView = {}) =>
    decisionBox(knownFrom(detail, explain, PERSON_ID), { names: NAMES, ...view }).buttons.map(({ label, variant }) => [label, variant]);

  it.each<[string, PRDetail, ExplainHold | null, string[]]>([
    ["held, can sign", can(), hint("can_sign"), ["Release", "Deny"]],
    ["one of two", can(ONE_OF_TWO), hint("can_sign", 1, ONE_OF_TWO), ["Release", "Deny"]],
    ["passed", can(NONE, PASSED), null, ["Deny"]],
    ["released", can(NONE, RELEASED), released([BOB]), ["Deny"]],
    ["own work", can(), hint("worked_on_pr"), ["Open a request for someone else", "Deny"]],
    ["wrong type of key", can(), hint("key_type_refused"), ["Open a request for someone else", "Deny"]],
    ["nobody can tell who can release it", can(), null, ["Release", "Deny"]],
    ["not valid", can(NONE, { valid: false }), hint(undefined), ["Deny"]],
  ])("%s", (_name, detail, explain, labels) => {
    expect(buttons(detail, explain).map(([label]) => label)).toEqual(labels);
  });

  it.each<[string, PRDetail, ExplainHold | null, BoxView]>([
    ["log: the event log failed", can(), hint("can_sign"), { badLog: true }],
    ["no Deny: a newer decision", can(), hint("can_sign"), { changed: true }],
    ["no Deny: a newer version waits", can(NONE, {}, { current: false }), null, {}],
    ["no Deny: the checks still run", can(NONE, RUNNING), null, {}],
    ["no Deny: denied", can(DENIED), hint("can_sign", 1, DENIED), {}],
    ["no Deny: not checked", can(NONE, {}, { decision: null }), null, {}],
    ["no hint: null", page(), hint("can_sign"), {}],
    ["no hint: a state that the page doesn't know", can(NONE, {}, { viewer_deny: { state: "later" as never } }), hint("can_sign"), {}],
    ["a signature is on its way", can(), hint("can_sign"), { line: line("sent", "Your signature was sent.") }],
  ])("%s", (_name, detail, explain, view) => {
    expect(buttons(detail, explain, view).map(([label]) => label)).not.toContain("Deny");
  });

  it("makes the stronger button the one that an AI check would press", () => {
    const objected = (check: string, provider: string | null) => can(NONE, { verdicts: [verdict(check, "deny", provider)] });
    expect(buttons(objected("first-check", "openai"), hint("can_sign"))).toEqual([["Release", "secondary"], ["Deny", "primary"]]);
    expect(buttons(objected("ci-workflow-edits", null), hint("can_sign"))).toEqual([["Release", "primary"], ["Deny", "secondary"]]);
  });

  it("a recorded deny takes the place of everything that it could make false", () => {
    const recorded = (detail: PRDetail, explain: ExplainHold | null) =>
      learn(
        knownFrom(detail, explain, PERSON_ID),
        { kind: "deny recorded", deny: { deny_id: "9".repeat(64), pr: 7, person_id: PERSON_ID, reason: "No.", at: DENY.at, overruled: false } },
        0,
      );
    for (const [detail, explain] of [
      [can(), hint("can_sign")],
      [can(NONE, PASSED), null],
      [can(NONE, RELEASED), released([BOB])],
      [can(ONE_OF_TWO), hint("can_sign", 1, ONE_OF_TWO)],
    ] as const) {
      const known = recorded(detail, explain);
      expect(boxOf(known)).toEqual({
        state: "deny_recorded",
        says: ["Your deny is recorded", "Use Refresh to see what it changed."],
        notes: [],
        button: "Refresh (reload)",
      });
      expect(stateBanners(known, null, { names: NAMES }).map(({ title }) => plain(title))).toEqual(["Your deny is recorded"]);
    }
  });
});
