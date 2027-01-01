/**
 * One case per rule of releasefacts.ts, in the order of section 1 of the addendum to
 * the #365 plan. The random walks (s419_random_steps.test.tsx) check the same rules
 * through the page.
 */
import { describe, expect, it } from "vitest";
import type { DenyView, ExplainHold, PRDetail, ReleaseRequest } from "../api/client";
import { PERSON_ID } from "../testing/gate";
import { BOB, DECISION, DENY, DETAIL, EXPLAIN, RELEASE, RELEASE_REQUEST } from "../testing/readFactRows";
import { decisionBox, decisionState, plain, stateBanners } from "./decisionbox";
import { prBadgeStatus } from "./prwords";
import {
  canDeny,
  denyNotRead,
  hasSignedPage,
  isDenied,
  isOver,
  isReleased,
  knownFrom,
  learn,
  nothingKnown,
  pageDenies,
  readerDenied,
  requestFacts,
  startOver,
  type Answer,
  type Known,
} from "./releasefacts";
import { releaseBlock } from "./releasewords";

const NEWER = "e".repeat(64);
const OTHER = "rrq_" + "9".repeat(32);
const CAROL = "per_" + "c".repeat(32);
const D1 = { ...DENY, person_id: BOB };
const D2 = { ...DENY, deny_id: "f".repeat(64), person_id: CAROL };

function view(state: DenyView["state"], ...denies: Array<typeof DENY>): DenyView {
  return {
    state,
    needed: denies.length === 0 ? 0 : 1,
    people: denies.length,
    items: denies.map((deny) => ({ ...deny, head_sha: "1".repeat(40), overruled: state === "overruled" })),
  };
}
const NONE = view("none");

const page = (
  denies: DenyView = NONE,
  decision: Partial<NonNullable<PRDetail["decision"]>> = {},
  detail: Partial<PRDetail> = {},
): PRDetail => ({ ...DETAIL, denies, decision: { ...DETAIL.decision!, denies, ...decision }, ...detail });
const hint = (change: Partial<ExplainHold> = {}, open: string | null = null): ExplainHold => ({
  ...EXPLAIN,
  ...change,
  release: { ...EXPLAIN.release, ...change.release, ...(open ? { approve_url: `/release-requests/${open}` } : {}) },
});
const request = (
  { id = RELEASE, lists = [], signers = [], needed = 1, satisfied = false, status = "open", created = RELEASE_REQUEST.created_at }: {
    id?: string;
    lists?: Array<typeof DENY>;
    signers?: string[];
    needed?: number;
    satisfied?: boolean;
    status?: ReleaseRequest["status"];
    created?: string;
  } = {},
): ReleaseRequest => ({
  ...RELEASE_REQUEST,
  release_request_id: id,
  status,
  created_at: created,
  action: { ...RELEASE_REQUEST.action, overrules: lists.map((deny) => deny.deny_id).join(",") },
  overrules: lists,
  approvals: signers.map((person_id) => ({ person_id, credential_id: "c", signed_at: "2026-12-27T12:00:00Z", seq: 1 })),
  quorum: { required_people: needed, approved_people: signers.length, satisfied },
});

/** When a request that replaced the other one was made. */
const LATER = "2027-01-01T00:00:00Z";
const NOTHING = nothingKnown(PERSON_ID);
const RELEASED = page(NONE, { passes: true });
const RELEASED_HINT = hint({ passes: true, requires_person: false, viewer: undefined, release: { ...EXPLAIN.release, allowed: false } });
const NO_RELEASE = hint({ viewer: undefined, release: { ...EXPLAIN.release, allowed: false } });

const read = (detail: PRDetail, explain: ExplainHold | null = null): Answer => ({ kind: "page", detail, explain });
const alone = (explain: ExplainHold, reason = false): Answer => ({ kind: "explain", explain, reason });
const about = (one: ReleaseRequest): Answer => ({ kind: "request", request: one });
/** Learns each answer, asked for after the one before it had arrived. */
const after = (known: Known, ...answers: Answer[]): Known =>
  answers.reduce((all, answer) => learn(all, answer, all.time), known);
/** Learns answers that were all asked for at the same moment, so none is surely newer. */
const together = (known: Known, ...answers: Answer[]): Known =>
  answers.reduce((all, answer) => learn(all, answer, known.time), known);

const released = (known: Known) => isReleased(known, DECISION);
const text = (known: Known) => decisionBox(known).text.map(plain).join(" ");
const banner = (known: Known) => stateBanners(known, null, { names: { [BOB]: "bob" } }).map(({ title }) => plain(title)).join(" ");
const block = (known: Known, one = request()) => releaseBlock(one, { changed: false, known });

describe("what the pull request page knows about the release", () => {
  it("rule 1: takes in an explainHold whose getPR failed, or that was read for a reason", () => {
    for (const reason of [false, true]) {
      const known = after(NOTHING, read(page(), hint()), alone(hint({ denies: view("stops", D1) }), reason));
      expect(isDenied(known)).toBe(true);
      expect(block(known)?.text).toContain("Someone denied this pull request");
    }
  });

  it("rule 2: keeps the facts of the old decision", () => {
    const known = after(NOTHING, read(RELEASED, RELEASED_HINT), read(page(NONE, { decision_id: NEWER })));
    expect(released(known)).toBe(true);
    expect(isReleased(known, NEWER)).toBe(false);
  });

  it("rule 3: joins the denies of every answer and counts the people", () => {
    const stops = view("stops", D1);
    const known = together(NOTHING, read(page(stops), hint({ denies: stops })), about(request({ lists: [D1, D2] })));
    expect(pageDenies(known)).toMatchObject({ state: "stops", people: 2 });
    expect(banner(known)).toBe("Denied by 2 people");
    const twice = together(NOTHING, read(page(stops), hint({ denies: view("stops", { ...D2, person_id: BOB }) })));
    expect(pageDenies(twice)).toMatchObject({ people: 1, items: [{}, {}] });
  });

  it.each([
    ["it expired", [about(request({ status: "expired" }))]],
    ["it misses a known deny", [about(request()), alone(hint({ denies: view("stops", D1) }))]],
    ["the reader signed it and can sign a new one", [about(request({ signers: [PERSON_ID], needed: 2 })), alone(hint())]],
    ["another one is open", [about(request()), alone(hint({}, OTHER))]],
    ["another one was made after it", [about(request()), about(request({ id: OTHER, status: "expired", created: LATER }))]],
  ])("rule 4: a request is over when %s, and stays over", (_, answers) => {
    const known = after(NOTHING, read(page(), hint()), ...answers);
    expect(isOver(known, RELEASE)).toBe(true);
    const later = after(known, about(request()), read(page(), hint({}, RELEASE)));
    expect(isOver(later, RELEASE)).toBe(true);
    expect(block(later)).not.toBeNull();
    expect(isOver(startOver(later), RELEASE)).toBe(true);
  });

  it("rule 4: a request that was superseded is open again once a later answer says so", () => {
    const start = after(NOTHING, read(page(), hint({}, RELEASE)), about(request()));
    const gone = after(start, read(page(NONE, {}, { current: false }), NO_RELEASE), about(request({ status: "superseded" })));
    expect(block(gone)).not.toBeNull();
    for (const known of [gone, startOver(gone)]) {
      const back = after(known, read(page(), hint({}, RELEASE)));
      expect(isOver(back, RELEASE)).toBe(false);
      expect(block(back)).toBeNull();
      // Its last answer on screen still says superseded, so the key waits for a new one.
      expect(block(back, request({ status: "superseded" }))?.text).toBe("We can't tell whether this request can still be signed.");
      expect(block(after(known, read(page()), about(request())))).toBeNull();
      // An answer from before it was superseded doesn't bring it back.
      expect(isOver(learn(known, about(request()), 0), RELEASE)).toBe(true);
      expect(isOver(learn(known, alone(hint({}, RELEASE)), 0), RELEASE)).toBe(true);
    }
  });

  it("rule 4: a signature waits again once its request is open again", () => {
    const mine = request({ signers: [PERSON_ID], needed: 2 });
    const gone = after(NOTHING, read(page()), about(mine), about({ ...mine, status: "superseded" }));
    expect(hasSignedPage(gone)).toBe(false);
    expect(hasSignedPage(after(gone, alone(hint({ viewer: "already_signed" }, RELEASE))))).toBe(true);
  });

  describe("rule 4: a late answer about an older request never ends the newer one", () => {
    const signedOther = hint({ viewer: "already_signed" }, OTHER);
    it("when a deny came between them", () => {
      const stops = view("stops", D1);
      const known = learn(after(NOTHING, read(page(stops), { ...signedOther, denies: stops })), about(request()), 0);
      expect(isOver(known, OTHER)).toBe(false);
      expect(isOver(known, RELEASE)).toBe(true);
      expect(hasSignedPage(known)).toBe(true);
    });
    it("when the page has read when each was made", () => {
      const known = learn(after(NOTHING, read(page()), about(request({ id: OTHER, created: LATER }))), about(request()), 0);
      expect(isOver(known, OTHER)).toBe(false);
      expect(isOver(known, RELEASE)).toBe(true);
      const turned = learn(after(NOTHING, read(page()), about(request())), about(request({ id: OTHER, created: LATER })), 0);
      expect(isOver(turned, RELEASE)).toBe(true);
      expect(isOver(turned, OTHER)).toBe(false);
    });
    it("when nothing tells which is newer: it offers neither until a later answer", () => {
      const known = learn(after(NOTHING, read(page(), signedOther)), about(request()), 0);
      expect(hasSignedPage(known)).toBe(false);
      expect(text(known)).toBe("Use Refresh.");
      expect(hasSignedPage(after(known, read(page(), signedOther)))).toBe(true);
      expect(block(known)).toMatchObject({ text: "We can't tell whether this request can still be signed.", panel: null });
      expect(block(after(known, read(page(), signedOther)))?.text).toContain("ran out or was replaced");
      const newer = after(known, about(request()));
      expect(block(newer)).toBeNull();
      expect(isOver(newer, OTHER)).toBe(true);
      // The same the other way round.
      const turned = learn(after(NOTHING, read(page()), about(request())), alone(signedOther), 0);
      expect(block(turned)?.text).toContain("We can't tell");
      expect(block(after(turned, about(request())))).toBeNull();
    });
  });

  describe("rule 4: a request that ran out after a change was taken back", () => {
    const gone = after(NOTHING, read(page(), hint({}, RELEASE)), about(request()), about(request({ status: "superseded" })));
    const RAN_OUT = { text: "This request ran out or was replaced, so it can't be signed any more.", panel: "notice" };
    const CHANGED = { text: "This pull request changed or was denied, so this can't be signed any more.", panel: "stale" };

    it("S-470-1: a later answer that shows that the decision is current says that it ran out", () => {
      for (const answer of [
        alone(hint()),
        alone(hint({}, OTHER)),
        about(request({ id: OTHER, created: LATER })),
        about(request({ id: OTHER, status: "expired", created: LATER })),
      ]) {
        const known = after(gone, answer);
        expect(block(known)).toMatchObject(RAN_OUT);
        expect(block(known, request({ status: "superseded" }))).toMatchObject(RAN_OUT);
        expect(isOver(known, RELEASE)).toBe(true);
      }
    });

    it("S-470-1: an answer that wasn't asked for since, or that is superseded too, doesn't", () => {
      expect(block(learn(gone, about(request({ id: OTHER, created: LATER })), 0))).toMatchObject(CHANGED);
      expect(block(learn(gone, alone(hint({}, OTHER)), 0))).toMatchObject(CHANGED);
      expect(block(after(gone, about(request({ id: OTHER, status: "superseded", created: LATER }))))).toMatchObject(CHANGED);
      // It says that a release can't start, so nothing shows that the change was taken back.
      expect(block(after(gone, alone(NO_RELEASE)))?.panel).toBe("stale");
    });

    it("S-470-1: a request that had ended already is no different", () => {
      const expired = after(NOTHING, read(page()), about(request({ status: "expired" })), about(request({ status: "superseded" })));
      expect(block(expired)).toMatchObject(CHANGED);
      expect(block(after(expired, alone(hint())))?.text).toBe("This request expired before enough people signed it.");
      expect(block(learn(expired, alone(hint()), 0))).toMatchObject(CHANGED);
    });

    it("S-470-1: a request that enough people signed goes on saying that the pull request changed", () => {
      const done = request({ signers: [BOB], satisfied: true, status: "superseded" });
      const known = after(NOTHING, read(page()), about(done), alone(hint()));
      expect(block(known, done)?.text).toContain("The pull request has changed since.");
    });
  });

  describe("rule 4: the reader's signature is on a request that may have run out", () => {
    const mine = request({ signers: [PERSON_ID], needed: 2 });
    const start = after(NOTHING, read(page(), hint()));
    const CANT_TELL = "We can't tell whether this request can still be signed.";
    const both = (...answers: Answer[]) => together(start, ...answers);

    it("S-470-3: an explainHold that overlaps it finds none open, in either order", () => {
      for (const known of [both(alone(hint()), about(mine)), both(about(mine), alone(hint()))]) {
        expect(block(known, mine)?.text).toBe(CANT_TELL);
        expect(hasSignedPage(known)).toBe(false);
        expect(decisionState(known)).toEqual({ state: "unknown", opens: "dialog" });
        // A later answer settles it.
        for (const answer of [about(mine), alone(hint({ viewer: "already_signed" }, RELEASE))]) {
          expect(block(after(known, answer), mine)?.text).toBe("You've signed. Waiting for someone else.");
        }
        expect(block(after(known, alone(hint())), mine)?.text).toContain("ran out or was replaced");
        expect(decisionState(after(known, alone(hint()))).state).toBe("can_sign");
      }
    });

    it("S-470-3: the same when only another explainHold shows the signature", () => {
      const signed = alone(hint({ viewer: "already_signed" }, RELEASE));
      for (const known of [both(alone(hint()), signed), both(signed, alone(hint()))]) {
        expect(hasSignedPage(known)).toBe(false);
        expect(decisionState(known).state).not.toBe("already_signed");
        expect(hasSignedPage(after(known, signed))).toBe(true);
      }
    });

    it("S-470-3: a request that a later explainHold named is open, though an older start answer comes in after that", () => {
      const none = learn(start, alone(hint()), start.time);
      const named = after(none, alone(hint({ viewer: "already_signed" }, RELEASE)));
      const known = learn(named, about(mine), start.time);
      expect(requestFacts(known, RELEASE)?.unsure).toBeNull();
      expect(block(known, mine)?.text).toBe("You've signed. Waiting for someone else.");
      expect(hasSignedPage(known)).toBe(true);
      // So is one that a later read of the request showed.
      expect(hasSignedPage(learn(after(none, about(mine)), about(mine), start.time))).toBe(true);
    });

    it("S-470-3: one that the reader hasn't signed keeps its key", () => {
      for (const known of [both(alone(hint()), about(request())), both(about(request()), alone(hint()))]) {
        expect(requestFacts(known, RELEASE)?.unsure).toBeNull();
        expect(block(known)).toBeNull();
      }
    });

    it("S-470-3: one that lists a deny which the explainHold didn't know is newer", () => {
      const stops = view("stops", D1);
      const newer = request({ lists: [D1], signers: [PERSON_ID], needed: 2 });
      for (const known of [both(alone(hint()), about(newer)), both(about(newer), alone(hint()))]) {
        expect(hasSignedPage(known)).toBe(true);
      }
      // An explainHold that knew it can be the newer one, also when one from before the deny comes after it.
      const knew = alone(hint({ denies: stops }));
      expect(hasSignedPage(both(knew, about(newer)))).toBe(false);
      expect(hasSignedPage(both(knew, alone(hint()), about(newer)))).toBe(false);
    });

    it("S-470-3: one that enough people signed isn't in doubt", () => {
      const done = request({ signers: [PERSON_ID], satisfied: true, status: "released" });
      for (const known of [both(alone(hint()), about(done)), both(about(done), alone(hint()))]) {
        expect(requestFacts(known, RELEASE)?.unsure).toBeNull();
      }
    });

    it("S-470-2: a hint that overlaps it doesn't say that the reader can sign", () => {
      const other = alone(hint({}, OTHER));
      for (const known of [
        both(other, about(mine)),
        both(about(mine), other),
        // The gate says superseded, and the hint is from before the signature.
        both(about({ ...mine, status: "superseded" }), other),
        both(other, about({ ...mine, status: "superseded" })),
      ]) {
        expect(text(known)).toBe("Use Refresh.");
        expect(decisionState(after(known, other)).state).toBe("can_sign");
        expect(decisionState(after(known, alone(hint({ viewer: "already_signed" }, RELEASE)))).state).toBe("already_signed");
      }
      // A request that misses a deny is over for good, so the signature on it says nothing.
      const stops = view("stops", D1);
      const denied = both(about({ ...mine, status: "superseded" }), read(page(stops), hint({ denies: stops })));
      expect(decisionState(denied).state).toBe("can_sign");
      // Someone else's signature says nothing about the reader.
      expect(decisionState(both(other, about(request({ signers: [BOB], needed: 2 })))).state).toBe("can_sign");
    });
  });

  it("rule 4: an older answer doesn't take back that enough people signed", () => {
    const done = request({ signers: [BOB], satisfied: true, status: "released" });
    const known = learn(after(NOTHING, read(page()), about(done)), about(request()), 0);
    expect(requestFacts(known, RELEASE)?.complete).toBe(true);
    // Nor does an answer from before the deny that undid it bring it back.
    const undone = after(NOTHING, read(page()), about(request({ signers: [BOB], status: "superseded" })));
    expect(requestFacts(learn(undone, about(done), 0), RELEASE)?.complete).toBe(false);
  });

  it("rule 4: a complete request outlives a deny that is too few to stop it", () => {
    const done = request({ signers: [BOB], satisfied: true, status: "released" });
    const known = after(NOTHING, read(RELEASED, RELEASED_HINT), about(done), read(page({ ...view("below", D1), needed: 2 }, { passes: true })));
    expect(isOver(known, RELEASE)).toBe(false);
    expect(released(known)).toBe(true);
  });

  describe("rule 5: released", () => {
    it.each<[string, Answer]>([
      ["getPR", read(RELEASED)],
      ["explainHold beside a getPR that is a moment too early", read(page(), RELEASED_HINT)],
      ["an overruled deny", read(page(view("stops", D1)), hint({ denies: view("overruled", D1), passes: true }))],
      ["a complete request", about(request({ signers: [BOB], satisfied: true, status: "released" }))],
    ])("is learned from %s", (_, answer) => {
      expect(released(after(NOTHING, answer))).toBe(true);
    });

    it("isn't undone by a getPR that still says that it doesn't pass", () => {
      expect(released(after(NOTHING, read(page(), RELEASED_HINT), read(page())))).toBe(true);
    });

    it.each<[string, Answer]>([
      ["a view that stops with a new deny", read(page(view("stops", D1)))],
      ["an open request that lists a new deny", about(request({ lists: [D1] }))],
      ["a request with enough people that doesn't count", about(request({ signers: [BOB], status: "superseded" }))],
    ])("is undone by %s", (_, answer) => {
      const known = after(NOTHING, read(RELEASED, RELEASED_HINT), answer);
      expect(released(known)).toBe(false);
      expect(isDenied(known)).toBe(true);
      expect(prBadgeStatus(known)).toBe("denied");
    });

    it("isn't undone by the request that an overruling release has replaced", () => {
      const known = together(
        NOTHING,
        read(page(view("overruled", D1), { passes: true })),
        about(request({ signers: [BOB], status: "superseded" })),
      );
      expect(released(known)).toBe(true);
    });

    it("isn't undone by a later read of that request either", () => {
      const spent = request({ signers: [BOB], status: "superseded" });
      for (const answer of [
        read(page(view("overruled", D1), { passes: true })),
        read(page(view("stops", D1)), hint({ denies: view("overruled", D1), passes: true, viewer: undefined, release: RELEASED_HINT.release })),
        about(request({ id: OTHER, lists: [D1], signers: [BOB], satisfied: true, status: "released", created: LATER })),
      ]) {
        for (const known of [after(NOTHING, answer, about(spent)), after(NOTHING, answer, about(spent), about(spent))]) {
          expect(released(known)).toBe(true);
          expect(isDenied(known)).toBe(false);
        }
      }
    });

    it("shows once a later answer says that it counts, though getPR was read during a change", () => {
      const moved = page(NONE, {}, { current: false, denies: view("stops", D1) });
      const done = request({ signers: [BOB], satisfied: true, status: "released" });
      for (const answer of [alone(RELEASED_HINT), about(done)]) {
        // explainHold says that an old decision passes too, so only the request shows that it is current.
        const state = answer.kind === "request" ? "released" : "stale";
        expect(decisionState(after(NOTHING, read(moved), answer)).state).toBe(state);
        const undenied = read(page(NONE, {}, { current: false }));
        expect(decisionState(after(NOTHING, undenied, answer)).state).toBe(state);
        // One from before the change says nothing about now.
        expect(decisionState(together(NOTHING, undenied, answer)).state).toBe("stale");
      }
    });

    it("isn't brought back by an older answer once such a request has been read too", () => {
      const stops = view("stops", D1, D2);
      const known = after(NOTHING, read(page(stops), hint({ denies: stops })), about(request({ signers: [BOB], status: "superseded" })));
      expect(released(learn(known, read(page(view("overruled", D1), { passes: true })), 0))).toBe(false);
    });

    it("says so when nothing names the deny yet", () => {
      const known = after(NOTHING, read(RELEASED, RELEASED_HINT), about(request({ signers: [BOB], status: "superseded" })));
      expect(text(known)).toBe("Someone denied this, so the release doesn't count. Use Refresh to read the deny.");
    });
  });

  it("rule 6: finished checks never go back, and offer no release", () => {
    const running = page(NONE, { status: "deciding", recorded_seq: null, passes: null, complete: false });
    const known = after(NOTHING, read(running, hint()), read(running, hint({ outcome: "deciding", viewer: undefined })));
    expect(decisionState(known)).toEqual({ state: "finished", opens: null });
    expect(text(known)).toBe("The checks have finished. Use Refresh to see the result.");
    expect(prBadgeStatus(known)).toBe("finished");
  });

  describe("rule 6: which checks have a verdict only grows", () => {
    const FIRST = { check: "ci-workflow-edits", kind: "deny" as const, at: 1, seq: 3, run: null };
    const early = page(NONE, { complete: false, verdicts: [FIRST] });
    const none = { ...EXPLAIN.release, allowed: false };
    const waits = (...pending: string[]) =>
      hint({
        viewer: undefined,
        requires_person: false,
        release: none,
        reasons: [{ check_id: FIRST.check, verdict: "deny", weight: 1 }],
        pending_checks: pending,
      });
    const all = hint({ reasons: ["ci-workflow-edits", "first-check"].map((check_id) => ({ check_id, verdict: "deny", weight: 1 })) });
    const FINISHED = "The checks have finished. Use Refresh to see the result.";

    it("S-457-4 an older getPR takes no verdict back, and offers no release", () => {
      for (const known of [
        after(NOTHING, read(early, all)),
        after(NOTHING, read(page(), hint()), read(early, waits("first-check"))),
        after(NOTHING, read(early, waits("first-check")), about(request())),
        // Its two halves are in different answers.
        after(NOTHING, read(early, waits("first-check")), read(page(NONE, { complete: false, verdicts: [{ ...FIRST, check: "first-check" }] }))),
      ]) {
        expect(decisionState(known)).toEqual({ state: "finished", opens: null });
        expect(text(known)).toBe(FINISHED);
        expect(prBadgeStatus(known)).toBe("finished");
      }
    });

    it("S-457-4 a release counts, also beside a getPR from before the last verdict", () => {
      const known = after(NOTHING, read(early, RELEASED_HINT));
      expect(decisionState(known)).toEqual({ state: "released", opens: null });
      expect(prBadgeStatus(known)).toBe("released");
    });

    it("S-457-4 an older explainHold names no check that has a verdict", () => {
      const both = page(NONE, { complete: false, verdicts: [FIRST, { ...FIRST, check: "first-check" }] });
      expect(text(together(NOTHING, read(both), alone(waits("first-check", "slow"))))).toContain("Still waiting for `slow`.");
    });

    it("S-457-4 a Refresh reads it all again", () => {
      const known = after(startOver(after(NOTHING, read(early, all))), read(early, waits("first-check")));
      expect(decisionState(known)).toEqual({ state: "waiting", opens: null });
      expect(prBadgeStatus(known)).toBe("held");
    });

    it("a result that only explainHold has doesn't mean that the checks have finished", () => {
      const running = page(NONE, { status: "deciding", recorded_seq: null, passes: null, complete: false });
      const known = after(NOTHING, read(running, waits("first-check")));
      expect(decisionState(known)).toEqual({ state: "behind", opens: null });
      expect(prBadgeStatus(known)).toBe("behind");
      expect(banner(known)).toBe("There's a newer result");
      expect(text(known)).toContain("Still waiting for `first-check`.");
    });
  });

  it("rule 7: a decision that only explainHold names is newer, unless it is in the history", () => {
    const later = hint({ decision_id: NEWER });
    const known = after(NOTHING, read(page(), later));
    expect(decisionState(known)).toMatchObject({ state: "changed", opens: null });
    expect(block(known)?.text).toBe("This pull request changed, so this can't be signed any more.");
    const row = { ...DETAIL.decision!, decision_id: NEWER, deny_state: "none" as const };
    expect(decisionState(after(NOTHING, read(page(NONE, {}, { history: [row] }), later))).state).toBe("unknown");
    // It was the gate's latest decision, and an older policy is installed again.
    expect(decisionState(after(known, alone(hint()))).state).toBe("can_sign");
    expect(decisionState(learn(known, alone(hint()), 0)).state).toBe("changed");
    expect(decisionState(after(NOTHING, read(page(NONE, {}, { history: [row] })), alone(later))).state).toBe("changed");
    // getPR has caught up.
    expect(decisionState(after(known, read(page(NONE, { decision_id: NEWER }), later))).state).toBe("can_sign");
  });

  it("rule 8: no release now holds until a later explainHold, or a getPR that passes", () => {
    const known = after(NOTHING, read(page(), NO_RELEASE));
    expect(decisionState(known)).toMatchObject({ state: "blocked", opens: null });
    expect(decisionState(after(known, read(page()))).state).toBe("blocked");
    expect(decisionState(after(known, read(page(), hint()))).state).toBe("can_sign");
    expect(decisionState(after(known, read(RELEASED))).state).toBe("released");
  });

  it("rule 9: no missing hint erases a signature, and it belongs to one request", () => {
    const signed = after(NOTHING, read(page(), hint({ viewer: "already_signed" }, RELEASE)));
    for (const known of [after(signed, read(page())), after(signed, read(page(), hint({ viewer: undefined }, RELEASE)))]) {
      expect(hasSignedPage(known)).toBe(true);
      expect(block(known)?.text).toBe("You've signed. Waiting for someone else.");
    }
    const next = after(signed, about(request({ id: OTHER })));
    expect(hasSignedPage(next)).toBe(false);
    expect(block(next, request({ id: OTHER }))).toBeNull();
  });

  it("rule 10: who can sign is only as good as the latest explainHold", () => {
    const known = after(NOTHING, read(page(), hint()));
    expect(text(known)).toBe("One person needs to release it. You can.");
    expect(text(after(known, read(page())))).toBe("Use Refresh.");
    expect(text(after(known, read(page(), hint({ viewer: undefined }))))).toBe("A person with a key can release it.");
    expect(text(after(known, { kind: "doubt" }))).toBe("Use Refresh.");
  });

  it("S-472-7 an explainHold that allows no release leaves noneOpen as it was", () => {
    const first = after(NOTHING, read(page(), hint()));
    const before = first.decisions[DECISION]!.noneOpen;
    expect(before).not.toBeNull();
    const later = after(first, read(page(), NO_RELEASE));
    expect(later.decisions[DECISION]!.noneOpen).toEqual({ ids: before!.ids, at: before!.at });
  });

  it("rule 12: a Refresh keeps only signatures and ended requests", () => {
    const known = after(
      NOTHING,
      read(RELEASED, RELEASED_HINT),
      about(request({ id: OTHER, status: "expired" })),
      about(request({ signers: [PERSON_ID], needed: 2 })),
    );
    const fresh = startOver(known);
    expect(released(fresh)).toBe(false);
    expect(isOver(fresh, OTHER)).toBe(true);
    expect(hasSignedPage(after(fresh, read(page())))).toBe(true);
  });

  it("S-432-3: a request whose signature the gate refused isn't offered until a later answer says it is open", () => {
    const refused = after(NOTHING, read(page(), hint({}, RELEASE)), { kind: "signature refused", request: request() });
    for (const known of [
      refused,
      after(refused, read(page())),
      after(refused, read(page(), hint({ viewer: undefined }, RELEASE))),
      learn(refused, about(request()), 0),
      learn(refused, read(page(), hint({}, RELEASE)), 0),
    ]) {
      expect(block(known)?.text).toBe("The gate refused your signature, so this can't be signed any more.");
    }
    // It refused while another policy was installed.
    expect(block(after(refused, about(request())))).toBeNull();
    expect(block(after(refused, alone(hint({}, RELEASE))))).toBeNull();
    expect(block(after(refused, about(request({ signers: [PERSON_ID], needed: 2 }))))?.text).toContain("You've signed.");
    expect(block(refused, request({ id: OTHER }))).toBeNull();
  });

  it("offers no start after a refused one until an answer says that a release can start", () => {
    const refused = after(NOTHING, read(page()), { kind: "start refused", decision: DECISION });
    expect(decisionState(refused).opens).toBeNull();
    expect(decisionState(after(refused, read(page()))).opens).toBeNull();
    expect(decisionState(after(refused, read(page(), hint()))).opens).not.toBeNull();
    // Someone without a usable key gets no hint, but can still start one for someone else.
    expect(decisionState(after(refused, read(page(), hint({ viewer: undefined })))).opens).not.toBeNull();
    expect(decisionState(after(refused, read(page(), NO_RELEASE))).opens).toBeNull();
  });
});

describe("facts-pair: getPR and explainHold of one read disagree, each way round", () => {
  const stops = view("stops", D1);
  const running = page(NONE, { status: "deciding", recorded_seq: null, passes: null, complete: false });
  it.each<[string, PRDetail, ExplainHold, string]>([
    ["the release, explainHold first", page(), RELEASED_HINT, "released"],
    ["the release, getPR first", RELEASED, hint({ viewer: undefined }), "released"],
    ["a newer commit, explainHold first", page(), NO_RELEASE, "blocked"],
    ["a newer commit, getPR first", page(NONE, {}, { current: false }), hint(), "stale"],
    ["finished checks, explainHold first", running, hint(), "finished"],
    ["finished checks, getPR first", page(), hint({ outcome: "deciding", viewer: undefined }), "unknown"],
  ])("about %s", (_, detail, explain, state) => {
    expect(decisionState(together(NOTHING, read(detail, explain))).state).toBe(state);
  });
  it.each<[string, PRDetail, ExplainHold]>([
    ["explainHold", page(), hint({ denies: stops })],
    ["getPR", page(stops), hint()],
  ])("about a deny that only %s knows", (_, detail, explain) => {
    const known = together(NOTHING, read(detail, explain));
    expect(prBadgeStatus(known)).toBe("denied");
    expect(decisionBox(known).buttons[0]?.label).toBe("Overrule and release");
    expect(banner(known)).toBe("Denied by bob");
    expect(pageDenies(known).items).toHaveLength(1);
    expect(block(known)?.text).toContain("Someone denied this pull request");
  });
});

describe("facts-order: the same answers in any order offer the same", () => {
  const orders = <T,>(all: T[]): T[][] =>
    all.length < 2 ? [all] : all.flatMap((one, i) => orders(all.filter((_, j) => j !== i)).map((rest) => [one, ...rest]));
  it.each<[string, Answer[], string]>([
    ["a release and older answers", [read(page(), RELEASED_HINT), alone(hint({ viewer: undefined })), about(request())], "released"],
    [
      "a release, then a deny",
      [read(page(view("stops", D1)), hint({ denies: view("stops", D1) })), about(request({ signers: [BOB], satisfied: true, status: "released" }))],
      "can_sign",
    ],
    [
      "a deny, then a release that overrules it",
      [read(page(view("stops", D1)), hint({ denies: view("stops", D1) })), alone(hint({ denies: view("overruled", D1), passes: true, viewer: undefined }))],
      "released",
    ],
  ])("%s", (_, answers, state) => {
    for (const order of orders(answers)) {
      const known = together(NOTHING, ...order);
      expect(decisionState(known).state).toBe(state);
      expect(isDenied(known)).toBe(state !== "released");
    }
  });
});

it("facts-ended: nothing that arrives later brings a key button back for a request that is over", () => {
  const later: Answer[] = [
    about(request()),
    read(page(), hint({}, RELEASE)),
    read(page(), null),
    alone(hint({}, RELEASE)),
    { kind: "doubt" },
  ];
  const ends: Answer[] = [
    about(request({ status: "expired" })),
    about(request({ id: OTHER, created: LATER })),
    alone(hint({}, OTHER)),
  ];
  for (const end of ends) {
    let known = after(NOTHING, read(page(), hint({}, RELEASE)), about(request()));
    expect(block(known)).toBeNull();
    known = after(known, end);
    for (const answer of later) {
      known = after(known, answer);
      expect(block(known)).not.toBeNull();
      expect(block(after(startOver(known), read(page(), hint({}, RELEASE))))).not.toBeNull();
    }
  }
});

it("facts-deny: a deny blocks a request that doesn't list it, whichever answer names it", () => {
  const stops = view("stops", D1);
  const start = after(NOTHING, read(page(), hint({}, RELEASE)), about(request()));
  for (const answer of [
    read(page(stops)),
    read(page(NONE, {}, { denies: stops })),
    read(page(), hint({ denies: stops })),
    alone(hint({ denies: stops })),
    alone(hint({ denies: stops }), true),
    about(request({ id: OTHER, lists: [D1] })),
  ]) {
    const known = learn(start, answer, 0);
    expect(block(known)?.text).toContain("Someone denied this pull request");
    // An answer from before the deny doesn't take it back.
    expect(block(learn(known, read(page(), hint({}, RELEASE)), 0))).not.toBeNull();
  }
  // The one that lists it can be signed.
  expect(block(after(start, read(page(stops), hint({ denies: stops })), about(request({ id: OTHER, lists: [D1] }))), request({ id: OTHER, lists: [D1] }))).toBeNull();
});

it("one read on its own says the same without a reader", () => {
  expect(decisionState(knownFrom(page(), hint())).state).toBe("can_sign");
});

describe("own deny: what the page knows once the gate recorded the reader's deny", () => {
  const MINE = { ...DENY, deny_id: "9".repeat(64), person_id: PERSON_ID, pr: 7 };
  const PASSED = { status: "approved", passes: true } as const;
  const recorded: Answer = { kind: "deny recorded", deny: { ...MINE, overruled: false } };
  const open = after(NOTHING, read(page(NONE, PASSED)), recorded);

  it("only a read that names it says what it did, whenever the read was asked for", () => {
    for (const older of [read(page(NONE, PASSED)), read(RELEASED, RELEASED_HINT), alone(hint())]) {
      expect(denyNotRead(together(open, older))).toBe(true);
      expect(denyNotRead(after(open, older))).toBe(true);
    }
    expect(denyNotRead(after(open, read(page(view("stops", MINE)))))).toBe(false);
    expect(denyNotRead(after(open, alone(hint({ denies: view("stops", MINE) }))))).toBe(false);
  });

  it("doesn't say that the pull request is denied: the gate didn't either", () => {
    expect(isDenied(open)).toBe(false);
  });

  it("a request that doesn't list it gets no key, and one that does can be signed", () => {
    const held = after(NOTHING, read(page(), hint({}, RELEASE)), about(request()));
    expect(block(held)).toBeNull();
    const denied = after(held, recorded);
    expect(block(denied)).not.toBeNull();
    // An explainHold from before the deny names the same request, and changes nothing.
    expect(block(after(denied, alone(hint({}, RELEASE))))).not.toBeNull();
  });

  it("the reader can't deny it again until a release overrules theirs", () => {
    const can = { viewer_deny: { state: "can_deny" as const } };
    expect(canDeny(after(NOTHING, read({ ...page(), ...can })))).toBe(true);
    expect(canDeny(after(NOTHING, read({ ...page(), ...can }), recorded))).toBe(false);
    const overruled: DenyView = { state: "overruled", needed: 1, people: 1, items: [{ ...MINE, head_sha: DETAIL.decision!.head_sha, overruled: true }] };
    const released = { ...page(overruled, { passes: true }), ...can };
    expect(canDeny(after(NOTHING, read(released, { ...RELEASED_HINT, denies: overruled })))).toBe(true);
    // On a newer version that release doesn't count, and the deny stands again.
    expect(readerDenied(after(NOTHING, read({ ...released, current: false })))).toBe(true);
  });
});
