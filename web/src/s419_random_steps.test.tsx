/**
 * S-419-3 to S-419-5: random walks over the pull request page and its key
 * confirmation. After every step each sentence on either must hold by its row in
 * testing/releaseLines.ts, which says what newer answer makes it false.
 * testing/releaseWalk.tsx says how the walks work. A failure prints the seed and its steps.
 */
import { describe, expect, it, vi } from "vitest";
import { TEST_IDS } from "./testids";
import { byTestId, descendants, miniDocument, type MiniElement } from "./testing/miniDom";
import { placesOf, SENTENCES, type Context } from "./testing/releaseLines";
import { runWalk, SEEDS, type Coverage, type ReleaseWalk, type WalkOptions } from "./testing/releaseWalk";
import { withExtraSeeds } from "./testing/randomSteps";

const coverage: Coverage = { sentences: new Set(), steps: new Set() };
const nowhere = (): Coverage => ({ sentences: new Set(), steps: new Set() });

const LOADED = ["getPR 1: now", "explainHold 1: now", "getPRContent 1: now"];
const DIALOG = [...LOADED, "start", "start: answered"];
const SIGNED = [...DIALOG, "sign", "touch the key", "signature: answered"];
const SIGNED_ELSEWHERE = [...DIALOG, "the reader signs in another tab", "getPR 2: now", "explainHold 2: now"];

const SENT = ["sign", "touch the key", "signature: handled, answer late"];
const LOST = [...SENT, "signature: the late answer is lost", "getReleaseRequest 1: 500"];
const REFUSED = [...DIALOG, "sign", "touch the key", "signature: 403"];
const RELEASED = [...DIALOG, "someone else signs, no event", "the gate records the result", "getPR 2: now", "explainHold 2: now"];
const DENIED_DIALOG = ["someone denies it, no event", ...DIALOG];
/** A deny undoes the release, and only the request shows it. */
const UNDONE = [
  ...DIALOG,
  "someone else signs",
  "the gate records the result",
  "getPR 2: now",
  "explainHold 2: now",
  "someone denies it, no event",
  "getReleaseRequest 1: now",
  "close",
];
/** Closes the dialog before the page has read any of it. */
const releasedThenPushed = (read: number) => [
  "someone else signs, no event",
  "push, no event",
  "close",
  `getPR ${read}: now`,
  `explainHold ${read}: now`,
  `getPRContent ${read}: now`,
];
/** The page reads the signature, and then not who can sign. */
const SIGNED_THEN_UNKNOWN = [
  "the reader signs in another tab, no event",
  "getPR 2: now",
  "explainHold 2: now",
  "an event",
  "getPR 3: now",
  "explainHold 3: 500",
];

describe("random steps on the pull request page and the key confirmation", () => {
  it.each(withExtraSeeds(SEEDS))("S-419-5 says nothing that its row calls false: seed %i", async (seed) => {
    const { problem } = await runWalk(seed, coverage);
    if (problem) {
      throw new Error(problem);
    }
  });

  it("S-419-3 takes the same steps to the same screens for the same seed", async () => {
    const [first, again, other] = [
      (await runWalk(42, nowhere())).walk,
      (await runWalk(42, nowhere())).walk,
      (await runWalk(43, nowhere())).walk,
    ];
    expect(first.log.length).toBeGreaterThan(40);
    expect(again.log).toEqual(first.log);
    expect(again.screens).toEqual(first.screens);
    expect(other.log).not.toEqual(first.log);
  });

  describe("S-419-4 names a sentence that the table doesn't know", () => {
    const NEW = "Ask your team lead first.";
    const paragraph = (): MiniElement => {
      const line = miniDocument.createElement("p");
      line.textContent = NEW;
      return line;
    };
    /** Changes the page after the dialog has opened, and checks it again. */
    const checked = async (change: (walk: ReleaseWalk) => void): Promise<string | null> => {
      let found: string | null = null;
      const inspect = (walk: ReleaseWalk) => {
        expect(walk.check()).toBeNull();
        change(walk);
        found = walk.check();
      };
      expect((await runWalk(1, nowhere(), { script: DIALOG, inspect })).problem).toBeNull();
      return found;
    };
    const unknown = (where: string) =>
      `Unknown line in the ${where}: "${NEW}". Add it to web/src/testing/releaseLines.ts, with what makes it false.`;

    it("in the state banner", async () => {
      expect(await checked((walk) => void walk.banner!.appendChild(paragraph()))).toContain(unknown("state banner"));
    });
    it("in the decision box", async () => {
      expect(await checked((walk) => void walk.panel!.appendChild(paragraph()))).toContain(unknown("decision box"));
    });
    it("in the dialog", async () => {
      expect(await checked((walk) => void walk.confirmation!.appendChild(paragraph()))).toContain(
        unknown("key confirmation"),
      );
    });
    it("at the end of a line that it knows", async () => {
      const problem = await checked((walk) => {
        const text = descendants(walk.panel!).find((child) => child.textContent === "2 people need to release it. You can be one of them.")!;
        text.appendChild(miniDocument.createTextNode(` ${NEW}`));
      });
      expect(problem).toContain(unknown("decision box"));
    });
    it("but not inside the closed section with what the key signs", async () => {
      const problem = await checked(
        (walk) => void byTestId(walk.confirmation!, TEST_IDS.keyConfirmationSigns)!.appendChild(paragraph()),
      );
      expect(problem).toBeNull();
    });
  });

  /** Steps that the fixed seeds don't take, to lines that the page gets right. */
  it.each<[string, WalkOptions & { script: string[] }]>([
    [
      "\"Nothing was signed.\" once the page has read the release",
      { signersNeeded: 1, script: [...DIALOG, "sign", "cancel the key prompt", "someone else signs, no event", "the gate records the result, no event", "getPR 2: now", "explainHold 2: now"] },
    ],
    [
      "the key beside a deny that the request doesn't list",
      { script: [...DIALOG, "someone denies it", "getPR 2: now", "explainHold 2: now"] },
    ],
  ])("doesn't show %s", async (_, options) => {
    expect((await runWalk(1, nowhere(), { signersNeeded: 2, deniesNeeded: 1, ...options })).problem).toBeNull();
  });

  /** The steps that led to each fault of #406 and #432, and the sentence that was false after them. */
  const ONCE_WRONG: Array<[string, Context["place"], string, WalkOptions & { script: string[] }]> = [
    [
      "#406 request ended",
      "panel",
      "You've signed",
      {
        script: [
          ...SIGNED_ELSEWHERE,
          "getReleaseRequest 1: now",
          "the request expires",
          "getReleaseRequest 2: now",
          "getPR 3: 500",
          "close",
        ],
      },
    ],
    [
      "#406 denied",
      "panel",
      "Approval recorded — waiting for 1 more people.",
      { script: [...SIGNED, "someone denies it", "getPR 3: now", "explainHold 3: 500"] },
    ],
    [
      "#406 denied",
      "panel",
      "Release recorded.",
      { signersNeeded: 1, script: [...SIGNED, "someone denies it", "getPR 3: now", "explainHold 3: 500"] },
    ],
    [
      "#432 fault 1",
      "dialog",
      "0 of 2 people have signed.",
      {
        script: [
          ...SIGNED_ELSEWHERE,
          "getReleaseRequest 1: 500",
          "someone else signs",
          "getPR 3: now",
          "explainHold 3: now",
        ],
      },
    ],
    [
      "#432 fault 2",
      "dialog",
      "You've signed. Waiting for someone else.",
      {
        script: [
          ...SIGNED_ELSEWHERE,
          "getReleaseRequest 1: now",
          "the request expires",
          "getPR 3: now",
          "explainHold 3: now",
        ],
      },
    ],
    [
      "#432 fault 3",
      "panel",
      "This decision is no longer releasable; the state was refreshed.",
      {
        signersNeeded: 1,
        script: [
          ...LOADED,
          "someone else signs, no event",
          "start",
          "start: answered",
          "someone denies it, no event",
          "getPR 2: now",
          "explainHold 2: now",
          "getPRContent 2: now",
        ],
      },
    ],
    [
      "#432 fault 4",
      "dialog",
      "Release with your key",
      {
        script: [
          ...DIALOG,
          "sign",
          "touch the key",
          "signature: 403",
          "someone denies it, no event",
          "explainHold, for the reason: now",
        ],
      },
    ],
    [
      "#432 fault 5",
      "dialog",
      "You've signed. Waiting for someone else.",
      {
        script: [
          ...LOADED,
          "the reader signs in another tab, no event",
          "start",
          "an event",
          "getPR 2: now",
          "explainHold 2: now",
          "the request expires",
          "start: answered",
        ],
      },
    ],
    [
      "#432 fault 6",
      "dialog",
      "This is already released. There's nothing left to sign.",
      {
        signersNeeded: 1,
        script: [
          ...DIALOG,
          "someone else signs",
          "getReleaseRequest 1: now",
          "the gate records the result",
          "getPR 2: now",
          "explainHold 2: now",
          "someone denies it",
          "getReleaseRequest 2: now",
        ],
      },
    ],
    [
      "#432 fault 7",
      "panel",
      "Nothing was signed.",
      { signersNeeded: 1, script: [...DENIED_DIALOG, "sign", ...releasedThenPushed(2)] },
    ],
    [
      "#432 fault 7",
      "panel",
      "Nothing was released. You're not allowed to release this.",
      {
        signersNeeded: 1,
        script: [
          ...DENIED_DIALOG,
          "sign",
          "touch the key",
          "signature: 403",
          "explainHold, for the reason: now",
          "getReleaseRequest 1: now",
          ...releasedThenPushed(3),
        ],
      },
    ],
    [
      "#432 fault 8",
      "dialog",
      "Nothing was signed.",
      { script: [...DIALOG, "sign", "cancel the key prompt", ...SIGNED_THEN_UNKNOWN] },
    ],
    [
      "#432 fault 8",
      "dialog",
      "Nothing was released. You're not allowed to release this.",
      {
        script: [
          ...DIALOG,
          "sign",
          "touch the key",
          "signature: 403",
          "explainHold, for the reason: now",
          "getReleaseRequest 1: 500",
          ...SIGNED_THEN_UNKNOWN,
        ],
      },
    ],
    [
      "#432 fault 8",
      "dialog",
      "We couldn't load the latest state. Close this and use Refresh before you try again.",
      {
        // The signature counted and its answer was lost.
        script: [
          ...DIALOG,
          "sign",
          "touch the key",
          "signature: handled, answer late",
          "signature: the late answer is lost",
          "getReleaseRequest 1: 500",
          "getPR 2: now",
          "explainHold 2: now",
          "an event",
          "getPR 3: now",
          "explainHold 3: 500",
        ],
      },
    ],
    [
      "#432 fault 8",
      "panel",
      "We can't tell if that went through",
      {
        script: [
          ...DIALOG,
          "sign",
          "touch the key",
          "signature: handled, answer late",
          "close",
          "getPR 2: now",
          "explainHold 2: now",
          "an event",
          "getPR 3: now",
          "explainHold 3: 500",
          "signature: the late answer is lost",
        ],
      },
    ],
    [
      "#432 fault 8",
      "dialog",
      "Release with your key",
      {
        script: [
          ...SIGNED_ELSEWHERE,
          "getReleaseRequest 1: 500",
          "an event",
          "getPR 3: now",
          "explainHold 3: 500",
        ],
      },
    ],
    [
      "#432 fault 8",
      "panel",
      "This request expired before enough people signed it.",
      {
        script: [
          ...DIALOG,
          "the request expires",
          "getReleaseRequest 1: now",
          ...SIGNED_THEN_UNKNOWN,
          "close",
        ],
      },
    ],
    [
      "#432 fault 2",
      "panel",
      "You've signed",
      { script: [...SIGNED_ELSEWHERE, "getReleaseRequest 1: now", "the request expires", "getPR 3: now", "explainHold 3: now", "getReleaseRequest 2: 500", "close"] },
    ],
    [
      "#432 fault 3",
      "panel",
      "This decision is no longer releasable; the state was refreshed.",
      { signersNeeded: 1, script: [...LOADED, "push, no event", "checks held it, no event", "start", "start: answered", "getPR 2: now", "explainHold 2: now", "getPRContent 2: now"] },
    ],
    [
      "#432 fault 4",
      "dialog",
      "Release with your key",
      { signersNeeded: 1, script: [...REFUSED, "someone else signs, no event", "explainHold, for the reason: now"] },
    ],
    [
      "#432 fault 4",
      "dialog",
      "Release with your key",
      { script: [...REFUSED, "push, no event", "explainHold, for the reason: now"] },
    ],
    [
      "#432 fault 4",
      "dialog",
      "0 of 2 people have signed.",
      { script: [...REFUSED, "the reader signs in another tab, no event", "explainHold, for the reason: now"] },
    ],
    [
      "#432 fault 4",
      "panel",
      "You'll need your release key.",
      { signersNeeded: 1, script: [...REFUSED, "someone else signs, no event", "explainHold, for the reason: now", "close"] },
    ],
    [
      "#432 fault 5",
      "panel",
      "You've signed",
      { script: [...LOADED, "the reader signs in another tab, no event", "start", "an event", "getPR 2: now", "explainHold 2: now", "the request expires", "start: answered", "close"] },
    ],
    [
      "#432 fault 6",
      "dialog",
      "This is already released. There's nothing left to sign.",
      { signersNeeded: 1, script: [...LOADED, "start", "someone else signs, no event", "the gate records the result", "getPR 2: now", "explainHold 2: now", "someone denies it, no event", "start: answered"] },
    ],
    [
      "#432 fault 7",
      "panel",
      "Your signature was sent. Waiting for the gate's answer.",
      { signersNeeded: 1, script: [...DENIED_DIALOG, ...SENT, "push, no event", "close", "getPR 2: now", "explainHold 2: now", "getPRContent 2: now"] },
    ],
    [
      "#432 fault 7",
      "dialog",
      "We couldn't load the latest state. Close this and use Refresh before you try again.",
      { signersNeeded: 1, script: [...DENIED_DIALOG, ...LOST, "push, no event", "getPR 2: now", "explainHold 2: now", "getPRContent 2: now"] },
    ],
    [
      "#432 fault 8",
      "dialog",
      "We couldn't load the latest state. Close this and use Refresh before you try again.",
      { signersNeeded: 1, script: [...DIALOG, ...LOST, "the gate records the result, no event", "getPR 2: now", "explainHold 2: now", "push, no event", "checks held it", "getPR 3: now", "explainHold 3: now", "getPRContent 3: now"] },
    ],
    [
      "#432 fault 9",
      "panel",
      "A person with a key can release it.",
      { signersNeeded: 1, script: [...LOADED, "someone else signs", "getPR 2: now", "explainHold 2: now"] },
    ],
    [
      "#432 fault 9",
      "panel",
      "Denied by Unknown person",
      { signersNeeded: 1, script: ["someone denies it, no event", ...LOADED, "an event", "getPR 2: now", "someone else signs, no event", "explainHold 2: now"] },
    ],
    [
      "#432 fault 9",
      "panel",
      "Approval recorded — waiting for 1 more people.",
      { script: [...SIGNED, "someone else signs", "getPR 3: now", "explainHold 3: now"] },
    ],
    [
      "#432 fault 9",
      "dialog",
      "Release with your key",
      { signersNeeded: 1, script: [...DIALOG, "someone else signs", "getPR 2: now", "explainHold 2: now"] },
    ],
    [
      "#432 fault 10",
      "panel",
      "A person with a key can release it.",
      { script: ["getPR 1: now", "push, no event", "explainHold 1: now", "getPRContent 1: now"] },
    ],
    [
      "#432 fault 10",
      "panel",
      "Approval recorded — waiting for 1 more people.",
      { script: [...SIGNED, "an event", "getPR 3: now", "push, no event", "checks held it, no event", "explainHold 3: now"] },
    ],
    [
      "#432 fault 10",
      "dialog",
      "Release with your key",
      { script: [...DIALOG, "an event", "getPR 2: now", "push, no event", "explainHold 2: now"] },
    ],
    [
      "#432 fault 11",
      "panel",
      "Checking now",
      { script: ["push, no event", "checks are running, no event", "getPR 1: now", "checks held it, no event", "explainHold 1: now", "getPRContent 1: now"] },
    ],
    [
      "#432 fault 12",
      "dialog",
      "Release with your key",
      { script: [...DIALOG, "someone denies it", "explainHold 2: now", "getPR 2: 500"] },
    ],
    [
      "#432 fault 12",
      "dialog",
      "Release with your key",
      { signersNeeded: 1, script: [...DIALOG, "someone else signs", "explainHold 2: now", "getPR 2: 500"] },
    ],
    [
      "#432 fault 12",
      "dialog",
      "Release with your key",
      { script: [...DIALOG, "push", "explainHold 2: now", "getPR 2: 500"] },
    ],
    [
      "#432 fault 12",
      "dialog",
      "0 of 2 people have signed.",
      { script: [...DIALOG, "the reader signs in another tab", "explainHold 2: now", "getPR 2: 500"] },
    ],
    [
      "#432 fault 12",
      "dialog",
      "This is already released. There's nothing left to sign.",
      { signersNeeded: 1, script: [...DIALOG, "someone else signs, no event", "the gate records the result", "getPR 2: now", "explainHold 2: now", "getReleaseRequest 1: 500", "someone denies it", "explainHold 3: now", "getPR 3: 500"] },
    ],
    [
      "#432 fault 13",
      "dialog",
      "0 of 2 people have signed.",
      { script: [...DIALOG, "someone else signs, no event", "someone else signs, no event", "the gate records the result", "getPR 2: now", "explainHold 2: now"] },
    ],
    [
      "#432 fault 14",
      "panel",
      "Release recorded.",
      { signersNeeded: 1, script: [...DIALOG, ...SENT, "close", "someone denies it, no event", "getPR 2: now", "explainHold 2: now", "signature: the late answer"] },
    ],
    [
      "#432 fault 14",
      "panel",
      "Approval recorded — waiting for 1 more people.",
      { script: [...DIALOG, ...SENT, "close", "someone denies it, no event", "getPR 2: now", "explainHold 2: now", "signature: the late answer"] },
    ],
    [
      "#432 fault 7",
      "panel",
      "Your signature was sent. Waiting for the gate's answer.",
      { script: [...DIALOG, "sign", "touch the key", "the reader signs in another tab, no event", "close", "explainHold 2: now", "push, no event", "getPR 2: now", "getPRContent 2: now"] },
    ],
    [
      "#432 fault 10",
      "panel",
      "Release recorded.",
      { signersNeeded: 1, script: [...SIGNED, "an event", "getPR 3: now", "push, no event", "explainHold 3: now"] },
    ],
    [
      "#432 fault 10",
      "panel",
      "overrule the deny",
      { script: ["someone denies it, no event", ...LOADED, "an event", "getPR 2: now", "push, no event", "explainHold 2: now"] },
    ],
    [
      "#432 fault 11",
      "panel",
      "Wait for the new checks.",
      { script: ["push, no event", "getPR 1: now", "checks held it, no event", "explainHold 1: now", "getPRContent 1: now"] },
    ],
    [
      "#432 fault 6",
      "panel",
      "Released",
      { signersNeeded: 1, script: [...RELEASED, "someone denies it, no event", "getReleaseRequest 1: now", "close"] },
    ],
    [
      "#432 fault 6",
      "panel",
      "Signed with a key.",
      { signersNeeded: 1, script: [...RELEASED, "someone denies it, no event", "getReleaseRequest 1: now", "close"] },
    ],
    [
      "#432 fault 3",
      "panel",
      "This decision is no longer releasable; the state was refreshed.",
      { signersNeeded: 1, script: [...LOADED, "someone else signs, no event", "start", "start: answered", "someone denies it, no event", "getPR 2: now", "explainHold 2: 500", "getPRContent 2: now"] },
    ],
    [
      "#432 fault 4",
      "panel",
      "Denied by Unknown person",
      { script: ["someone denies it, no event", ...REFUSED, "someone denies it, no event", "explainHold, for the reason: now", "getReleaseRequest 1: 500", "close"] },
    ],
    [
      "#406 denied",
      "panel",
      "Release complete: 1 of 1 people approved this exact action.",
      { signersNeeded: 1, script: [...DIALOG, "someone else signs", "getReleaseRequest 1: now", "close", "someone denies it, no event", "getPR 3: now", "explainHold 3: 500"] },
    ],
    [
      "#432 fault 10",
      "panel",
      "Release complete: 1 of 1 people approved this exact action.",
      { signersNeeded: 1, script: [...DIALOG, "someone else signs", "getReleaseRequest 1: now", "close", "getPR 3: now", "push, no event", "explainHold 3: now"] },
    ],
    [
      "#432 fault 12",
      "dialog",
      "Release complete: 1 of 1 people approved this exact action.\nClose",
      { signersNeeded: 1, script: [...DIALOG, "someone else signs", "getReleaseRequest 1: now", "someone denies it, no event", "explainHold 2: now", "getPR 2: 500"] },
    ],
    [
      "#432 fault 15",
      "panel",
      "Denied by Unknown person",
      { signersNeeded: 2, script: ["someone denies it, no event", "push, no event", "getPR 1: now", "someone denies it, no event", "explainHold 1: now", "getPRContent 1: now"] },
    ],
    [
      "#432 fault 15",
      "panel",
      "overrule the deny",
      { script: ["someone denies it, no event", ...LOADED, "someone denies it, no event", "start", "start: answered", "close"] },
    ],
    [
      "#432 fault 15",
      "panel",
      "Denied by Unknown person",
      { script: ["someone denies it, no event", "getPR 1: now", "push, no event", "checks held it, no event", "someone denies it, no event", "explainHold 1: now", "getPRContent 1: now"] },
    ],
    [
      "#432 fault 16",
      "dialog",
      "Release with your key",
      { script: [...DIALOG, "sign", "touch the key", "someone denies it, no event", "signature: answered", "getReleaseRequest 1: 500"] },
    ],
    [
      "#432 fault 16",
      "dialog",
      "0 of 2 people have signed.",
      { script: [...DIALOG, "sign", "touch the key", "the reader signs in another tab, no event", "signature: answered"] },
    ],
    [
      "#432 fault 17",
      "panel",
      "Released",
      { signersNeeded: 1, script: [...RELEASED, "getReleaseRequest 1: now", "close", "getPR 3: now", "push, no event", "checks held it, no event", "someone denies it, no event", "explainHold 3: now"] },
    ],
    [
      "#432 fault 17",
      "panel",
      "Passed",
      { script: ["push, no event", "checks passed it, no event", "getPR 1: now", "push, no event", "checks held it, no event", "someone denies it, no event", "explainHold 1: now", "getPRContent 1: now"] },
    ],
    [
      "#432 fault 17",
      "dialog",
      "This is already released. There's nothing left to sign.",
      { signersNeeded: 1, script: [...RELEASED, "getReleaseRequest 1: 500", "an event", "getPR 3: now", "push, no event", "checks held it, no event", "someone denies it, no event", "explainHold 3: now"] },
    ],
    [
      "#432 fault 18",
      "panel",
      "You'll need your release key.",
      { signersNeeded: 1, script: [...LOADED, "someone else signs, no event", "start", "start: answered", "getPR 2: now", "explainHold 2: 500", "getPRContent 2: now"] },
    ],
    [
      "#432 case a",
      "panel",
      "Released",
      { signersNeeded: 1, script: UNDONE },
    ],
    [
      "#432 fault 11",
      "panel",
      "It can't be released until its checks finish.",
      { script: ["someone denies it, no event", "push, no event", "checks are running, no event", "getPR 1: now", "checks held it, no event", "explainHold 1: now", "getPRContent 1: now"] },
    ],
    [
      "#457 a check still runs, and only explainHold has the result",
      "panel",
      "The checks have finished",
      { script: ["push, no event", "checks are running, no event", "getPR 1: now", "one check held it, no event", "explainHold 1: now", "getPRContent 1: now"] },
    ],
    [
      "#457 a check still runs",
      "panel",
      "This can't be released",
      { script: ["push, no event", "one check held it, no event", ...LOADED] },
    ],
    [
      "#457 the last check finished",
      "panel",
      "Waiting for the other checks",
      { script: ["push, no event", "one check held it, no event", "the next check finishes, no event", "getPR 1: now", "the next check finishes, no event", "explainHold 1: now", "getPRContent 1: now"] },
    ],
    [
      "#457 only explainHold has the early hold",
      "banner",
      "Held",
      { script: ["push, no event", "checks are running, no event", "getPR 1: now", "one check held it, no event", "explainHold 1: now", "getPRContent 1: now"] },
    ],
  ];

  it.each(ONCE_WRONG)("no longer has %s: the %s says %s", async (_, place, said, options) => {
    let screen: Record<string, string | null> = {};
    const inspect = (walk: ReleaseWalk) => void (screen = JSON.parse(walk.screens.at(-1)!));
    expect((await runWalk(1, coverage, { signersNeeded: 2, deniesNeeded: 1, ...options, inspect })).problem).toBeNull();
    expect(screen[place] ?? "").not.toContain(said);
  });

  /** The gate goes back to an old state, or an old answer comes in late (the review of #442). */
  const REPLACED = [...DIALOG, "push", "getPR 2: now", "explainHold 2: now", "getPRContent 2: now", "getReleaseRequest 1: now"];
  const BACK = ["the change is taken back", "getPR 3: now", "explainHold 3: now", "getPRContent 3: now", "getReleaseRequest 2: now"];
  const LATE_START = [...LOADED, "start", "start: handled, answer late"];
  const DENIED_MEANWHILE = [
    ...LATE_START,
    "someone denies it",
    "getPR 2: now",
    "explainHold 2: now",
    "the reader signs in another tab",
    "getPR 3: now",
    "explainHold 3: now",
    "start: the late answer",
  ];
  const EXPIRED_MEANWHILE = [
    ...LATE_START,
    "the request expires",
    "the reader signs in another tab",
    "getPR 2: now",
    "explainHold 2: now",
    "start: the late answer",
  ];
  const OVERRULED = [
    ...DIALOG,
    "someone else signs, no event",
    "someone denies it, no event",
    "someone else signs",
    "getPR 2: now",
    "explainHold 2: now",
    "getReleaseRequest 1: now",
    "an event",
    "getReleaseRequest 2: now",
  ];
  const REFUSED_MEANWHILE = [
    ...DIALOG,
    "sign",
    "touch the key",
    "push, no event",
    "signature: answered",
    "the change is taken back, no event",
    "getReleaseRequest 1: now",
  ];
  it.each<[string, Context["place"], string, WalkOptions & { script: string[] }]>([
    ["a request is open again", "dialog", "Release with your key", { script: [...REPLACED, ...BACK] }],
    [
      "a request is open again, after a new start",
      "dialog",
      "Release with your key",
      { script: [...REPLACED, "close", "the change is taken back", "getPR 4: now", "explainHold 4: now", "getPRContent 4: now", "start", "start: answered"] },
    ],
    [
      "a request is open again, after a Refresh",
      "dialog",
      "Release with your key",
      { script: [...REPLACED, ...BACK.slice(0, 1), "close", "Refresh", "getPR 5: now", "explainHold 5: now", "getPRContent 5: now", "start", "start: answered"] },
    ],
    [
      "only explainHold says that the request is open again",
      "dialog",
      "We can't tell whether this request can still be signed. Close this and start again.",
      { script: [...REPLACED, ...BACK.slice(0, -1), "getReleaseRequest 2: 500"] },
    ],
    ["the gate refused a signature only while it was superseded", "dialog", "Release with your key", { script: REFUSED_MEANWHILE }],
    ["a late start answer misses a deny", "panel", "You've signed. One more person on the release list has to.", { script: DENIED_MEANWHILE }],
    [
      "a late start answer is about a request that ran out",
      "dialog",
      "We can't tell whether this request can still be signed. Close this and start again.",
      { script: EXPIRED_MEANWHILE },
    ],
    ["the same, on the panel", "panel", "Couldn't check who can release it", { script: EXPIRED_MEANWHILE }],
    ["the page is read again after that", "panel", "You've signed. One more person on the release list has to.", { script: [...EXPIRED_MEANWHILE, "getPR 3: now", "explainHold 3: now"] }],
    [
      "only the request shows the release that overruled the deny",
      "banner",
      "This overruled the earlier deny.",
      { signersNeeded: 1, script: ["someone denies it, no event", ...DIALOG, "someone else signs", "getReleaseRequest 1: now"] },
    ],
    ["an old request is read after the release that overruled the deny", "banner", "This overruled the earlier deny.", { signersNeeded: 1, script: OVERRULED }],
  ])("when %s, the %s says %s", async (_, place, said, options) => {
    let screen: Record<string, string | null> = {};
    const inspect = (walk: ReleaseWalk) => void (screen = JSON.parse(walk.screens.at(-1)!));
    expect((await runWalk(1, coverage, { signersNeeded: 2, deniesNeeded: 1, ...options, inspect })).problem).toBeNull();
    expect(screen[place]).toContain(said);
  });

  /** Seed 7049: the release is recorded after the change was taken back. */
  const PUSHED_AND_BACK = [
    ...DIALOG,
    "someone else signs, no event",
    "push",
    "explainHold 2: now",
    "getPR 2: 500",
    "getReleaseRequest 1: 500",
    "the change is taken back, no event",
    "the gate records the result",
    "getPR 3: 500",
    "explainHold 3: now",
  ];
  it("a later explainHold that says it passes proves that a change was taken back, but not after a getPR", async () => {
    const row = SENTENCES.find(({ text }) => text === "Released")!;
    const read = vi.spyOn(row, "falseWhen");
    const { problem } = await runWalk(1, coverage, { signersNeeded: 1, deniesNeeded: 2, script: PUSHED_AND_BACK });
    const context = read.mock.calls.at(-1)![0];
    read.mockRestore();
    expect(problem).toBeNull();
    // The same steps, told of the push by a getPR: a decision that passed goes on saying so.
    const { facts, page } = context;
    const stale = facts.find((fact) => fact.kind === "hint" && fact.stale)!;
    const told = facts.map((fact) => (fact === stale ? { ...page.pr, asOf: stale.asOf, read: stale.read, asked: stale.asked, current: false } : fact));
    expect(row.falseWhen!({ ...context, facts: told }, {})).toContain("newer commit, base or policy");
  });

  /** Seed 53723567: the reader's request runs out, and they sign the one that replaced it. */
  const SIGNED_THE_NEXT = [
    ...DIALOG,
    "sign",
    "touch the key",
    "the request expires",
    "signature: answered",
    "getReleaseRequest 1: 500",
    "getPR 2: now",
    "explainHold 2: now",
    "getReleaseRequest 2: 500",
    "the reader signs in another tab, no event",
    "an event",
    "explainHold 3: now",
    "getPR 3: now",
  ];
  it("a signature on another request doesn't say what became of this one, but one on this request does", async () => {
    const text = "We couldn't load the latest state. Close this and use Refresh before you try again.";
    const row = SENTENCES.find((sentence) => sentence.text === text)!;
    const read = vi.spyOn(row, "falseWhen");
    const { problem, walk } = await runWalk(1, coverage, { signersNeeded: 2, deniesNeeded: 1, script: SIGNED_THE_NEXT });
    const context = read.mock.calls.at(-1)![0];
    read.mockRestore();
    expect(problem).toBeNull();
    expect(JSON.parse(walk.screens.at(-1)!).dialog).toContain(text);
    // The same steps, with that signature on the request of the confirmation.
    const { facts, dialog } = context;
    const signed = facts.find((fact) => fact.kind === "hint" && fact.viewer === "already_signed")!;
    const here = facts.map((fact) => (fact === signed ? { ...signed, request: dialog!.request.id } : fact));
    expect(here).not.toEqual(facts);
    expect(row.falseWhen!({ ...context, facts: here as typeof facts }, {})).toContain("the reader has signed");
  });

  /** What the page says instead. Few random walks get to these. */
  it.each<[Context["place"], string, WalkOptions & { script: string[] }]>([
    ["panel", "We can't tell if that went through. Your key signed, but we lost the answer.", { script: [...DIALOG, ...LOST, "close", "getPR 3: chain_invalid"] }],
    ["panel", "Your decision", { script: [...LOADED, "push, no event", "checks held it", "getPR 2: now", "explainHold 2: now", "getPRContent 2: now", "show the new version", "getPR 3: now", "explainHold 3: now", "getPRContent 3: now"] }],
    ["panel", "Denied before, so a person decides", { script: ["someone denies it, no event", "push, no event", "checks passed it, no event", ...LOADED] }],
    ["panel", "This changed while you were reading", { script: [...LOADED, "an event", "getPR 2: now", "push, no event", "checks held it, no event", "explainHold 2: now"] }],
    ["panel", "There's a newer commit, base or policy, or the gate is checking this one again. Wait for the new result.", { script: ["getPR 1: now", "push, no event", "explainHold 1: now", "getPRContent 1: now"] }],
    ["panel", "The checks have finished. Use Refresh to see the result.", { script: ["push, no event", "checks are running, no event", "getPR 1: now", "checks held it, no event", "explainHold 1: now", "getPRContent 1: now"] }],
    ["panel", "Waiting for the other checks\nStill waiting for first-check and license-check.", { script: ["push, no event", "one check held it, no event", ...LOADED] }],
    ["panel", "Still waiting for at least one check.", { script: ["push, no event", "one check held it, no event", "getPR 1: now", "explainHold 1: 500", "getPRContent 1: now"] }],
    ["panel", "Your decision", { script: ["push, no event", "one check held it, no event", ...LOADED, "the next check finishes, no event", "the next check finishes", "getPR 2: now", "explainHold 2: now", "getPRContent 2: now"] }],
    ["panel", "There's a newer result\nThis page was read before it. Use Refresh to see it.\nStill waiting for license-check.", { script: ["push, no event", "one check held it, no event", "getPR 1: now", "the next check finishes, no event", "explainHold 1: now", "getPRContent 1: now"] }],
    ["panel", "Someone denied this, so the release doesn't count. Use Refresh to read the deny.", { signersNeeded: 1, script: UNDONE }],
    ["panel", "Your signature was recorded, but someone has denied this pull request since.", { script: [...DIALOG, ...SENT, "close", "someone denies it, no event", "getPR 2: now", "explainHold 2: now", "signature: the late answer"] }],
    ["panel", "Your signature was recorded, but someone has denied this pull request since.", { signersNeeded: 1, script: [...DIALOG, ...SENT, "close", "someone denies it, no event", "getPR 2: now", "explainHold 2: now", "signature: the late answer"] }],
    ["panel", "The release couldn't start. Read what changed, then try again.", { signersNeeded: 1, script: [...LOADED, "someone else signs, no event", "start", "start: answered", "someone denies it, no event", "getPR 2: now", "explainHold 2: now", "getPRContent 2: now"] }],
    ["panel", "This decision is no longer releasable; the state was refreshed.", { signersNeeded: 1, script: [...LOADED, "someone else signs, no event", "start", "start: answered", "getPR 2: now", "explainHold 2: now", "getPRContent 2: now"] }],
    ["dialog", "This request ran out or was replaced, so it can't be signed any more. Close this and start again.", { script: [...SIGNED_ELSEWHERE, "getReleaseRequest 1: now", "the request expires", "getPR 3: now", "explainHold 3: now"] }],
    ["panel", "This request ran out or was replaced, so it can't be signed any more.", { script: [...SIGNED_ELSEWHERE, "getReleaseRequest 1: now", "the request expires", "getPR 3: now", "explainHold 3: now", "getReleaseRequest 2: 500", "close"] }],
    ["dialog", "The gate refused your signature, so this can't be signed any more. Close this and read what changed.", { script: [...DIALOG, "sign", "touch the key", "someone denies it, no event", "signature: answered", "getReleaseRequest 1: 500"] }],
    ["dialog", "Release complete: 1 of 1 people approved this exact action. Someone has denied the pull request since.", { signersNeeded: 1, script: [...DIALOG, "someone else signs", "getReleaseRequest 1: now", "someone denies it, no event", "explainHold 2: now", "getPR 2: 500"] }],
    ["panel", "Release complete: 1 of 1 people approved this exact action. The pull request has changed since.", { signersNeeded: 1, script: [...DIALOG, "someone else signs, no event", "push", "getReleaseRequest 1: now", "close"] }],
  ])("the %s says %s", async (place, said, options) => {
    let screen: Record<string, string | null> = {};
    const inspect = (walk: ReleaseWalk) => void (screen = JSON.parse(walk.screens.at(-1)!));
    expect((await runWalk(1, coverage, { signersNeeded: 2, deniesNeeded: 1, ...options, inspect })).problem).toBeNull();
    expect(screen[place]).toContain(said);
  });

  // Last, because it is about all the walks above.
  it("reaches every sentence in the table", () => {
    const all = SENTENCES.map((sentence) => [sentence.text, placesOf(sentence)] as const).flatMap(([text, places]) =>
      places.map((one) => `${one}: ${text}`),
    );
    expect(all.filter((sentence) => !coverage.sentences.has(sentence))).toEqual([]);
  });
});
