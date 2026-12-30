/**
 * S-419-3 to S-419-5: random walks over the pull request page and its key
 * confirmation. After every step nothing on either may contradict a newer answer
 * that the page has. testing/releaseWalk.tsx says how, testing/releaseLines.ts has
 * the sentences. A failure prints the seed and its steps.
 */
import { describe, expect, it } from "vitest";
import { TEST_IDS } from "./testids";
import { byTestId, miniDocument, type MiniElement } from "./testing/miniDom";
import { KNOWN_FAULTS, SENTENCES, type KnownFault } from "./testing/releaseLines";
import { runWalk, SEEDS, type Coverage, type ReleaseWalk, type WalkOptions } from "./testing/releaseWalk";

const coverage: Coverage = { sentences: new Set(), steps: new Set() };
const nowhere = (): Coverage => ({ sentences: new Set(), steps: new Set() });

const LOADED = ["getPR 1: now", "explainHold 1: now", "getPRContent 1: now"];
const DIALOG = [...LOADED, "start", "start: answered"];
const SIGNED = [...DIALOG, "sign", "touch the key", "signature: answered"];
const SIGNED_ELSEWHERE = [...DIALOG, "the reader signs in another tab", "getPR 2: now", "explainHold 2: now"];

const DENIED_DIALOG = ["someone denies it, no event", ...DIALOG];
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
  it.each(SEEDS)("S-419-5 says nothing that a newer answer contradicts: seed %i", async (seed) => {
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

    it("in the panel", async () => {
      expect(await checked((walk) => void walk.panel!.appendChild(paragraph()))).toContain(unknown("release panel"));
    });
    it("in the dialog", async () => {
      expect(await checked((walk) => void walk.confirmation!.appendChild(paragraph()))).toContain(
        unknown("key confirmation"),
      );
    });
    it("at the end of a line that it knows", async () => {
      const problem = await checked((walk) => {
        const text = walk.panel!.childNodes.find((child) => child.textContent === "You can release it.")!;
        text.appendChild(miniDocument.createTextNode(` ${NEW}`));
      });
      expect(problem).toContain(unknown("release panel"));
    });
    it("but not inside the closed section with what the key signs", async () => {
      const problem = await checked(
        (walk) => void byTestId(walk.confirmation!, TEST_IDS.keyConfirmationSigns)!.appendChild(paragraph()),
      );
      expect(problem).toBeNull();
    });
  });

  /** One list of steps for each sentence or case of a known fault. */
  const STILL_THERE: Array<[KnownFault, string, WalkOptions & { script: string[] }]> = [
    [
      "#406 request ended",
      "You've signed. Waiting for someone else.",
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
      "Approval recorded — waiting for 1 more people.",
      { script: [...SIGNED, "someone denies it", "getPR 3: now", "explainHold 3: 500"] },
    ],
    [
      "#406 denied",
      "Release recorded.",
      { signersNeeded: 1, script: [...SIGNED, "someone denies it", "getPR 3: now", "explainHold 3: 500"] },
    ],
    [
      "#432 fault 1",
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
      "Nothing was signed.",
      { signersNeeded: 1, script: [...DENIED_DIALOG, "sign", ...releasedThenPushed(2)] },
    ],
    [
      "#432 fault 7",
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
      "Nothing was signed.",
      { script: [...DIALOG, "sign", "cancel the key prompt", ...SIGNED_THEN_UNKNOWN] },
    ],
    [
      "#432 fault 8",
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
      "We couldn't confirm that your signature arrived.",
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
      "Your signature was sent. Waiting for the gate's answer.",
      {
        script: [
          ...SIGNED_ELSEWHERE,
          "getReleaseRequest 1: 500",
          "an event",
          "getPR 3: now",
          "explainHold 3: 500",
          "sign",
          "touch the key",
          "close",
        ],
      },
    ],
    [
      "#432 fault 8",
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
  ];

  it.each(STILL_THERE)("still has the known fault %s: %s", async (fixed, sentence, options) => {
    const walk = { signersNeeded: 2, deniesNeeded: 1, ...options };
    expect((await runWalk(1, nowhere(), walk)).problem).toBeNull();
    const { problem } = await runWalk(1, nowhere(), { ...walk, fixed });
    if (!problem?.includes(`step ${options.script.length + 1}: `) || !problem.includes(` says "${sentence}"`)) {
      throw new Error(
        `${fixed} is fixed: remove this exception and expect these steps to pass.\n${problem ?? "Nothing on screen is false."}`,
      );
    }
  });

  it("has such steps for every known fault", () => {
    expect([...new Set(STILL_THERE.map(([fault]) => fault))]).toEqual(Object.keys(KNOWN_FAULTS));
  });

  // Last, because it is about all the walks above.
  it("reaches every sentence in the table", () => {
    const all = SENTENCES.flatMap(({ text, in: place }) =>
      (place === "both" ? ["panel", "dialog"] : [place]).map((one) => `${one}: ${text}`),
    );
    expect(all.filter((sentence) => !coverage.sentences.has(sentence))).toEqual([]);
  });
});
