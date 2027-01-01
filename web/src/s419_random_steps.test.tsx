/**
 * S-419-3 to S-419-5: random walks over the pull request page and its key
 * confirmation. After every step each sentence on either must hold by its row in
 * testing/releaseLines.ts, which says what newer answer makes it false.
 * testing/releaseWalk.tsx says how the walks work. A failure prints the seed and its steps.
 */
import { describe, expect, it, vi } from "vitest";
import { TEST_IDS } from "./testids";
import { byTestId, descendants, miniDocument, type MiniElement } from "./testing/miniDom";
import { PERSON_ID } from "./testing/gate";
import { readerProblem, READER_LABEL, type ReaderName } from "./testing/readers";
import { placesOf, SENTENCES, type Context, type Sentence } from "./testing/releaseLines";
import type { HintFact, RequestFact } from "./testing/releaseModel";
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
  const seedReader = (seed: number): ReaderName => {
    switch (seed % 8) {
      case 0:
        return "not on release list";
      case 1:
        return "worked on it";
      case 2:
        return "already denied";
      default:
        return "on release list";
    }
  };
  it.each(withExtraSeeds(SEEDS))("S-419-5 says nothing that its row calls false: seed %i", async (seed) => {
    const { problem } = await runWalk(seed, coverage, { reader: seedReader(seed) });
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

  describe("S-472-1 the walks check what the page says the reader may do", () => {
    const CLAIM = "You can release it.";
    const paragraph = (): MiniElement => {
      const line = miniDocument.createElement("p");
      line.textContent = CLAIM;
      return line;
    };
    const checked = async (reader: ReaderName): Promise<string | null> => {
      let found: string | null = null;
      const inspect = (walk: ReleaseWalk) => {
        expect(walk.check()).toBeNull();
        walk.panel!.appendChild(paragraph());
        found = walk.check();
      };
      expect((await runWalk(1, nowhere(), { reader, script: LOADED, inspect })).problem).toBeNull();
      return found;
    };

    it("fails for a reader who isn't on the release list, naming the sentence and the kind of reader", async () => {
      const problem = await checked("not on release list");
      expect(problem).toContain(readerProblem(CLAIM, "not on release list", "pullRequest"));
      expect(problem).toContain(READER_LABEL["not on release list"]);
    });

    it("is only an unknown line for a reader on the release list", async () => {
      expect(readerProblem(CLAIM, "on release list", "pullRequest")).toBeNull();
      expect(await checked("on release list")).toContain(
        `Unknown line in the decision box: "${CLAIM}". Add it to web/src/testing/releaseLines.ts, with what makes it false.`,
      );
    });

    const CANT_RELEASE = "You can't release yet\nAsk an admin to add you on People.\nOpen a request for someone else";
    const OFF: WalkOptions = { reader: "not on release list" };
    it.each<[string, WalkOptions & { script: string[] }]>([
      ["one person has to release it", { ...OFF, signersNeeded: 1, script: LOADED }],
      ["two people have to release it", { ...OFF, signersNeeded: 2, script: LOADED }],
      ["it is denied", { ...OFF, script: ["someone denies it, no event", ...LOADED] }],
    ])("off the release list, when %s, the box says the reader can't release yet", async (_, options) => {
      let panel = "";
      const inspect = (walk: ReleaseWalk) => void (panel = JSON.parse(walk.screens.at(-1)!).panel ?? "");
      expect((await runWalk(1, coverage, { deniesNeeded: 1, ...options, inspect })).problem).toBeNull();
      expect(panel).toContain(CANT_RELEASE);
    });

    const REFUSAL = "Nothing was released. You're not allowed to release this.";
    const STARTED = [
      "getPR 1: now",
      "explainHold 1: 500",
      "getPRContent 1: now",
      "start",
      "start: answered",
      "sign",
      "touch the key",
      "signature: answered",
    ];
    const REASON = "You're not on the list of people who can release.";
    it.each<[string, Context["place"], string, string[]]>([
      ["with the reason read", "dialog", `${REFUSAL} ${REASON}`, [...STARTED, "explainHold, for the reason: now"]],
      ["when the reason read fails", "dialog", REFUSAL, [...STARTED, "explainHold, for the reason: 500"]],
      ["after closing", "panel", `${REFUSAL} ${REASON}`, [...STARTED, "explainHold, for the reason: now", "close"]],
    ])("off the release list, a signature the gate refuses says so (%s)", async (_, place, said, script) => {
      const { problem, walk } = await runWalk(1, coverage, { ...OFF, signersNeeded: 2, deniesNeeded: 1, script });
      expect(problem).toBeNull();
      expect(JSON.parse(walk.screens.at(-1)!)[place]).toContain(said);
    });

    const OWN_WORK = "You can't release your own work";
    const WORKED_ON = "You worked on this pull request. Someone else on the release list has to release it.";
    const WORKED: WalkOptions = { reader: "worked on it" };
    it("a reader who worked on it can't release it and can deny it", async () => {
      let panel = "";
      const inspect = (walk: ReleaseWalk) => void (panel = JSON.parse(walk.screens.at(-1)!).panel ?? "");
      expect((await runWalk(1, coverage, { ...WORKED, signersNeeded: 1, deniesNeeded: 1, script: LOADED, inspect })).problem).toBeNull();
      expect(panel).toContain(`${OWN_WORK}\n${WORKED_ON}\nOpen a request for someone elseDeny`);
      expect(readerProblem("Deny", "worked on it", "pullRequest")).toBeNull();
      expect(readerProblem("You can still deny it.", "worked on it", "pullRequest")).toBeNull();
    });
    it("a reader who worked on it, once they have denied it, can't deny it again", async () => {
      let panel = "";
      const inspect = (walk: ReleaseWalk) => void (panel = JSON.parse(walk.screens.at(-1)!).panel ?? "");
      const script = ["the reader denies it in another browser, no event", ...LOADED];
      expect((await runWalk(1, coverage, { ...WORKED, deniesNeeded: 1, script, inspect })).problem).toBeNull();
      expect(panel).toContain(`${OWN_WORK}\n${WORKED_ON}\nOpen a request for someone else`);
      expect(panel).not.toContain("Deny");
    });
    it.each<[Context["place"], string[]]>([
      ["dialog", [...STARTED, "explainHold, for the reason: now"]],
      ["panel", [...STARTED, "explainHold, for the reason: now", "close"]],
    ])("a reader who worked on it and signs a release is refused with the reason (%s)", async (place, script) => {
      const reason = "You worked on this pull request, so someone else has to release it.";
      const { problem, walk } = await runWalk(1, coverage, { ...WORKED, signersNeeded: 2, deniesNeeded: 1, script });
      expect(problem).toBeNull();
      expect(JSON.parse(walk.screens.at(-1)!)[place]).toContain(`${REFUSAL} ${reason}`);
    });

    const ALREADY: WalkOptions = { reader: "already denied" };
    it.each<[string, WalkOptions, string]>([
      ["it needs one release", { ...ALREADY, signersNeeded: 1, deniesNeeded: 1 }, "You can overrule the deny and release it.\nOverrule and release"],
      ["it needs two releases", { ...ALREADY, signersNeeded: 2, deniesNeeded: 2 }, "Your decision\n2 people need to release it. You can be one of them.\nRelease"],
    ])("a reader whose deny already stands can release it and can't deny it (%s)", async (_, options, said) => {
      let panel = "";
      const inspect = (walk: ReleaseWalk) => void (panel = JSON.parse(walk.screens.at(-1)!).panel ?? "");
      expect((await runWalk(1, coverage, { ...options, script: LOADED, inspect })).problem).toBeNull();
      expect(panel).toContain(said);
      expect(panel).not.toContain("Deny");
      expect(readerProblem("You can still deny it.", "already denied", "pullRequest")).toContain("already denied");
    });
    it("a reader whose deny has been overruled can deny again", async () => {
      let panel = "";
      const inspect = (walk: ReleaseWalk) => void (panel = JSON.parse(walk.screens.at(-1)!).panel ?? "");
      const script = [
        ...LOADED,
        "someone else signs, no event",
        "the gate records the result",
        "getPR 2: now",
        "explainHold 2: now",
      ];
      expect((await runWalk(1, coverage, { ...ALREADY, signersNeeded: 1, deniesNeeded: 1, script, inspect })).problem).toBeNull();
      expect(panel).toContain("Released");
      expect(panel).toContain("You can still deny it.");
      expect(panel).toContain("Deny");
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
    [
      "a change was taken back and then the release counts",
      "banner",
      "Released",
      {
        signersNeeded: 1,
        script: [
          "someone denies it, no event",
          "push, no event",
          "getPR 1: now",
          "the change is taken back, no event",
          "explainHold 1: now",
          "getPRContent 1: now",
          "an event",
          "getPR 2: 500",
          "explainHold 2: now",
          "someone else signs",
          "getPR 3: 500",
          "explainHold 3: now",
        ],
      },
    ],
    ["an old request is read after the release that overruled the deny", "banner", "This overruled the earlier deny.", { signersNeeded: 1, script: OVERRULED }],
  ])("when %s, the %s says %s", async (_, place, said, options) => {
    let screen: Record<string, string | null> = {};
    const inspect = (walk: ReleaseWalk) => void (screen = JSON.parse(walk.screens.at(-1)!));
    expect((await runWalk(1, coverage, { signersNeeded: 2, deniesNeeded: 1, ...options, inspect })).problem).toBeNull();
    expect(screen[place]).toContain(said);
  });

  // #470: what the box and the confirmation say about a request that ran out, or may have.
  const RAN_OUT = "This request ran out or was replaced, so it can't be signed any more.";
  const EXPIRED = "This request expired before enough people signed it.";
  const CANT_TELL = "We can't tell whether this request can still be signed.";
  const NO_HINT = "Couldn't check who can release it";
  const YOU_CAN = "Your decision\n2 people need to release it. You can be one of them.";
  const HAS_SIGNED = "You've signed. Waiting for someone else.";
  /** Its change is taken back, and it runs out: only explainHold says so. */
  const TAKEN_BACK = [
    ...DIALOG,
    "push",
    "getReleaseRequest 1: now",
    "the change is taken back, no event",
    "getPR 2: now",
    "explainHold 2: now",
    "the request expires",
    "an event",
  ];
  const TAKEN_BACK_OVER = [...TAKEN_BACK, "getPR 3: now", "explainHold 3: now", "getReleaseRequest 2: 500"];
  const EXPIRED_THEN_SUPERSEDED = [
    ...DIALOG,
    "the request expires",
    "getReleaseRequest 1: now",
    "getPR 2: now",
    "explainHold 2: now",
    "push",
    "getReleaseRequest 2: now",
    "the change is taken back, no event",
    "getPR 3: now",
    "explainHold 3: now",
    "an event",
    "getPR 4: now",
    "explainHold 4: now",
    "getReleaseRequest 3: 500",
  ];
  /** The start's answer has the reader's signature, on a request made after the explainHold that can say "can sign". */
  const SIGNED_NEXT = [
    ...LOADED,
    "start",
    "someone else signs",
    "getPR 2: now",
    "explainHold 2: now",
    "the request expires",
    "the reader signs in another tab, no event",
    "start: answered",
  ];
  /** The start's answer has the reader's signature, and by the time it comes that request ran out. */
  const SIGNED_AND_RAN_OUT = [
    ...LOADED,
    "start",
    "the reader signs in another tab, no event",
    "start: handled, answer late",
    "the request expires",
    "an event",
    "getPR 2: now",
    "explainHold 2: now",
    "start: the late answer",
  ];
  /** The same the other way round: the explainHold comes last, and is from before that signature. */
  const NONE_OPEN_LAST = [
    ...LOADED,
    "an event",
    "start",
    "the reader signs in another tab, no event",
    "start: answered",
    "explainHold 2: as asked",
    "getPR 2: now",
  ];
  /** The request is read as superseded with the reader's signature, beside an explainHold from before both. */
  const SIGNED_SUPERSEDED = [
    ...DIALOG,
    "an event",
    "the reader signs in another tab, no event",
    "push, no event",
    "getReleaseRequest 1: now",
    "getPR 2: as asked",
    "explainHold 2: as asked",
  ];
  const REFRESHED = (read: number) => ["close", "Refresh", `getPR ${read}: now`, `explainHold ${read}: now`, `getPRContent ${read}: now`];
  it.each<[string, Partial<Record<Context["place"], string>>, string[]]>([
    ["S-470-1 a change is taken back, and then the request runs out", { dialog: RAN_OUT }, TAKEN_BACK_OVER],
    ["S-470-1 the same, closed", { panel: `${YOU_CAN}\n${RAN_OUT}\nReleaseDeny\n` }, [...TAKEN_BACK_OVER, "close"]],
    ["S-470-1 the request had expired already", { dialog: EXPIRED }, EXPIRED_THEN_SUPERSEDED],
    ["S-470-1 the same, closed", { panel: `${YOU_CAN}\n${EXPIRED}\nReleaseDeny\n` }, [...EXPIRED_THEN_SUPERSEDED, "close"]],
    [
      "S-470-1 only explainHold can be read",
      { panel: `${NO_HINT}\nUse Refresh.\n${RAN_OUT}\nReleaseDeny\n` },
      [...TAKEN_BACK, "getPR 3: 500", "explainHold 3: now", "getReleaseRequest 2: 500", "close"],
    ],
    [
      "S-470-1 nothing says that it ran out",
      { panel: "This can't be signed any more\nThis pull request changed or was denied" },
      [...TAKEN_BACK, "getPR 3: now", "explainHold 3: 500", "getReleaseRequest 2: 500", "close"],
    ],
    ["S-470-1 a Refresh reads it all", { panel: YOU_CAN }, [...TAKEN_BACK_OVER, ...REFRESHED(5)]],
    ["S-470-2 an explainHold that overlaps the reader's signature names another request", { panel: NO_HINT, dialog: CANT_TELL }, SIGNED_NEXT],
    [
      "S-470-2 the request is superseded, and the explainHold is from before the signature",
      { panel: NO_HINT, dialog: "This pull request changed or was denied, so this can't be signed any more." },
      SIGNED_SUPERSEDED,
    ],
    [
      "S-470-2 a request that ran out, and then reads as superseded, doesn't stop the reader from signing a new one",
      { panel: YOU_CAN, dialog: "This pull request changed or was denied, so this can't be signed any more." },
      [...SIGNED_AND_RAN_OUT, "getPR 3: now", "explainHold 3: now", "push, no event", "getReleaseRequest 1: now"],
    ],
    [
      "S-470-2 a later explainHold names the reader's request",
      { panel: "1 of 2 people released this", dialog: HAS_SIGNED },
      [...SIGNED_NEXT, "getPR 3: now", "explainHold 3: now"],
    ],
    [
      "S-470-2 a Refresh without explainHold",
      { panel: NO_HINT },
      [...SIGNED_NEXT, "close", "Refresh", "getPR 5: now", "explainHold 5: 500", "getPRContent 5: now"],
    ],
    ["S-470-2 a Refresh reads it all", { panel: "1 of 2 people released this" }, [...SIGNED_NEXT, ...REFRESHED(5)]],
    ["S-470-3 an explainHold that overlaps the reader's signature finds none open", { panel: NO_HINT, dialog: CANT_TELL }, SIGNED_AND_RAN_OUT],
    ["S-470-3 the same, closed", { panel: NO_HINT }, [...SIGNED_AND_RAN_OUT, "close"]],
    ["S-470-3 that explainHold comes last", { panel: NO_HINT, dialog: CANT_TELL }, NONE_OPEN_LAST],
    ["S-470-3 the same, closed", { panel: NO_HINT }, [...NONE_OPEN_LAST, "close"]],
    [
      "S-470-3 a later explainHold still finds none open",
      { panel: YOU_CAN, dialog: RAN_OUT },
      [...SIGNED_AND_RAN_OUT, "getPR 3: now", "explainHold 3: now", "getReleaseRequest 1: 500"],
    ],
    [
      "S-470-3 a later explainHold names the reader's request",
      { panel: "1 of 2 people released this", dialog: HAS_SIGNED },
      [...NONE_OPEN_LAST, "an event", "getPR 3: now", "explainHold 3: now"],
    ],
    [
      "S-470-3 no later read works",
      { panel: NO_HINT, dialog: CANT_TELL },
      [...SIGNED_AND_RAN_OUT, "getPR 3: 500", "explainHold 3: 500", "getReleaseRequest 1: 500"],
    ],
    ["S-470-3 the request reads as expired", { dialog: EXPIRED }, [...SIGNED_AND_RAN_OUT, "getReleaseRequest 1: now"]],
    [
      "S-470-3 someone denies it meanwhile",
      { dialog: "Someone denied this pull request, so this can't be signed any more." },
      [...SIGNED_AND_RAN_OUT, "someone denies it, no event", "getPR 3: now", "explainHold 3: now"],
    ],
    [
      "S-470-3 the answer to the reader's own signature is late",
      { panel: YOU_CAN },
      [...DIALOG, ...SENT, "close", "the request expires", "an event", "getPR 3: now", "explainHold 3: now", "signature: the late answer"],
    ],
    [
      "S-470-3 a Refresh without explainHold",
      { panel: NO_HINT },
      [...SIGNED_AND_RAN_OUT, "close", "Refresh", "getPR 5: now", "explainHold 5: 500", "getPRContent 5: now"],
    ],
    ["S-470-3 a Refresh reads it all", { panel: YOU_CAN }, [...SIGNED_AND_RAN_OUT, ...REFRESHED(5)]],
  ])("%s", async (_, says, script) => {
    const { problem, walk } = await runWalk(1, coverage, { signersNeeded: 2, deniesNeeded: 1, script });
    expect(problem).toBeNull();
    const screen = JSON.parse(walk.screens.at(-1)!) as Record<string, string | null>;
    for (const [place, said] of Object.entries(says)) {
      expect(screen[place]).toContain(said);
    }
    expect(screen.dialog !== null).toBe("dialog" in says);
  });

  /** What the row of `text` was last checked against, after these steps. */
  const lastCheck = async (text: string, script: string[]): Promise<{ row: Sentence; context: Context }> => {
    const row = SENTENCES.find((sentence) => sentence.text === text)!;
    const read = vi.spyOn(row, "falseWhen");
    const { problem } = await runWalk(1, coverage, { signersNeeded: 2, deniesNeeded: 1, script });
    const context = read.mock.calls.at(-1)![0];
    read.mockRestore();
    expect(problem).toBeNull();
    expect(row.falseWhen!(context, {})).toBeNull();
    return { row, context };
  };

  it.each([
    ["is open, and names another one", SIGNED_NEXT],
    ["is superseded", SIGNED_SUPERSEDED],
  ])("S-470-2 a hint that says \"can sign\" is unsure only while it overlaps the reader's signature on a request that %s", async (_, script) => {
    const { row, context } = await lastCheck(NO_HINT, script);
    const { facts, page } = context;
    const signed = facts.filter((fact): fact is RequestFact => fact.kind === "request" && fact.signers.includes(PERSON_ID)).at(-1)!;
    const now = Math.max(signed.read, page.hint!.read);
    const youCan = SENTENCES.find(({ text }) => text === "{count} people need to release it. You can be one of them.")!;
    expect(youCan.falseWhen!(context, { count: "2" })).toContain("the reader has signed");
    // The same steps, with that explainHold asked for after the signature was read.
    const hint = { ...page.hint!, asked: signed.read, asOf: now, read: now };
    const later = facts.map((fact) => (fact === page.hint ? hint : fact));
    expect(row.falseWhen!({ ...context, page: { ...page, hint }, facts: later }, {})).toContain("explainHold answered");
    // A read of that request that was asked for after both says that it is open, or that it expired.
    for (const status of ["open", "expired"] as const) {
      const again = { ...signed, status, asked: now, asOf: now, read: now + 1 };
      const more = facts.map((fact) => (fact === signed && status === "expired" ? { ...signed, status } : fact));
      expect(row.falseWhen!({ ...context, facts: [...more, again] }, {})).toContain("explainHold answered");
    }
    // Without the reader's signature.
    const unsigned = facts.map((fact) => (fact.kind === "request" ? { ...fact, signers: [] } : fact));
    expect(row.falseWhen!({ ...context, facts: unsigned }, {})).toContain("explainHold answered");
  });

  it.each([
    ["the start's answer", SIGNED_AND_RAN_OUT],
    ["an explainHold that finds none open", NONE_OPEN_LAST],
  ])("S-470-3 a signed request is unsure only until a later answer: %s comes last", async (_, script) => {
    const { row, context } = await lastCheck(CANT_TELL, script);
    const { facts, dialog } = context;
    const { request } = dialog!;
    const none = facts.filter((fact): fact is HintFact => fact.kind === "hint" && fact.allowed && fact.request === null).at(-1)!;
    const now = Math.max(request.read, none.read);
    const later = { ...none, asked: now, asOf: now, read: now + 1 };
    // A later explainHold still finds none open, names this one, or names another one.
    for (const id of [null, request.id, "another request"]) {
      expect(row.falseWhen!({ ...context, facts: [...facts, { ...later, request: id }] }, {})).toContain("whether it is open");
    }
    // A later read of the request says that it is open.
    const open = { ...request, asked: now, asOf: now, read: now + 1 };
    expect(row.falseWhen!({ ...context, dialog: { ...dialog!, request: open }, facts: [...facts, open] }, {})).toContain("it is open");
    // Without the reader's signature, the page has nothing to doubt.
    const unsigned = { ...request, signers: [] };
    const others = facts.map((fact) => (fact === request ? unsigned : fact));
    expect(row.falseWhen!({ ...context, dialog: { ...dialog!, request: unsigned }, facts: others }, {})).toContain("never been told");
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
  it("S-472-6 a later read of the dialog's own request as expired makes \"We can't tell whether this request can still be signed.\" false", async () => {
    const { row, context } = await lastCheck(CANT_TELL, SIGNED_AND_RAN_OUT);
    const { facts, dialog } = context;
    const mine = dialog!.request;
    const now = Math.max(...facts.map((fact) => fact.read));
    const expired: RequestFact = { ...mine, status: "expired", asked: now, asOf: now, read: now + 1 };
    expect(row.falseWhen!({ ...context, facts: [...facts, expired] }, {})).toContain("the request ran out");
  });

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

  /**
   * Seed 631337872: a change is taken back between the two answers of one read, and of the
   * next read only the explainHold arrives, which says that a release counts. The gate gives
   * the page the same answers when the pull request was released and then changed again, and
   * then the deny does stop it.
   */
  const OVERLAP = [
    "someone denies it, no event",
    "push, no event",
    "getPR 1: now",
    "the change is taken back, no event",
    "explainHold 1: now",
    "getPRContent 1: now",
  ];
  const RELEASED_NOW = [...OVERLAP, "someone else signs", "getPR 2: 500", "explainHold 2: now"];
  const RELEASED_THEN_CHANGED = [
    ...OVERLAP,
    "someone else signs, no event",
    "the gate records the result, no event",
    "push",
    "getPR 2: 500",
    "explainHold 2: now",
  ];
  it.each<[Context["place"], string, number, Record<string, string>]>([
    ["banner", "Denied", 1, {}],
    ["banner", "Denied by {person}", 1, { person: "Unknown person (per_bbbb…)" }],
    ["banner", "The gate won't let it merge. After a new push it is checked again, and still needs a person to release it.", 1, {}],
    ["panel", "It can't be released until its checks finish.", 1, {}],
    ["banner", "{count} of {needed} denies", 2, { count: "1", needed: "2" }],
    ["banner", "One more person has to deny it.", 2, {}],
  ])("the denies stand after a getPR that says it changed, until a later answer says it is current: the %s says %s (%i to deny)", async (place, text, deniesNeeded, value) => {
    const row = SENTENCES.find((sentence) => sentence.text === text)!;
    const read = vi.spyOn(row, "falseWhen");
    const screens: string[] = [];
    for (const script of [RELEASED_THEN_CHANGED, RELEASED_NOW]) {
      const { problem, walk } = await runWalk(1, coverage, { signersNeeded: 1, deniesNeeded, script });
      expect(problem).toBeNull();
      screens.push(walk.screens.at(-1)!);
    }
    const calls = read.mock.calls.map(([context]) => context);
    read.mockRestore();
    expect(screens[1]).toBe(screens[0]);
    // The same steps, with the explainHold that shows it as current asked for after that getPR.
    const context = { ...calls.at(-1)!, place };
    const { facts, page } = context;
    expect(row.falseWhen!(context, value)).toBeNull();
    const allowed = facts.find((fact) => fact.kind === "hint" && fact.allowed)!;
    const later = facts.map((fact) => (fact === allowed ? { ...allowed, asked: page.pr.read } : fact));
    expect(row.falseWhen!({ ...context, facts: later as typeof facts }, value)).not.toBeNull();
    // And with a getPR that doesn't say that it changed.
    const pr = { ...page.pr, current: true };
    const current = facts.map((fact) => (fact === page.pr ? pr : fact));
    expect(row.falseWhen!({ ...context, page: { ...page, pr }, facts: current }, value)).not.toBeNull();
  });

  /** Seeds 1333001895 and 1777001075: the same, but explainHold says that it changed and getPR that it didn't. */
  it("the denies stand after an explainHold that says it changed, until a later answer says it is current", async () => {
    const row = SENTENCES.find(({ text }) => text === "One more person has to deny it.")!;
    const read = vi.spyOn(row, "falseWhen");
    const released = ["someone denies it, no event", ...LOADED, "someone else signs", "getPR 2: now", "explainHold 2: now", "an event"];
    const screens: string[] = [];
    // The gate gives the same answers when the pull request is still changed at the end.
    for (const steps of [
      ["getPR 3: now", "push, no event", "explainHold 3: now"],
      ["push, no event", "explainHold 3: now", "the change is taken back, no event", "getPR 3: now"],
    ]) {
      const { problem, walk } = await runWalk(1, coverage, { signersNeeded: 1, deniesNeeded: 2, script: [...released, ...steps] });
      expect(problem).toBeNull();
      screens.push(walk.screens.at(-1)!);
    }
    const context = read.mock.calls.at(-1)![0];
    read.mockRestore();
    expect(JSON.parse(screens[1]!).banner).toContain("One more person has to deny it.");
    expect(screens[1]).toBe(screens[0]);
    // The same steps, with that getPR asked for after the explainHold.
    const { facts, page } = context;
    const pr = { ...page.pr, asked: page.hint!.read };
    const later = facts.map((fact) => (fact === page.pr ? pr : fact));
    expect(row.falseWhen!({ ...context, page: { ...page, pr }, facts: later }, {})).not.toBeNull();
  });

  /** Seed 97000685: a late start answer names one open request, and an explainHold that overlaps it another. */
  it("a signature ends the line about an attempt, unless nothing tells which request is over", async () => {
    const text = "This request expired before enough people signed it.";
    const row = SENTENCES.find((sentence) => sentence.text === text)!;
    const read = vi.spyOn(row, "falseWhen");
    const { problem, walk } = await runWalk(1, coverage, {
      signersNeeded: 2,
      deniesNeeded: 1,
      script: [...EXPIRED_MEANWHILE, "getReleaseRequest 1: now", "close"],
    });
    const context = read.mock.calls.at(-1)![0];
    read.mockRestore();
    expect(problem).toBeNull();
    expect(JSON.parse(walk.screens.at(-1)!).panel).toContain(`Couldn't check who can release it\nUse Refresh.\n${text}`);
    // The same steps, with the signature read after the start's answer.
    const { facts } = context;
    const start = facts.find((fact) => fact.kind === "request")!;
    const later = facts.map((fact) => (fact.kind === "hint" && fact.viewer === "already_signed" ? { ...fact, asked: start.read, read: start.read } : fact));
    expect(row.falseWhen!({ ...context, facts: later }, {})).toContain("the reader has signed");
  });

  /** Seed 1456000094: the request is read as replaced, and an explainHold that overlaps that as open. */
  it("a signature is unsure while a read that overlaps it says that its request was replaced", async () => {
    const text = "Couldn't check who can release it";
    const row = SENTENCES.find((sentence) => sentence.text === text)!;
    const read = vi.spyOn(row, "falseWhen");
    const script = [
      ...SIGNED_ELSEWHERE,
      "getReleaseRequest 1: now",
      "push",
      "getReleaseRequest 2: now",
      "the change is taken back, no event",
      "getPR 3: now",
      "explainHold 3: now",
    ];
    const { problem, walk } = await runWalk(1, coverage, { signersNeeded: 2, deniesNeeded: 1, script });
    const context = read.mock.calls.at(-1)![0];
    read.mockRestore();
    expect(problem).toBeNull();
    expect(JSON.parse(walk.screens.at(-1)!).panel).toContain(text);
    // The same steps, with the explainHold asked for after that read of the request.
    const { facts, page } = context;
    const replaced = facts.find((fact) => fact.kind === "request" && fact.status === "superseded")!;
    const hint = { ...page.hint!, asked: replaced.read };
    const later = facts.map((fact) => (fact === page.hint ? hint : fact));
    expect(row.falseWhen!({ ...context, page: { ...page, hint }, facts: later }, {})).toContain("explainHold answered");
  });

  /** Seed 1044000937: the release stood beside one deny, and the second undoes it, which only the request shows. */
  it("a deny that a release only knew of doesn't keep it", async () => {
    const row = SENTENCES.find(({ text }) => text === "Denied by {person}")!;
    const read = vi.spyOn(row, "falseWhen");
    const script = [
      ...DIALOG,
      "someone else signs",
      "getReleaseRequest 1: now",
      "getPR 2: now",
      "explainHold 2: now",
      "someone denies it",
      "getPR 3: now",
      "explainHold 3: now",
      "someone denies it, no event",
      "getReleaseRequest 2: now",
    ];
    const { problem, walk } = await runWalk(1, coverage, { signersNeeded: 1, deniesNeeded: 2, script });
    const [context, value] = read.mock.calls.at(-1)!;
    read.mockRestore();
    expect(problem).toBeNull();
    expect(JSON.parse(walk.screens.at(-1)!).banner).toContain("Denied by");
    // The same steps, with a release that had overruled that first deny: the old request doesn't undo it.
    const over = context.facts.map((fact) => (fact.kind !== "request" && fact.denies.length === 1 ? { ...fact, overrules: fact.denies } : fact));
    expect(row.falseWhen!({ ...context, facts: over }, value)).toContain("the pull request was released");
  });

  /** Seed 1345000291: the pull request changes before its release is recorded, and a Refresh reads that. */
  it("a release that no longer counts doesn't say what became of a signature", async () => {
    const text = "Your key signed, but we lost the answer.";
    const row = SENTENCES.find((sentence) => sentence.text === text)!;
    const read = vi.spyOn(row, "falseWhen");
    const script = [
      ...DIALOG,
      ...SENT,
      "close",
      "someone else signs, no event",
      "getPR 2: now",
      "explainHold 2: now",
      "push, no event",
      "Refresh",
      "signature: the late answer is lost",
      "getPR 3: now",
      "explainHold 3: now",
      "getPRContent 3: now",
    ];
    const { problem, walk } = await runWalk(1, coverage, { signersNeeded: 2, deniesNeeded: 1, script });
    const context = read.mock.calls.at(-1)![0];
    read.mockRestore();
    expect(problem).toBeNull();
    expect(JSON.parse(walk.screens.at(-1)!).panel).toContain(text);
    // The same steps, with that explainHold asked for before the page had read the release.
    const { facts, page } = context;
    const early = facts.map((fact) => (fact === page.hint ? { ...page.hint, asked: 0 } : fact));
    expect(row.falseWhen!({ ...context, facts: early }, {})).toContain("the pull request was released");
  });

  /** Seed 1111000481: the request is open again after a refusal, and then the gate refuses it again. */
  it("the gate's newest refusal is the one that counts", async () => {
    const text = "The gate refused your signature, so this can't be signed any more.";
    const row = SENTENCES.find((sentence) => sentence.text === text)!;
    const read = vi.spyOn(row, "falseWhen");
    const { problem, walk } = await runWalk(1, coverage, {
      signersNeeded: 1,
      deniesNeeded: 1,
      script: [...REFUSED_MEANWHILE, "sign", "touch the key", "push, no event", "signature: answered", "getReleaseRequest 3: 500"],
    });
    const context = read.mock.calls.at(-1)![0];
    read.mockRestore();
    expect(problem).toBeNull();
    expect(JSON.parse(walk.screens.at(-1)!).dialog).toContain(text);
    // Without the second refusal the line is false: the request was read as open since the first.
    expect(row.falseWhen!({ ...context, refusals: context.refusals.slice(0, 1) }, {})).toContain("the reader can sign");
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
    ["panel", "There's a newer result\nThis page was read before the newest result. Use Refresh to see it.\nStill waiting for license-check.", { script: ["push, no event", "one check held it, no event", "getPR 1: now", "the next check finishes, no event", "explainHold 1: now", "getPRContent 1: now"] }],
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

  const DENY = [...LOADED, "start a deny", "deny start: answered"];
  const DENY_SENT = [...DENY, "sign the deny", "touch the key"];
  const DENY_RECORDED = [...DENY_SENT, "deny signature: answered"];
  const DENY_LOST = [...DENY_SENT, "deny signature: lost"];
  const REPEATED = "You had already denied this pull request, and that deny still stood for its latest commit.";
  const NO_ANSWER = "We can't tell if that went through\nYour key signed the deny, but we lost the answer. Use Refresh to see if it is here.";
  const RECORDED = "Your deny is recorded\nUse Refresh to see what it changed.";
  it.each<[string, Partial<Record<Context["place"], string>>, WalkOptions & { script: string[] }]>([
    ["S-436-1 the answer to a deny comes before any read", { panel: RECORDED, banner: "Your deny is recorded" }, { script: DENY_RECORDED }],
    [
      "S-436-1 a read from before the deny arrives after it",
      { panel: RECORDED, banner: "Your deny is recorded" },
      { script: ["push, no event", "checks passed it, no event", ...DENY, "an event", "sign the deny", "touch the key", "deny signature: answered", "getPR 2: as asked"] },
    ],
    [
      "S-436-1 a Refresh from before the deny is answered after it",
      { panel: RECORDED, banner: "Your deny is recorded" },
      {
        script: [
          ...["push, no event", "checks passed it, no event", ...DENY_SENT, "close", "Refresh", "deny signature: answered"],
          ...["getPR 3: as asked", "explainHold 3: as asked", "getPRContent 3: now"],
        ],
      },
    ],
    ["S-436-1 a read names the deny", { panel: "Denied\n", banner: "Denied by alice" }, { script: [...DENY_RECORDED, "getPR 2: now", "explainHold 2: now"] }],
    [
      "S-436-3 the gate no longer has the deny that was started",
      { deny: "The gate had no open deny of this pull request from this sign-in." },
      { script: [...DENY_SENT, "the request expires", "deny signature: answered", "getPR 2: now", "explainHold 2: now"] },
    ],
    ["S-436-5 one of two", { banner: "1 of 2 denies" }, { deniesNeeded: 2, script: [...DENY_RECORDED, "getPR 2: now", "explainHold 2: now"] }],
    ["S-436-4 a lost answer", { panel: NO_ANSWER }, { script: DENY_LOST }],
    ["S-436-4 a read without that deny proves nothing", { panel: NO_ANSWER }, { script: [...DENY_LOST, "getPR 2: now", "explainHold 2: now", "an event", "getPR 3: now", "explainHold 3: now"] }],
    ["S-436-4 a read with that deny ends it", { banner: "Denied by alice" }, { script: [...DENY_LOST, "the lost deny arrives after all, no event", "getPR 2: now", "explainHold 2: now"] }],
    ["S-436-4 a whole Refresh ends it", { panel: "Your decision" }, { script: [...DENY_LOST, "Refresh", "getPR 3: now", "explainHold 3: now", "getPRContent 3: now"] }],
    ["S-436-4 a Refresh without explainHold doesn't", { panel: "We can't tell if that went through" }, { script: [...DENY_LOST, "Refresh", "getPR 3: now", "explainHold 3: 500", "getPRContent 3: now"] }],
    [
      "S-436-4 the lost deny arrives while the release is open",
      { dialog: "so this can't be signed any more." },
      {
        script: [
          ...[...DENY_LOST, "Refresh", "getPR 3: now", "explainHold 3: now", "getPRContent 3: now", "start", "start: answered"],
          ...["the lost deny arrives after all", "getPR 4: now", "explainHold 4: now"],
        ],
      },
    ],
    ["S-436-3 five minutes pass", { deny: "This took longer than 5 minutes. Start again." }, { script: [...DENY, "the request expires"] }],
    ["S-436-3 five minutes pass at the key prompt", { deny: "This took longer than 5 minutes. Start again." }, { script: [...DENY, "sign the deny", "the request expires"] }],
    [
      "S-436-3 the gate refuses the signature",
      { deny: "The gate refused your signature. Start again." },
      { script: [...DENY_SENT, "deny signature: 403", "getPR 2: now", "explainHold 2: now"] },
    ],
    ["S-436-3 the same, closed", { panel: "The gate refused your signature. Start again." }, { script: [...DENY_SENT, "close", "deny signature: 403"] }],
    [
      "S-436-3 the gate already has the reader's deny when it is asked to start one",
      { deny: REPEATED },
      {
        script: [
          ...[...DENY_LOST, "Refresh", "getPR 3: now", "explainHold 3: now", "getPRContent 3: now", "start a deny"],
          ...["the lost deny arrives after all, no event", "deny start: answered"],
        ],
      },
    ],
    [
      "S-436-3 a read brings the reader's other deny while this one waits for the key",
      { deny: "You've already denied this pull request." },
      { script: [...DENY, "the reader denies it in another browser", "getPR 2: now", "explainHold 2: now"] },
    ],
    [
      "S-436-3 the gate already has the reader's deny when it gets another",
      { panel: REPEATED },
      { script: [...DENY, "the reader denies it in another browser, no event", "sign the deny", "touch the key", "close", "deny signature: answered"] },
    ],
    [
      "the next version passes and a person has to decide all the same",
      { panel: "Every check passes on this one." },
      { script: ["someone denies it, no event", "push, no event", "checks held it, no event", "push, no event", "checks passed it, no event", ...LOADED] },
    ],
    [
      "it changes while a release starts",
      { panel: "This pull request changed while the release was starting." },
      { script: [...LOADED, "start", "start: handled, answer late", "push", "getPR 2: now", "explainHold 2: now", "getPRContent 2: now", "start: the late answer"] },
    ],
    ["a release is recorded, and then the event log fails", { panel: "Release recorded." }, { signersNeeded: 1, script: [...SIGNED, "getPR 2: chain_invalid"] }],
    [
      "the reader signed the same request in another tab",
      { panel: "problem conflict" },
      { script: [...DIALOG, "sign", "touch the key", "the reader signs in another tab, no event", "close", "signature: answered"] },
    ],
  ])("%s", async (_, says, options) => {
    const { problem, walk } = await runWalk(1, coverage, { signersNeeded: 2, deniesNeeded: 1, ...options });
    expect(problem).toBeNull();
    const screen = JSON.parse(walk.screens.at(-1)!) as Record<string, string | null>;
    for (const [place, said] of Object.entries(says)) {
      expect(screen[place]).toContain(said);
    }
  });

  // Last, because it is about all the walks above.
  it("reaches every sentence in the table", () => {
    const all = SENTENCES.map((sentence) => [sentence.text, placesOf(sentence)] as const).flatMap(([text, places]) =>
      places.map((one) => `${one}: ${text}`),
    );
    expect(all.filter((sentence) => !coverage.sentences.has(sentence))).toEqual([]);
  });
});
