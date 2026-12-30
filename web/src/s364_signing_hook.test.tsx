/**
 * S-364: the shared release signing hook. s258_pages.test.tsx covers the refresh
 * gate on the release page. The first block covers what else the release page
 * gets from the hook. The S-364-N blocks cover a page that opens, closes and
 * reopens a request over the mounted hook, so late answers find another request
 * on screen, or none.
 */
import { byTestId, click, miniWindow } from "./testing/miniDom";
import { FakeGate, PERSON_ID } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ApiClient, ReleaseRequest } from "./api/client";
import type { WebAuthnClient } from "./auth/webauthn";
import {
  useReleaseSigning,
  type ReleaseSigning,
  type SignOutcome,
  type UseReleaseSigningOptions,
} from "./lib/useReleaseSigning";
import { TEST_IDS } from "./testids";

const NOW = Date.UTC(2026, 11, 27);
const DECISION = "d".repeat(64);
const PATH = `/release-requests/rrq_${"a".repeat(32)}`;
const OPEN: ReleaseRequest = {
  overrules: [],
  release_request_id: PATH.split("/").pop()!,
  action: {
    overrules: "",
    action: "release",
    org: "acme",
    repo: "app",
    pr: 7,
    head: "1".repeat(40),
    base: "2".repeat(40),
    base_ref: "main",
    decision: DECISION,
    policy_hash: "b".repeat(64),
    nonce: "n".repeat(43),
    expires: NOW / 1000 + 600,
  },
  digest: "A".repeat(43),
  display: "signed text",
  approve_url: PATH,
  created_at: "2026-12-26T12:00:00Z",
  expires_at: new Date(NOW + 600_000).toISOString(),
  status: "open",
  approvals: [],
  quorum: { required_people: 1, approved_people: 0, satisfied: false },
};

let gate: FakeGate;

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
  gate = new FakeGate();
});

afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const signButton = () => byTestId(gate.page, TEST_IDS.releaseApproveButton);
const advance = (ms: number) => gate.act(() => void vi.advanceTimersByTime(ms));
const signAndRefuse = async () => {
  await gate.act(() => click(signButton()));
  await gate.prompts[0]!.touchKey();
  await gate.request(`${PATH}/approve`, "POST").problem(403, "forbidden");
};
const refusal = () => byTestId(gate.page, TEST_IDS.errorBanner)?.textContent;

describe("S-364 the release page keeps its behaviour on the shared signing hook", () => {
  beforeEach(async () => {
    await gate.open(PATH);
    await gate.request(PATH).json(OPEN);
  });

  it("rereads the request once, just after it expires, and takes the button away", async () => {
    await advance(600_000);
    expect(gate.waiting(PATH)).toHaveLength(0);
    await advance(1_000);
    expect(gate.waiting(PATH)).toHaveLength(1);
    await gate.request(PATH).json({ ...OPEN, status: "expired" });
    expect(gate.text).toContain("This request expired before enough people signed it.");
    // Another request may have released the pull request since.
    expect(gate.text).not.toContain("Nothing was released");
    expect(signButton()).toBeNull();
    await advance(3_600_000);
    expect(gate.waiting(PATH)).toHaveLength(0);
  });

  it("gives the reason for a refused release only when it is about the signed decision", async () => {
    const base = "Nothing was released. You're not allowed to release this.";
    await signAndRefuse();
    const explain = { decision_id: DECISION, viewer: "worked_on_pr" };
    await gate.request("/prs/acme/app/7/explain").json(explain);
    expect(refusal()).toBe(
      `${base} You worked on this pull request, so someone else has to release it.`,
    );
    await gate.request(PATH).json(OPEN);

    gate.prompts = [];
    await signAndRefuse();
    await gate.request("/prs/acme/app/7/explain").json({ ...explain, decision_id: "e".repeat(64) });
    expect(refusal()).toBe(base);
  });

  it("asks for sign-in and shows no result when the approval answers 401", async () => {
    await gate.act(() => click(signButton()));
    await gate.prompts[0]!.touchKey();
    await gate.request(`${PATH}/approve`, "POST").problem(401, "unauthenticated");
    expect(byTestId(gate.page, TEST_IDS.signInButton)).not.toBeNull();
    expect(signButton()).toBeNull();
    expect(gate.text).not.toContain("recorded");
  });

  it("S-364-N3 closes the key prompt and sends nothing when the reader leaves", async () => {
    gate.ignoreAbort = true;
    await gate.act(() => click(signButton()));
    expect(gate.prompts[0]!.aborted).toBe(false);
    await gate.act(() => {
      miniWindow.history.pushState({}, "", "/prs");
      miniWindow.history.go(0);
    });
    expect(gate.prompts[0]!.aborted).toBe(true);
    await gate.prompts[0]!.touchKey();
    expect(gate.waiting(APPROVE, "POST")).toHaveLength(0);
  });

  it("S-364-N7 says the latest state isn't loaded when the reload never answers", async () => {
    await gate.act(() => click(signButton()));
    await gate.prompts[0]!.touchKey();
    await gate.request(APPROVE, "POST").drop();
    await advance(60_000);
    expect(refusal()).toBe(
      "We couldn't confirm that your signature arrived. We couldn't load the latest state. Use Refresh before you try again.",
    );
    // The signature may have counted, so nobody signs again until a read says.
    expect(signButton()?.hasAttribute("disabled")).toBe(true);
    await gate.request(PATH).json(OPEN);
    expect(signButton()?.hasAttribute("disabled")).toBe(false);
  });
});

const APPROVE = `${PATH}/approve`;
const B_PATH = `/release-requests/rrq_${"b".repeat(32)}`;
const B: ReleaseRequest = {
  ...OPEN,
  release_request_id: B_PATH.split("/").pop()!,
  action: { ...OPEN.action, pr: 8, nonce: "m".repeat(43) },
  digest: "B".repeat(43),
  display: "signed text B",
  approve_url: B_PATH,
};
const OTHER: ReleaseRequest = { ...OPEN, digest: "Z".repeat(43), display: "something else" };
const ONE_OF_TWO = { required_people: 2, approved_people: 1, satisfied: false };
const SIGNED: ReleaseRequest = {
  ...OPEN,
  status: "released",
  quorum: { required_people: 1, approved_people: 1, satisfied: true },
};
const EXPLAIN = "/prs/acme/app/7/explain";

describe("S-364 the signing hook under a page that opens and closes requests", () => {
  let signing: ReleaseSigning;
  let signIns: number;
  /** One entry per refetch: what the request read found, or null without a request. */
  let refetches: Array<string | null>;

  function Probe(props: Partial<UseReleaseSigningOptions> & { client: ApiClient; webauthn: WebAuthnClient }) {
    signing = useReleaseSigning({
      storage: null,
      personId: PERSON_ID,
      onUnauthorized: () => {
        signIns += 1;
      },
      refetch: async (readRequest) => {
        refetches.push(readRequest ? await readRequest() : null);
      },
      ...props,
    });
    return null;
  }

  const mount = (options: Partial<UseReleaseSigningOptions> = {}) =>
    gate.mount((deps) => <Probe {...deps} {...options} />);
  const show = (request: ReleaseRequest) => gate.act(() => signing.show(request));
  const reset = () => gate.act(() => signing.reset());
  const reread = () => gate.act(() => void signing.gate.refresh());
  /** Presses the key button; `outcome` is filled in when sign() resolves. */
  const sign = async () => {
    const result: { outcome?: SignOutcome } = {};
    await gate.act(() => void signing.sign().then((outcome) => (result.outcome = outcome)));
    return result;
  };
  const signAndTouch = async () => {
    const result = await sign();
    await gate.prompts.at(-1)!.touchKey();
    return result;
  };
  const view = () => {
    const { request, busy, failure, signed, changed } = signing;
    return { request, busy, failure, signed, changed };
  };
  const IDLE = { busy: false, failure: null, signed: false, changed: false };
  const CLOSED = { ...IDLE, request: null };

  beforeEach(() => {
    signIns = 0;
    refetches = [];
  });

  describe("S-364-N1 a late reread", () => {
    it("doesn't bring back a request that was closed", async () => {
      await mount();
      for (const late of [OPEN, OTHER]) {
        await show(OPEN);
        await reread();
        await reset();
        await gate.request(PATH).json(late);
        expect(view()).toEqual(CLOSED);
        expect(refetches.pop()).toBe("dropped");
      }
    });

    it("changes nothing on the request shown after it", async () => {
      await mount();
      await show(OPEN);
      await reread();
      await show(B);
      await gate.request(PATH).json(OPEN);
      expect(view()).toEqual({ ...IDLE, request: B });
      expect(refetches).toEqual(["dropped"]);
    });

    it("is dropped when the same request was closed and opened again", async () => {
      await mount();
      const newer = { ...OPEN, quorum: ONE_OF_TWO };
      for (const late of [OPEN, OTHER]) {
        await show(OPEN);
        await reread();
        await reset();
        await show(newer);
        await gate.request(PATH).json(late);
        expect(view()).toEqual({ ...IDLE, request: newer });
      }
    });

    it("isn't sent any more when the request was closed while the page read something else", async () => {
      let pageRead!: () => void;
      await mount({
        refetch: async (readRequest) => {
          await new Promise<void>((done) => (pageRead = done));
          refetches.push(readRequest ? await readRequest() : null);
        },
      });
      await show(OPEN);
      await reread();
      await reset();
      await show(B);
      await gate.act(() => pageRead());
      expect(refetches).toEqual(["dropped"]);
      expect(gate.pending).toHaveLength(0);
      expect(view()).toEqual({ ...IDLE, request: B });
    });

    it("still asks for sign-in when it answers 401", async () => {
      await mount();
      await show(OPEN);
      await reread();
      await reset();
      await gate.request(PATH).problem(401, "unauthenticated");
      expect(signIns).toBe(1);
      expect(view()).toEqual(CLOSED);
    });

    it("leaves the page's own read in flight current when the request is closed", async () => {
      let pageIsCurrent!: () => boolean;
      await mount({
        refetch: async (readRequest, isCurrent) => {
          pageIsCurrent = isCurrent;
          await readRequest?.();
        },
      });
      await show(OPEN);
      await reread();
      await reset();
      expect(pageIsCurrent()).toBe(true);
      await show(OPEN);
      expect(pageIsCurrent()).toBe(true);
      // The key prompt drops the page's reads as well.
      await sign();
      expect(pageIsCurrent()).toBe(false);
    });
  });

  describe("S-364-N2 a late answer to a signature that was sent", () => {
    const UNCONFIRMED = "We couldn't confirm that your signature arrived.";
    const ANSWERS: Array<{
      name: string;
      answer: () => Promise<void>;
      outcome: SignOutcome;
      signIn?: boolean;
    }> = [
      {
        name: "recorded",
        answer: () => gate.request(APPROVE, "POST").json(SIGNED),
        outcome: { kind: "recorded", request: SIGNED },
      },
      {
        name: "409",
        answer: () => gate.request(APPROVE, "POST").problem(409, "conflict"),
        outcome: { kind: "failed", message: "This release request changed. problem conflict" },
      },
      {
        name: "403",
        answer: () => gate.request(APPROVE, "POST").problem(403, "forbidden"),
        outcome: {
          kind: "failed",
          message: "Nothing was released. You're not allowed to release this.",
        },
      },
      {
        name: "no answer",
        answer: () => gate.request(APPROVE, "POST").drop(),
        outcome: { kind: "unconfirmed", message: UNCONFIRMED },
      },
      {
        name: "401",
        answer: () => gate.request(APPROVE, "POST").problem(401, "unauthenticated"),
        outcome: { kind: "none" },
        signIn: true,
      },
    ];

    it.each(ANSWERS)("$name: only tells the caller once the request is closed", async (late) => {
      await mount();
      await show(OPEN);
      const result = await signAndTouch();
      await reset();
      expect(view()).toEqual(CLOSED);
      expect(signing.gate.isLocked()).toBe(false);
      expect(refetches).toEqual([null]);
      // The signature is on its way; closing must not make it look cancelled.
      expect(gate.waiting(APPROVE, "POST")).toHaveLength(1);
      expect(result.outcome).toBeUndefined();

      await late.answer();
      expect(result.outcome).toEqual(late.outcome);
      expect(view()).toEqual(CLOSED);
      expect(gate.pending).toHaveLength(0);
      expect(refetches).toEqual([null]);
      expect(signIns).toBe(late.signIn ? 1 : 0);
    });

    it.each(ANSWERS)("$name: leaves the next request and its lock alone", async (late) => {
      await mount();
      await show(OPEN);
      const first = await signAndTouch();
      await show(B);
      await gate.request(B_PATH).json(B);
      const second = await sign();
      const signingB = { ...IDLE, request: B, busy: true };
      expect(view()).toEqual(signingB);

      await late.answer();
      expect(first.outcome).toEqual(late.outcome);
      expect(view()).toEqual(signingB);
      expect(signing.gate.isLocked()).toBe(true);
      expect(gate.pending).toHaveLength(0);

      expect(gate.prompts.map((prompt) => prompt.digest)).toEqual([OPEN.digest, B.digest]);
      await gate.prompts[1]!.touchKey();
      await gate.request(`${B_PATH}/approve`, "POST").json({ ...B, status: "released" });
      expect(second.outcome?.kind).toBe("recorded");
      expect(view()).toEqual({ ...IDLE, request: { ...B, status: "released" }, signed: true });
    });

    it.each([
      { name: "the reload after a failure", status: 409, code: "conflict", path: PATH, value: OPEN },
      {
        name: "the reason for a refusal",
        status: 403,
        code: "forbidden",
        path: EXPLAIN,
        value: { decision_id: DECISION, viewer: "worked_on_pr" },
      },
    ])("drops $name when the request was closed meanwhile", async ({ status, code, path, value }) => {
      await mount();
      await show(OPEN);
      const result = await signAndTouch();
      await gate.request(APPROVE, "POST").problem(status, code);
      const late = gate.request(path);
      await show(B);
      await gate.request(B_PATH).json(B);
      await sign();
      await late.json(value);
      expect(result.outcome?.kind).toBe("failed");
      expect(view()).toEqual({ ...IDLE, request: B, busy: true });
      expect(signing.gate.isLocked()).toBe(true);
    });
  });

  it.each([
    { name: "the reload after a conflict", fail: () => gate.request(APPROVE, "POST").problem(409, "conflict"), kind: "failed" },
    { name: "the reload after a lost answer", fail: () => gate.request(APPROVE, "POST").drop(), kind: "unconfirmed" },
    { name: "the reason for a refusal", fail: () => gate.request(APPROVE, "POST").problem(403, "forbidden"), kind: "failed" },
  ])("S-364-N2 closing tells the caller at once, without waiting for $name", async ({ fail, kind }) => {
    await mount();
    await show(OPEN);
    const result = await signAndTouch();
    await fail();
    expect(result.outcome).toBeUndefined();
    await reset();
    expect(result.outcome?.kind).toBe(kind);
  });

  describe("S-364-N3 closing during the key prompt", () => {
    it("opens the gate at once, sends nothing, and lets a new request be signed", async () => {
      gate.ignoreAbort = true; // This prompt never settles by itself.
      await mount();
      await show(OPEN);
      const first = await sign();
      expect(signing.gate.isLocked()).toBe(true);
      await reset();
      expect(gate.prompts[0]!.aborted).toBe(true);
      expect(view()).toEqual(CLOSED);
      expect(signing.gate.isLocked()).toBe(false);

      await show(B);
      await sign();
      expect(gate.prompts[1]!.digest).toBe(B.digest);
      await gate.prompts[0]!.touchKey();
      expect(gate.waiting(APPROVE, "POST")).toHaveLength(0);
      expect(first.outcome).toMatchObject({
        kind: "failed",
        message: expect.stringMatching(/^Nothing was signed\./),
      });
      expect(view()).toEqual({ ...IDLE, request: B, busy: true });
      await gate.prompts[1]!.touchKey();
      expect(gate.waiting(`${B_PATH}/approve`, "POST")).toHaveLength(1);
    });

    it("sends nothing after the page is gone, and that page refetches nothing", async () => {
      gate.ignoreAbort = true;
      await mount();
      await show(OPEN);
      await sign();
      await gate.close();
      expect(gate.prompts[0]!.aborted).toBe(true);
      await gate.prompts[0]!.touchKey();
      expect(gate.pending).toHaveLength(0);
      expect(refetches).toEqual([]);
      expect(signing.gate.isLocked()).toBe(true);
      gate = new FakeGate();
    });
  });

  describe("S-364-N5 a reread says what it found", () => {
    it.each([
      { found: "shown", answer: () => gate.request(PATH).json({ ...OPEN, quorum: ONE_OF_TWO }) },
      { found: "changed", answer: () => gate.request(PATH).json(OTHER) },
      { found: "failed", answer: () => gate.request(PATH).problem(500, "internal") },
      { found: "chain_invalid", answer: () => gate.request(PATH).problem(503, "chain_invalid") },
      {
        found: "dropped",
        answer: async () => {
          const late = gate.request(PATH);
          await sign();
          await late.json(OTHER);
        },
      },
    ])("$found", async ({ found, answer }) => {
      await mount();
      await show(OPEN);
      await reread();
      await answer();
      expect(refetches).toEqual([found]);
      expect(signing.changed).toBe(found === "changed");
      expect(signing.request).toEqual(found === "shown" ? { ...OPEN, quorum: ONE_OF_TWO } : OPEN);
    });
  });

  describe("S-364-N6 sign() opens no key prompt", () => {
    const refuses = async () => {
      const result = await sign();
      expect(result.outcome).toEqual({ kind: "none" });
      expect(gate.prompts).toHaveLength(0);
      expect(signing.gate.isLocked()).toBe(false);
    };

    it("without a request", async () => {
      await mount();
      await refuses();
    });

    it.each(["expired", "superseded", "released"] as const)(
      "when the request is %s",
      async (status) => {
        await mount();
        await show({ ...OPEN, status });
        await refuses();
      },
    );

    it("when enough people have signed", async () => {
      await mount();
      await show({ ...OPEN, quorum: SIGNED.quorum });
      await refuses();
    });

    it("when a reread found something else to sign", async () => {
      await mount();
      await show(OPEN);
      await reread();
      await gate.request(PATH).json(OTHER);
      await refuses();
      // Another request starts clean.
      await show(B);
      await sign();
      expect(gate.prompts).toHaveLength(1);
    });

    it("when the page says no, asked at the click", async () => {
      let allowed = true;
      const asked: ReleaseRequest[] = [];
      await mount({
        canSign: (request) => {
          asked.push(request);
          return allowed;
        },
      });
      await show(OPEN);
      allowed = false;
      await refuses();
      expect(asked).toEqual([OPEN]);
      allowed = true;
      await sign();
      expect(gate.prompts).toHaveLength(1);
    });

    it("on a click whose handler was made before the request changed", async () => {
      await mount();
      await show(OPEN);
      const { sign: oldSign } = signing;
      await show({ ...OPEN, status: "superseded" });
      await gate.act(() => void oldSign());
      expect(gate.prompts).toHaveLength(0);
    });

    it("when the request to sign isn't on screen yet", async () => {
      await mount();
      await show(OPEN);
      // The answer with B arrives, and A's button is clicked before B is drawn.
      const { show: showNext, sign: signShown } = signing;
      let outcome: SignOutcome | undefined;
      await gate.act(() => {
        showNext(B);
        void signShown().then((result) => (outcome = result));
      });
      expect(gate.prompts).toHaveLength(0);
      expect(outcome).toEqual({ kind: "none" });
      expect(signing.gate.isLocked()).toBe(false);
      await sign();
      expect(gate.prompts.map((prompt) => prompt.digest)).toEqual([B.digest]);
    });

    it("while the result of an earlier signature isn't known", async () => {
      await mount();
      await show(OPEN);
      const first = await signAndTouch();
      await gate.request(APPROVE, "POST").drop();
      await gate.request(PATH).problem(500, "internal");
      expect(first.outcome).toEqual({ kind: "unconfirmed", message: expect.any(String) });
      // Neither a failed read nor one that shows something else settles it.
      for (const answer of [
        () => gate.request(PATH).problem(500, "internal"),
        () => gate.request(PATH).problem(500, "chain_invalid"),
        () => gate.request(PATH).json(OTHER),
      ]) {
        await answer();
        expect(signing.unconfirmed).toBe(true);
        expect((await sign()).outcome).toEqual({ kind: "none" });
        await reread();
      }
      expect(gate.prompts).toHaveLength(1);
      await gate.request(PATH).json(OPEN);
      expect(signing.unconfirmed).toBe(false);
      // Taking it off screen says that the result wasn't known; a new start is clean.
      await show(B);
      await signAndTouch();
      await gate.request(`${B_PATH}/approve`, "POST").drop();
      await gate.request(B_PATH).drop();
      let ended: string | null = null;
      await gate.act(() => (ended = signing.reset()));
      expect(ended).toBe("unconfirmed");
      await gate.act(() => (ended = signing.reset()));
      expect(ended).toBeNull();
      await show(OPEN);
      expect(signing.unconfirmed).toBe(false);
    });

    it("on a second click", async () => {
      await mount();
      await show(OPEN);
      await gate.act(() => {
        void signing.sign();
        void signing.sign();
      });
      expect(gate.prompts).toHaveLength(1);
    });
  });

  describe("S-364-N7 what may take how long under the lock", () => {
    it.each([
      { name: "the reload after a conflict", status: 409, code: "conflict", path: PATH },
      { name: "the reason for a refusal", status: 403, code: "forbidden", path: EXPLAIN },
    ])("gives up on $name after 60 s", async ({ status, code, path }) => {
      await mount();
      await show(OPEN);
      await signAndTouch();
      await gate.request(APPROVE, "POST").problem(status, code);
      await advance(59_999);
      expect(gate.waiting(path)).toHaveLength(1);
      expect(signing.gate.isLocked()).toBe(true);
      await advance(1);
      expect(signing.gate.isLocked()).toBe(false);
      expect(signing.busy).toBe(false);
      expect(signing.failure).toEqual(
        status === 409
          ? {
              kind: "conflict",
              message: "This release request changed. problem conflict",
              reloaded: "failed",
            }
          : {
              kind: "refused",
              message: "Nothing was released. You're not allowed to release this.",
            },
      );
    });

    it("never gives up on the signature itself", async () => {
      await mount();
      // It doesn't expire during the wait, so the only timers are the hook's.
      await show({ ...OPEN, expires_at: "2030-01-01T00:00:00Z" });
      const result = await signAndTouch();
      await advance(600_000);
      expect(gate.waiting(APPROVE, "POST")).toHaveLength(1);
      expect(signing.busy).toBe(true);
      await gate.request(APPROVE, "POST").json(SIGNED);
      expect(result.outcome?.kind).toBe("recorded");
    });
  });
});
