/**
 * S-357-7 to S-357-10: a link can be opened in a tab whose page is still waiting
 * for an answer about an earlier one, and that opens no new page. These tests
 * play the gate by hand through the real App, on both enrollment screens. The
 * fake gate answers even a cancelled request, as a late answer would.
 */
import { byTestId, click, miniDocument, miniWindow, type MiniElement } from "./testing/miniDom";
import { flush, SESSION } from "./testing/gate";
import { act, StrictMode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { ProblemError, type ApiClient } from "./api/client";
import {
  loadGitHubDone,
  loadStoredInviteToken,
  storeInviteToken,
  type StorageLike,
} from "./auth/flows";
import type { WebAuthnClient } from "./auth/webauthn";
import { ENROLL_LINK_UNAVAILABLE_MESSAGE, ENROLL_SIGNIN_FAILED_MESSAGE } from "./screens/Enroll";
import { TEST_IDS } from "./testids";

interface Call {
  path: string;
  token: string | undefined;
  signal: AbortSignal | undefined;
  answer(value: unknown): Promise<void>;
  refuse(status: number, detail: string): Promise<void>;
}

const PERSON = { person_id: "per_a", github_login: "carol" };
const REDEEM = { challenge_id: "ch", person: PERSON, options: {} };
const LINKED = { person: PERSON };
const AUTHORIZE = { authorize_url: "https://github.example/oauth?state=abc" };
const REGISTERED = {
  person: PERSON,
  credential: {
    credential_id: "cred",
    backup_eligible: false,
    algorithm: "ES256",
    aaguid: "0",
    enrolled_at: "2026-12-29T00:00:00Z",
    usable_after: "2026-12-29T00:00:00Z",
  },
};

let calls: Call[];
let left: string[];
let storage: StorageLike;
let container: MiniElement;
let root: Root | null;

beforeEach(() => {
  calls = [];
  left = [];
  const values = new Map<string, string>();
  storage = {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => void values.set(key, value),
    removeItem: (key) => void values.delete(key),
  };
  container = miniDocument.createElement("div");
  miniDocument.body.appendChild(container);
  root = null;
  // The mini DOM keeps the query and fragment apart from the path; a browser
  // drops them when the address is replaced.
  const replaceState = miniWindow.history.replaceState;
  vi.spyOn(miniWindow.history, "replaceState").mockImplementation((state, title, path) => {
    replaceState(state, title, path);
    Object.assign(miniWindow.location, { search: "", hash: "" });
  });
  Object.assign(miniWindow.location, { assign: (url: string) => left.push(url) });
});

afterEach(async () => {
  await act(async () => root?.unmount());
  miniDocument.body.removeChild(container);
  Object.assign(miniWindow.location, { search: "", hash: "", assign: undefined });
  vi.restoreAllMocks();
});

const settle = (action: () => void) =>
  act(async () => {
    action();
    await flush();
  });

function request(path: string, options?: { body?: { invite_token?: string }; signal?: AbortSignal }) {
  return new Promise<unknown>((resolve, reject) => {
    calls.push({
      path,
      token: options?.body?.invite_token,
      signal: options?.signal,
      answer: (value) => settle(() => resolve(value)),
      refuse: (status, detail) =>
        settle(() =>
          reject(
            new ProblemError(status, {
              type: "about:blank",
              title: "problem",
              status,
              code: status === 401 ? "unauthenticated" : "internal",
              detail,
            }),
          ),
        ),
    });
  });
}

/** The newest call for a path, removed from the list. */
function take(path: string, token?: string): Call {
  const at = calls.map((c) => c.path === path && (!token || c.token === token)).lastIndexOf(true);
  if (at < 0) {
    throw new Error(`no ${path} call; have ${calls.map((c) => c.path).join(", ")}`);
  }
  return calls.splice(at, 1)[0]!;
}

async function load(path: string, search = "", hash = "", askSession = false, strict = false) {
  miniWindow.open(path);
  Object.assign(miniWindow.location, { search, hash });
  root = createRoot(container as unknown as Element);
  const app = (
    <App
      client={{ post: request, get: request } as unknown as ApiClient}
      webauthn={
        {
          createEnrollment: async () => ({}),
          signIn: async () => ({ credential_id: "cred" }),
        } as unknown as WebAuthnClient
      }
      storage={storage}
      initialSession={askSession ? undefined : null}
    />
  );
  await settle(() => root!.render(strict ? <StrictMode>{app}</StrictMode> : app));
}

/** Opens a link in the same tab, where only the fragment or the route changes. */
async function openLink(path: string, hash: string): Promise<void> {
  await settle(() => {
    miniWindow.history.pushState({}, "", path);
    miniWindow.location.hash = hash;
    miniWindow.history.go(0);
  });
  await settle(() => miniWindow.dispatchEvent({ type: "hashchange" } as never));
}

const clickId = (id: string) => settle(() => click(byTestId(container, id)));

const FAILURES: Array<[string, number, string]> = [
  ["refused", 401, ENROLL_LINK_UNAVAILABLE_MESSAGE],
  ["GitHub sign-in failed", 401, ENROLL_SIGNIN_FAILED_MESSAGE],
  ["wrong account", 403, "This isn't the GitHub account the invite was made for."],
  ["server error", 500, "internal error"],
];

interface ScreenCase {
  name: string;
  path: string;
  a: string;
  b: string;
  hashB: string;
  malformed: string;
  /** Answers what the new link asks, so its GitHub step is on screen. */
  showB(): Promise<void>;
}

const SCREENS: ScreenCase[] = [
  {
    name: "Enroll",
    path: "/enroll",
    a: "A".repeat(43),
    b: "B".repeat(42) + "A",
    hashB: "#token=" + "B".repeat(42) + "A",
    malformed: "#token=short",
    showB: async () => undefined,
  },
  {
    name: "Create organization",
    path: "/create-organization",
    a: "ABCDEFGHJKMNPQRSTVWX",
    b: "BBBBEFGHJKMNPQRSTVWX",
    hashB: "#code=BBBB-EFGH-JKMN-PQRS-TVWX",
    malformed: "#code=short",
    showB: async () => {
      await take("/enroll/inspect", "BBBBEFGHJKMNPQRSTVWX").answer({
        kind: "create_organization",
        org: "org-b",
        expires_at: "2099-01-01T00:00:00Z",
      });
    },
  },
];

describe.each(SCREENS)("S-357 late answers on $name", (screen) => {
  const { a, b, path } = screen;

  /** Comes back from GitHub with link A; its finish call is waiting. */
  async function finishingA(): Promise<Call> {
    storeInviteToken(a, storage);
    await load("/enroll/github/callback", "?code=oauth&state=oauth");
    return take("/enroll/github/finish", a);
  }

  async function redeemingA(): Promise<Call> {
    await (await finishingA()).answer(LINKED);
    return take("/enroll/redeem", a);
  }

  async function registeringA(): Promise<Call> {
    await (await redeemingA()).answer(REDEEM);
    await clickId(TEST_IDS.enrollCreateKeyButton);
    return take("/enroll/register", a);
  }

  async function startingA(): Promise<Call> {
    // Back from GitHub with no code: the GitHub step for A, without a reload.
    storeInviteToken(a, storage);
    await load("/enroll/github/callback");
    if (screen.name === "Create organization") {
      await take("/enroll/inspect", a).answer({ kind: "create_organization", org: "org-a" });
    }
    await clickId(TEST_IDS.enrollGitHubButton);
    return take("/enroll/github/start", a);
  }

  /** B is on screen at its GitHub step, stored, and goes on to GitHub. */
  async function expectB(): Promise<void> {
    const text = container.textContent;
    expect(byTestId(container, TEST_IDS.enrollInvalid)).toBeNull();
    expect(byTestId(container, TEST_IDS.createOrgError)).toBeNull();
    expect(byTestId(container, TEST_IDS.errorBanner)).toBeNull();
    const button = byTestId(container, TEST_IDS.enrollGitHubButton);
    expect(button?.textContent, text).toBe("Continue with GitHub");
    expect(button?.hasAttribute("disabled")).toBe(false);
    expect(loadStoredInviteToken(storage)).toBe(b);
    expect(loadGitHubDone(storage)).toBe(false);
    expect(left).toEqual([]);
    // Nothing more was asked about A.
    expect(calls.filter((c) => c.token === a && c.path !== "/enroll/inspect")).toEqual([]);

    await clickId(TEST_IDS.enrollGitHubButton);
    await take("/enroll/github/start", b).answer(AUTHORIZE);
    expect(left).toEqual([AUTHORIZE.authorize_url]);
    expect(loadStoredInviteToken(storage)).toBe(b);
  }

  const WAITING: Array<[string, () => Promise<Call>, unknown]> = [
    ["finish", finishingA, LINKED],
    ["redeem", redeemingA, REDEEM],
    ["register", registeringA, REGISTERED],
    ["GitHub start", startingA, AUTHORIZE],
  ];

  describe.each(WAITING)("%s waiting", (_name, waitFor, success) => {
    it("S-357-7 success for an earlier link leaves the new link alone", async () => {
      const call = await waitFor();
      await openLink(path, screen.hashB);
      await screen.showB();
      await call.answer(success);
      await expectB();
    });

    it.each(FAILURES)(
      "S-357-7 %s for an earlier link leaves the new link alone",
      async (_failure, status, detail) => {
        const call = await waitFor();
        await openLink(path, screen.hashB);
        await screen.showB();
        await call.refuse(status, detail);
        await expectB();
      },
    );

    it("S-357-7 a late answer leaves a malformed link's text alone", async () => {
      const call = await waitFor();
      await openLink(path, screen.malformed);
      const shown = container.textContent;
      expect(shown).toMatch(/isn't valid|is incomplete/);
      await call.answer(success);
      expect(container.textContent).toBe(shown);
      expect(left).toEqual([]);
    });
  });

  it("S-357-7 opening another link cancels a waiting finish and GitHub start", async () => {
    // Their late answers would also set or clear the new link's sign-in cookie.
    const finish = await finishingA();
    expect(finish.signal?.aborted).toBe(false);
    await openLink(path, screen.hashB);
    expect(finish.signal?.aborted).toBe(true);
    await screen.showB();
    await clickId(TEST_IDS.enrollGitHubButton);
    const start = take("/enroll/github/start", b);
    expect(start.signal?.aborted).toBe(false);
    await openLink(path, screen.malformed);
    expect(start.signal?.aborted).toBe(true);
  });

  it("S-357-8 a GitHub start answered after leaving the page opens and stores nothing", async () => {
    const start = await startingA();
    storage.removeItem("mc.enrollInviteToken");
    await settle(() => {
      miniWindow.history.pushState({}, "", "/sign-in");
      miniWindow.history.go(0);
    });
    await start.answer(AUTHORIZE);
    expect(left).toEqual([]);
    expect(loadStoredInviteToken(storage)).toBeNull();
  });

  it("S-357-8 a finish answered after leaving the page asks and marks nothing", async () => {
    const finish = await finishingA();
    await settle(() => {
      miniWindow.history.pushState({}, "", "/sign-in");
      miniWindow.history.go(0);
    });
    await finish.answer(LINKED);
    expect(calls.filter((c) => c.path === "/enroll/redeem")).toEqual([]);
    expect(loadGitHubDone(storage)).toBe(false);
    expect(loadStoredInviteToken(storage)).toBe(a);
  });

  it("S-357-9 a key registered while the same link was opened again still shows as done", async () => {
    const register = await registeringA();
    await openLink(path, screen.name === "Enroll" ? `#token=${a}` : `#code=${a}`);
    const inspect = take("/enroll/inspect", a);
    await register.answer(REGISTERED);
    expect(byTestId(container, TEST_IDS.enrollSuccess)).not.toBeNull();
    expect(loadStoredInviteToken(storage)).toBeNull();
    // What the reopened link asked must not undo it.
    await inspect.refuse(401, ENROLL_LINK_UNAVAILABLE_MESSAGE);
    expect(byTestId(container, TEST_IDS.enrollSuccess)).not.toBeNull();
  });
});

describe("S-357 the answers of the link on screen", () => {
  it("S-357-7 still count when StrictMode runs the page's effects twice", async () => {
    const { a } = SCREENS[0]!;
    storeInviteToken(a, storage);
    await load("/enroll/github/callback", "?code=oauth&state=oauth", "", false, true);
    await take("/enroll/github/finish", a).answer(LINKED);
    await take("/enroll/redeem", a).answer(REDEEM);
    expect(byTestId(container, TEST_IDS.enrollCreateKeyButton)).not.toBeNull();
  });
});

describe("S-357 late answers on Create organization only", () => {
  const [, setup] = SCREENS as [ScreenCase, ScreenCase];
  const { a, b, path, hashB } = setup;
  const INSPECTED_A = { kind: "create_organization", org: "org-a" };

  it.each([
    ["accepted", (c: Call) => c.answer(INSPECTED_A)],
    ["refused", (c: Call) => c.refuse(401, ENROLL_LINK_UNAVAILABLE_MESSAGE)],
    ["failed", (c: Call) => c.refuse(500, "internal error")],
  ])("S-357-7 an earlier code %s late neither shows nor replaces the new one", async (_n, reply) => {
    await load(path, "", `#code=${a}`);
    const inspect = take("/enroll/inspect", a);
    await openLink(path, hashB);
    await setup.showB();
    await reply(inspect);
    expect(container.textContent).toContain("org-b");
    expect(container.textContent).not.toContain("org-a");
    expect(byTestId(container, TEST_IDS.createOrgError)).toBeNull();
    expect(loadStoredInviteToken(storage)).toBe(b);
  });

  it("S-357-7 going back to the GitHub step for an earlier code is dropped too", async () => {
    storeInviteToken(a, storage);
    await load("/enroll/github/callback", "?code=oauth&state=oauth");
    await take("/enroll/github/finish", a).refuse(401, ENROLL_SIGNIN_FAILED_MESSAGE);
    const inspect = take("/enroll/inspect", a);
    await openLink(path, hashB);
    await setup.showB();
    await inspect.answer(INSPECTED_A);
    expect(container.textContent).toContain("org-b");
    expect(byTestId(container, TEST_IDS.createOrgError)).toBeNull();
  });

  /** Setup finished with code A and "Continue to setup" is signing in. */
  async function signingIn(start: () => Promise<void>): Promise<Call> {
    await start();
    await take("/enroll/inspect", a).answer(INSPECTED_A);
    // The GitHub step is done; reopening the page goes to the key step.
    storage.setItem("mc.enrollGitHubDone", "1");
    const at = miniWindow.location as unknown as { pathname: string };
    await act(async () => root!.unmount());
    await load(at.pathname, "", "", at.pathname === "/");
    if (at.pathname === "/") {
      await take("/session").refuse(401, "authentication required");
      await take("/setup").answer({ setup_required: true });
    }
    await take("/enroll/redeem", a).answer(REDEEM);
    await clickId(TEST_IDS.enrollCreateKeyButton);
    await take("/enroll/register", a).answer(REGISTERED);
    await clickId(TEST_IDS.enrollSignInLink);
    await take("/auth/sign-in/begin").answer({ options: {} });
    return take("/auth/sign-in/finish");
  }

  const onCreatePage = () => load(path, "", `#code=${a}`);

  it.each([
    ["another code on the same page", path, hashB],
    ["an invite", "/enroll", "#token=" + "A".repeat(43)],
  ])("S-357-10 signing in does not leave %s for Setup", async (_n, to, hash) => {
    const signIn = await signingIn(onCreatePage);
    await openLink(to, hash);
    await signIn.answer(SESSION);
    expect(miniWindow.location).toMatchObject({ pathname: to });
  });

  it("S-357-10 a failed sign-in shows nothing on another code", async () => {
    const signIn = await signingIn(onCreatePage);
    await openLink(path, hashB);
    await setup.showB();
    await signIn.refuse(500, "internal error");
    expect(container.textContent).toContain("org-b");
    expect(byTestId(container, TEST_IDS.createOrgError)).toBeNull();
  });

  it.each([
    ["the setup page", onCreatePage],
    [
      "the home page, which signing in replaces",
      async () => {
        await load("/", "", `#code=${a}`, true);
        await take("/session").refuse(401, "authentication required");
        await take("/setup").answer({ setup_required: true });
      },
    ],
  ])("S-357-10 signing in from %s still lands on Setup", async (_n, start) => {
    const signIn = await signingIn(start);
    await signIn.answer(SESSION);
    expect(miniWindow.location).toMatchObject({ pathname: "/setup" });
  });
});
