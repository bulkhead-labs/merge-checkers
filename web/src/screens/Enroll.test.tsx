import { byTestId, click, miniDocument, type MiniElement } from "../testing/miniDom";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  ProblemError,
  type ApiClient,
  type EnrollRedeemResponse,
  type EnrollRegisterResponse,
} from "../api/client";
import { storeInviteToken, type StorageLike } from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { TEST_IDS } from "../testids";
import {
  EnrollPage,
  EnrollScreen,
  enrollFailureMessage,
  enrollFragmentPlan,
  shouldInspectJoinOrg,
  type EnrollView,
} from "./Enroll";

const PERSON = { person_id: "per_" + "a".repeat(32), github_login: "alice" };

const REDEEM: EnrollRedeemResponse = {
  person: PERSON,
  expires_at: "2026-12-21T12:10:00Z",
  challenge_id: "chl_" + "a".repeat(32),
  options: {
    challenge: "A".repeat(43),
    rp_id: "gate.example.com",
    rp_name: "Merge Checkers",
    user_id: "AQID",
    user_name: "alice",
    user_display_name: "alice",
    timeout_ms: 60000,
    attestation: "none",
    resident_key: "required",
    user_verification: "required",
    exclude_credential_ids: [],
  },
};

function registered(overrides: { usable_after?: string; enrolled_at?: string; login?: string } = {}): EnrollRegisterResponse {
  return {
    person: {
      person_id: PERSON.person_id,
      github_login: overrides.login ?? "alice",
      github_id: 42,
      roles: ["admin"],
    },
    credential: {
      credential_id: "ZVoJ9f0_ykKAzlHb2WA5piQs3OXP-NgTbTT6Z8U7WLg",
      person: PERSON,
      algorithm: "ES256",
      aaguid: "01020304050607080102030405060708",
      backup_eligible: false,
      sign_count: 0,
      enrolled_at: overrides.enrolled_at ?? "2026-12-20T12:00:00Z",
      usable_after: overrides.usable_after ?? "2026-12-20T12:00:00Z",
      status: "active",
      revoked_at: null,
    },
  };
}

function render(view: EnrollView): string {
  return renderToStaticMarkup(<EnrollScreen view={view} />);
}

describe("N5 enrollment hash changes and Join ORG", () => {
  const TOKEN = "A".repeat(43);
  const SETUP_CODE = "ABCD-EFGH-JKMN-PQRS-TVWX";

  it("strips and handles every later fragment on /enroll", () => {
    expect(enrollFragmentPlan(`#token=${TOKEN}`)).toEqual({ kind: "token", token: TOKEN });
    expect(enrollFragmentPlan("#token=short")).toEqual({ kind: "invalid" });
    expect(enrollFragmentPlan(`#code=${SETUP_CODE}`)).toEqual({ kind: "invalid" });
    expect(enrollFragmentPlan("#code=short")).toEqual({ kind: "invalid" });
    expect(enrollFragmentPlan("#other=1")).toEqual({ kind: "none" });
    expect(enrollFragmentPlan("")).toEqual({ kind: "none" });
  });

  it("inspects ordinary invites for Join ORG but not setup codes", () => {
    expect(shouldInspectJoinOrg(TOKEN)).toBe(true);
    expect(shouldInspectJoinOrg(null)).toBe(false);
    expect(shouldInspectJoinOrg(SETUP_CODE)).toBe(false);
  });
});

describe("S-59-1 enrollment screens", () => {
  it("shows an invalid invite without any token", () => {
    const html = render({ kind: "invalid" });
    expect(html).toContain(TEST_IDS.enrollInvalid);
    expect(html).toContain("Ask an admin for a new link");
    expect(html).toContain(
      "This link has expired, was already used or isn&#x27;t valid. Ask an admin for a new link.",
    );
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("keeps non-401 server messages such as other 403 refusals", () => {
    expect(
      enrollFailureMessage({
        status: 403,
        message: "This GitHub account is already linked to someone else.",
      }),
    ).toBe("This GitHub account is already linked to someone else.");
    expect(
      enrollFailureMessage({
        status: 403,
        message: "This isn't the GitHub account the invite was made for. Switch accounts and try again.",
      }),
    ).toBe("This isn't the GitHub account the invite was made for. Switch accounts and try again.");
    expect(enrollFailureMessage({ status: 401, message: "expired" })).toBe(
      "This link has expired, was already used or isn't valid. Ask an admin for a new link.",
    );
    expect(
      enrollFailureMessage({
        status: 401,
        message: "GitHub sign-in didn't finish. Open the invite link again. If it still fails, ask for a new one.",
      }),
    ).toBe("GitHub sign-in didn't finish. Open the invite link again. If it still fails, ask for a new one.");
  });

  it("uses the shared invite failure, sign-in failure and wrong-account texts", () => {
    const wrong = render({
      kind: "github",
      error: "This isn't the GitHub account the invite was made for. Switch accounts and try again.",
    });
    expect(wrong).toContain(
      "This isn&#x27;t the GitHub account the invite was made for. Switch accounts and try again.",
    );
    const failed = render({
      kind: "github",
      error: "GitHub sign-in didn't finish. Open the invite link again. If it still fails, ask for a new one.",
    });
    expect(failed).toContain("GitHub sign-in didn&#x27;t finish. Open the invite link again.");
  });

  it("renders GitHub linking step, busy state and escaped errors", () => {
    const html = render({
      kind: "github",
      error: '<script>alert("gh")</script>',
      busy: false,
    });
    expect(html).toContain(TEST_IDS.enrollGitHubButton);
    expect(html).toContain("Continue with GitHub");
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;");

    const busy = render({ kind: "github", busy: true });
    expect(busy).toContain("disabled");
    expect(busy).toContain("Opening GitHub");

    const callback = render({ kind: "callback-loading" });
    expect(callback).toContain("Linking your GitHub account");
  });

  it("renders create-key step and retry states", () => {
    const ready = render({
      kind: "key",
      person: PERSON,
      redeem: REDEEM,
      redeemLoading: false,
      redeemError: null,
      error: null,
      busy: false,
    });
    expect(ready).toContain(TEST_IDS.enrollCreateKeyButton);
    expect(ready).toContain("Create key");
    expect(ready).toContain("alice");

    const busy = render({
      kind: "key",
      person: PERSON,
      redeem: REDEEM,
      redeemLoading: false,
      redeemError: null,
      error: null,
      busy: true,
    });
    expect(busy).toContain("disabled");
    expect(busy).toContain("Waiting for your authenticator");

    const pending = render({
      kind: "key",
      person: PERSON,
      redeem: null,
      redeemLoading: true,
      redeemError: null,
      error: null,
      busy: false,
    });
    expect(pending).toContain("Preparing key registration");
    expect(pending).not.toContain(TEST_IDS.enrollCreateKeyButton);

    const failed = renderToStaticMarkup(
      <EnrollScreen
        view={{
          kind: "key",
          person: { person_id: PERSON.person_id, github_login: '<img src=x onerror=alert(1)>' },
          redeem: null,
          redeemLoading: false,
          redeemError: "invite expired",
          error: null,
          busy: false,
        }}
        onRetryRedeem={() => undefined}
      />,
    );
    expect(failed).toContain("invite expired");
    expect(failed).toContain("Try again");
    expect(failed).not.toContain("<img src=x");
  });

  it("shows enrollment success details, delay note and sign-in link", () => {
    const immediate = render({ kind: "success", result: registered() });
    expect(immediate).toContain(TEST_IDS.enrollSuccess);
    expect(immediate).toContain("ZVoJ9f0_ykKAzlHb2WA5piQs3OXP-NgTbTT6Z8U7WLg");
    expect(immediate).toContain("01020304050607080102030405060708");
    expect(immediate).toContain("usable immediately");
    expect(immediate).not.toContain("first key");
    expect(immediate).toContain(TEST_IDS.enrollSignInLink);
    expect(immediate).toContain('href="/sign-in"');

    const delayed = render({
      kind: "success",
      result: registered({
        enrolled_at: "2026-12-20T12:00:00Z",
        usable_after: "2026-12-21T12:00:00Z",
      }),
    });
    expect(delayed).toContain("enrollment delay");
    expect(delayed).toContain("2026-12-21T12:00:00Z");

    const hostile = render({
      kind: "success",
      result: registered({ login: '<script>alert("user")</script>' }),
    });
    expect(hostile).not.toContain("<script>");
    expect(hostile).toContain("&lt;script&gt;");
  });
});

describe("S-357 enrollment when the browser lost the invite", () => {
  const TOKEN = "A".repeat(43);
  const LOST =
    "GitHub sign-in came back, but this browser no longer has your setup code or invite. That doesn't mean it has expired. Open the same link again to continue. If this keeps happening, let this site keep cookies and site data, or try another browser.";
  const NO_INVITE =
    "There's no invite open in this tab. Open your invite link again. If that link was refused, ask an admin for a new one.";
  const REFUSED =
    "This link has expired, was already used or isn't valid. Ask an admin for a new link.";

  function memoryStorage(token?: string): StorageLike {
    const values = new Map<string, string>();
    const storage: StorageLike = {
      getItem: (key) => values.get(key) ?? null,
      setItem: (key, value) => void values.set(key, value),
      removeItem: (key) => void values.delete(key),
    };
    if (token) {
      storeInviteToken(token, storage);
    }
    return storage;
  }

  /** Mounts the page, runs `check`, and returns the address-bar replacements. */
  async function withPage(
    props: {
      route: "enroll" | "enroll-callback";
      storage: StorageLike | null;
      hash?: string;
      search?: string;
      post?: (path: string) => Promise<unknown>;
      navigateExternal?: (url: string) => void;
    },
    check: (container: MiniElement, settle: () => Promise<void>) => Promise<void> | void,
  ): Promise<string[]> {
    const replaced: string[] = [];
    const container = miniDocument.createElement("div");
    miniDocument.body.appendChild(container);
    const root = createRoot(container as unknown as Element);
    const settle = async () => {
      for (let i = 0; i < 6; i++) {
        await new Promise<void>((done) => setImmediate(done));
      }
    };
    const post = props.post ?? (() => Promise.reject(new Error("no request expected")));
    try {
      await act(async () => {
        root.render(
          <EnrollPage
            client={{ post } as unknown as ApiClient}
            webauthn={{} as WebAuthnClient}
            route={props.route}
            storage={props.storage}
            hash={props.hash ?? ""}
            search={props.search ?? ""}
            replaceUrl={(path) => replaced.push(path)}
            navigateExternal={props.navigateExternal}
          />,
        );
        await settle();
      });
      await check(container, settle);
    } finally {
      await act(async () => root.unmount());
      miniDocument.body.removeChild(container);
    }
    return replaced;
  }

  it("S-357-1 says the invite was lost, asks the server nothing and cleans the address", async () => {
    const calls: string[] = [];
    const replaced = await withPage(
      {
        route: "enroll-callback",
        storage: memoryStorage(),
        search: "?code=oauth-code&state=oauth-state",
        post: (path) => {
          calls.push(path);
          return Promise.reject(new Error("unexpected"));
        },
      },
      (container) => {
        expect(byTestId(container, TEST_IDS.enrollInvalid)?.textContent).toBe(LOST);
      },
    );
    expect(replaced).toEqual(["/enroll"]);
    expect(calls).toEqual([]);
  });

  it("S-357-4 keeps the refusal text and cleans the address when the server refuses", async () => {
    const storage = memoryStorage(TOKEN);
    const replaced = await withPage(
      {
        route: "enroll-callback",
        storage,
        search: "?code=oauth-code&state=oauth-state",
        post: () =>
          Promise.reject(
            new ProblemError(401, {
              type: "about:blank",
              title: "Unauthorized",
              status: 401,
              code: "unauthenticated",
              detail: REFUSED,
            }),
          ),
      },
      (container) => {
        expect(byTestId(container, TEST_IDS.enrollInvalid)?.textContent).toBe(REFUSED);
      },
    );
    expect(replaced).toEqual(["/enroll"]);

    // The reload lands on /enroll with nothing stored.
    await withPage({ route: "enroll", storage }, (container) => {
      expect(byTestId(container, TEST_IDS.enrollInvalid)?.textContent).toBe(NO_INVITE);
    });
  });

  it("S-357-6 tells no invite in this tab apart from a malformed link", async () => {
    await withPage({ route: "enroll", storage: memoryStorage() }, (container) => {
      expect(byTestId(container, TEST_IDS.enrollInvalid)?.textContent).toBe(NO_INVITE);
    });
    for (const hash of ["#token=short", "#code=short"]) {
      await withPage({ route: "enroll", storage: memoryStorage(), hash }, (container) => {
        expect(byTestId(container, TEST_IDS.enrollInvalid)?.textContent, hash).toBe(REFUSED);
      });
    }
  });

  it("S-357-3 says storage is blocked instead of leaving for GitHub", async () => {
    const left: string[] = [];
    await withPage(
      {
        route: "enroll",
        storage: { getItem: () => null, setItem: () => undefined, removeItem: () => undefined },
        hash: `#token=${TOKEN}`,
        post: (path) =>
          path === "/enroll/github/start"
            ? Promise.resolve({ authorize_url: "https://github.example/oauth?state=abc" })
            : Promise.reject(new Error("no inspect answer")),
        navigateExternal: (url) => left.push(url),
      },
      async (container, settle) => {
        await act(async () => {
          click(byTestId(container, TEST_IDS.enrollGitHubButton));
          await settle();
        });
        expect(container.textContent).toContain(
          "This browser isn't letting this site save data, so GitHub sign-in can't finish.",
        );
        expect(container.textContent).not.toContain(TOKEN);
      },
    );
    expect(left).toEqual([]);
  });
});
