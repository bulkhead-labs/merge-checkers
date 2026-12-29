import { byTestId, click, findAll, miniDocument } from "../testing/miniDom";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ApiClient } from "../api/client";
import {
  forgetInviteToken,
  loadGitHubDone,
  loadSetupStatus,
  loadStoredInviteToken,
  storeGitHubDone,
  storeInviteToken,
  type StorageLike,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { TEST_IDS } from "../testids";
import {
  CREATE_ORG_COPY,
  CreateOrganizationPage,
  clearsStaleSetupCode,
  createOrgBootPlan,
  invalidSetupStage,
} from "./CreateOrganization";

const TOKEN = "A".repeat(43);
const CODE = "ABCD-EFGH-JKMN-PQRS-TVWX";

describe("S-259 create organization boot and claimed gate states", () => {
  it("shows This gate is already set up for a claimed gate, including with a code in the link", () => {
    const html = renderToStaticMarkup(
      <CreateOrganizationPage
        client={{} as ApiClient}
        webauthn={{} as WebAuthnClient}
        storage={null}
        hash={`#code=${CODE}`}
        gateClaimed={true}
      />,
    );
    expect(html).toContain(TEST_IDS.createOrg);
    expect(html).toContain(CREATE_ORG_COPY.alreadySetUp);
    expect(html).toContain(`data-testid="${TEST_IDS.createOrgSignInButton}"`);
    expect(html).not.toContain(TEST_IDS.createOrgCodeInput);
    expect(html).not.toContain(CREATE_ORG_COPY.invalidCode);
  });

  it("maps an invalid used code on a claimed gate to the already-set-up stage", () => {
    expect(invalidSetupStage(true, CREATE_ORG_COPY.invalidCode)).toEqual({ kind: "claimed" });
    expect(invalidSetupStage(false, CREATE_ORG_COPY.invalidCode)).toEqual({
      kind: "code",
      error: CREATE_ORG_COPY.invalidCode,
      busy: false,
    });
  });

  it("never inspects or clears an ordinary stored invite on /create-organization", () => {
    expect(createOrgBootPlan(TOKEN, false, false)).toEqual({ kind: "code" });
    expect(createOrgBootPlan(TOKEN, false, true)).toEqual({ kind: "code" });
    expect(createOrgBootPlan(TOKEN, true, false)).toEqual({ kind: "claimed" });
    expect(clearsStaleSetupCode(TOKEN, false)).toBe(false);
    expect(clearsStaleSetupCode(TOKEN, true)).toBe(false);

    expect(createOrgBootPlan(CODE.replace(/-/g, ""), false, false)).toEqual({
      kind: "inspect",
      token: CODE.replace(/-/g, ""),
    });
    expect(createOrgBootPlan(CODE.replace(/-/g, ""), false, true)).toEqual({
      kind: "redeem",
      token: CODE.replace(/-/g, ""),
    });
    expect(clearsStaleSetupCode(CODE, true)).toBe(true);
  });
});

function memoryStorage(): StorageLike {
  const values = new Map<string, string>();
  return {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => void values.set(key, value),
    removeItem: (key) => void values.delete(key),
  };
}

describe("S-259 setup status and stored invites", () => {
  it("reads only a real boolean; a failed or odd answer is unknown, never false", async () => {
    const answers = (get: () => Promise<unknown>) =>
      loadSetupStatus({ get } as unknown as ApiClient);
    await expect(answers(async () => ({ setup_required: false }))).resolves.toBe(false);
    await expect(answers(async () => ({ setup_required: true }))).resolves.toBe(true);
    await expect(
      answers(async () => {
        throw new Error("500");
      }),
    ).resolves.toBeNull();
    for (const body of [null, undefined, {}, { setup_required: null }, { setup_required: "false" }]) {
      await expect(answers(async () => body), JSON.stringify(body)).resolves.toBeNull();
    }
  });

  it("forgets only the invite that was refused or used", () => {
    const code = CODE.replace(/-/g, "");
    const storage = memoryStorage();
    storeInviteToken(TOKEN, storage);
    storeGitHubDone(storage);
    forgetInviteToken(code, storage);
    forgetInviteToken(null, storage);
    expect(loadStoredInviteToken(storage)).toBe(TOKEN);
    expect(loadGitHubDone(storage)).toBe(true);

    forgetInviteToken(TOKEN, storage);
    expect(loadStoredInviteToken(storage)).toBeNull();
    expect(loadGitHubDone(storage)).toBe(false);
  });
});

describe("S-304-1 create organization callback-loading stage", () => {
  it("keeps the screen id off the loading stage and shows create-org-loading", async () => {
    const storage = memoryStorage();
    storeInviteToken(CODE.replace(/-/g, ""), storage);
    const client = {
      post: () => new Promise<never>(() => undefined),
    } as unknown as ApiClient;
    const container = miniDocument.createElement("div");
    miniDocument.body.appendChild(container);
    const root = createRoot(container as unknown as Element);
    try {
      await act(async () => {
        root.render(
          <CreateOrganizationPage
            client={client}
            webauthn={{} as WebAuthnClient}
            storage={storage}
            hash=""
            search="?code=abc&state=xyz"
            pathname="/create-organization/callback"
            gateClaimed={false}
            callbackMode={true}
          />,
        );
        for (let i = 0; i < 4; i++) {
          await new Promise<void>((done) => setImmediate(done));
        }
      });
      expect(
        findAll(container, (el) => el.getAttribute("data-testid") === TEST_IDS.createOrgLoading),
      ).toHaveLength(1);
      expect(
        findAll(container, (el) => el.getAttribute("data-testid") === TEST_IDS.createOrg),
      ).toEqual([]);
      expect(container.textContent).toContain("Linking your GitHub account…");
    } finally {
      await act(async () => root.unmount());
      miniDocument.body.removeChild(container);
    }
  });
});

describe("S-357 create organization when the browser cannot finish the redirect", () => {
  const ORIGIN = "https://gate.example"; // the mini DOM's window.location.origin

  /** Opens a setup link, clicks Continue with GitHub and returns the error shown. */
  async function continueWithGitHub(
    storage: StorageLike,
    authorizeUrl: string,
  ): Promise<{ error: string; left: string[] }> {
    const left: string[] = [];
    const client = {
      post: async (path: string) =>
        path === "/enroll/inspect"
          ? { kind: "create_organization", org: "acme", expires_at: "2099-01-01T00:00:00Z" }
          : { authorize_url: authorizeUrl },
    } as unknown as ApiClient;
    const container = miniDocument.createElement("div");
    miniDocument.body.appendChild(container);
    const root = createRoot(container as unknown as Element);
    const settle = async () => {
      for (let i = 0; i < 6; i++) {
        await new Promise<void>((done) => setImmediate(done));
      }
    };
    try {
      await act(async () => {
        root.render(
          <CreateOrganizationPage
            client={client}
            webauthn={{} as WebAuthnClient}
            storage={storage}
            hash={`#code=${CODE}`}
            search=""
            pathname="/create-organization"
            replaceUrl={() => undefined}
            navigateExternal={(url) => left.push(url)}
          />,
        );
        await settle();
      });
      await act(async () => {
        click(byTestId(container, TEST_IDS.enrollGitHubButton));
        await settle();
      });
      return {
        error: byTestId(container, TEST_IDS.createOrgError)?.textContent ?? "",
        left,
      };
    } finally {
      await act(async () => root.unmount());
      miniDocument.body.removeChild(container);
    }
  }

  it("S-357-3 says storage is blocked, not that GitHub didn't answer", async () => {
    const dropping: StorageLike = {
      getItem: () => null,
      setItem: () => undefined,
      removeItem: () => undefined,
    };
    const { error, left } = await continueWithGitHub(
      dropping,
      "https://github.example/oauth?state=abc",
    );
    expect(error).toBe(
      "This browser isn't letting this site save data, so GitHub sign-in can't finish. Allow cookies and site data for this site, then open your link again.",
    );
    expect(left).toEqual([]);
  });

  it("S-357-2 names both origins, not that GitHub didn't answer", async () => {
    const callback = encodeURIComponent("https://other.example/enroll/github/callback");
    const { error, left } = await continueWithGitHub(
      memoryStorage(),
      `https://github.example/oauth?state=abc&redirect_uri=${callback}`,
    );
    expect(error).toBe(
      `This page is open at ${ORIGIN}, but this gate signs in at https://other.example. Open your link again with https://other.example at the start.`,
    );
    expect(left).toEqual([]);
  });
});
