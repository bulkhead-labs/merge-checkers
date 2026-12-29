import { test, expect } from "playwright/test";

type SameOriginResult = { status: number; text: string; json: unknown };

async function postSameOrigin(
  page: import("playwright").Page,
  path: string,
  body: unknown,
): Promise<SameOriginResult> {
  return page.evaluate(
    async ({ path, body }) => {
      const resp = await fetch(path, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await resp.text();
      let json: unknown = null;
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
      return { status: resp.status, text, json };
    },
    { path, body },
  );
}

// S-54-4: the browser drives the passkey-free part of the public enrollment
// contract end to end: invite token in the fragment, refusal paths, GitHub App
// OAuth through ghfake with the sealed __Host-mc_oauth cookie, wrong state and
// the GitHub link finish. The virtual-authenticator registration half lives in
// s54_enroll_register.spec.ts so non-Chromium browsers can run this file.
test("S-54-4 Browser bootstrap enrollment contract through ghfake OAuth", async ({ page }) => {
  const appURL = process.env.MC_APP_URL;
  const inviteEndpoint = process.env.MC_E2E_INVITE_URL;
  expect(appURL).toBeTruthy();
  expect(inviteEndpoint).toBeTruthy();
  const parsedApp = new URL(appURL!);
  const origin = `http://localhost:${parsedApp.port}`;

  const inviteResp = await fetch(inviteEndpoint!);
  expect(inviteResp.status).toBe(200);
  const inviteData = (await inviteResp.json()) as { invite_url: string };
  const inviteURL = new URL(inviteData.invite_url);
  expect(inviteURL.origin).toBe(origin);
  expect(inviteURL.pathname).toBe("/create-organization");
  expect(inviteURL.search).toBe("");
  expect(inviteURL.hash.startsWith("#code=")).toBe(true);
  const inviteCode = inviteURL.hash.slice("#code=".length);
  expect(inviteCode).toMatch(/^[0-9A-Z]{4}(?:-[0-9A-Z]{4}){4}$/);
  const inviteToken = inviteCode.replace(/-/g, "");
  expect(inviteToken).toMatch(/^[0-9A-Z]{20}$/);

  // Load the app origin (the SPA is the placeholder until #59) so same-origin
  // fetch carries cookies and WebAuthn sees the localhost origin/RP ID.
  const load = await page.goto(origin + "/enroll", { waitUntil: "domcontentloaded" });
  expect(load).not.toBeNull();
  expect(load?.status()).toBeLessThan(600);

  // Refusal path: a malformed body is 400 invalid_parameter, and an unknown
  // valid-format invite token is 401 unauthenticated with Cache-Control
  // no-store and no state change.
  const malformed = await page.evaluate(async () => {
    const resp = await fetch("/v1/enroll/redeem", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ invite_token: "short" }),
    });
    return { status: resp.status, cache: resp.headers.get("cache-control"), body: await resp.text() };
  });
  expect(malformed.status).toBe(400);
  expect(malformed.cache).toBe("no-store");
  expect(malformed.body).toContain("invalid_parameter");
  const unknownToken = "A".repeat(43);
  const unknown = await postSameOrigin(page, "/v1/enroll/redeem", { invite_token: unknownToken });
  expect(unknown.status).toBe(401);
  expect(unknown.text).toContain("unauthenticated");

  // beginEnrollGitHubLink: authorize URL with state and PKCE S256, no scopes,
  // and a sealed __Host-mc_oauth cookie (HttpOnly, so not visible to JS).
  const begin = await postSameOrigin(page, "/v1/enroll/github/start", { invite_token: inviteToken });
  expect(begin.status).toBe(200);
  const beginJSON = begin.json as { authorize_url: string };
  const authorize = new URL(beginJSON.authorize_url);
  expect(authorize.searchParams.get("scope")).toBeNull();
  expect(authorize.searchParams.get("prompt")).toBe("select_account");
  expect(authorize.searchParams.get("code_challenge_method")).toBe("S256");
  expect(authorize.searchParams.get("state")).toBeTruthy();
  expect(authorize.searchParams.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(authorize.searchParams.get("redirect_uri")).toBe(origin + "/enroll/github/callback");
  const cookies = await page.context().cookies();
  const oauthCookie = cookies.find((c) => c.name === "__Host-mc_oauth");
  expect(oauthCookie).toBeTruthy();
  expect(oauthCookie?.httpOnly).toBe(true);
  expect(oauthCookie?.secure).toBe(true);
  expect(oauthCookie?.sameSite).toBe("Lax");
  expect(oauthCookie?.domain).toBe("localhost");
  expect(oauthCookie?.value).not.toContain(inviteToken);

  // Handle ghfake's no-JS persona picker as alice, then load the redirect
  // callback in the browser on the app origin (intercepting the SPA route so
  // the page stays on localhost with code and state in the URL).
  const authorizePage = await fetch(beginJSON.authorize_url);
  expect(authorizePage.status).toBe(200);
  const pickerHTML = await authorizePage.text();
  const pendingMatch = pickerHTML.match(/name="pending_id" value="([^"]+)"/);
  expect(pendingMatch).not.toBeNull();
  const ghOrigin = new URL(beginJSON.authorize_url).origin;
  const pickerForm = new URLSearchParams({
    pending_id: pendingMatch![1] ?? "",
    login: "alice",
  });
  const ghRedirect = await fetch(ghOrigin + "/login/oauth/authorize", {
    method: "POST",
    redirect: "manual",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: pickerForm.toString(),
  });
  expect(ghRedirect.status).toBe(302);
  const callbackURL = ghRedirect.headers.get("location");
  expect(callbackURL).toBeTruthy();
  const callback = new URL(callbackURL!);
  expect(callback.origin).toBe(origin);
  expect(callback.pathname).toBe("/enroll/github/callback");
  const code = callback.searchParams.get("code");
  const state = callback.searchParams.get("state");
  expect(code).toBeTruthy();
  expect(state).toBeTruthy();

  await page.route(origin + "/enroll/github/callback**", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "text/html; charset=utf-8",
      body: "<!doctype html><html><body><main>callback</main></body></html>",
    });
  });
  await page.goto(callbackURL!, { waitUntil: "domcontentloaded" });

  // A wrong state is refused with 401 and appends nothing.
  const wrongState = await postSameOrigin(page, "/v1/enroll/github/finish", {
    invite_token: inviteToken,
    code,
    state: "wrong-state",
  });
  expect(wrongState.status).toBe(401);

  const finish = await postSameOrigin(page, "/v1/enroll/github/finish", {
    invite_token: inviteToken,
    code,
    state,
  });
  expect(finish.status).toBe(200);
  const finishJSON = finish.json as {
    person: { person_id: string; github_login: string; github_id: number; roles: string[] };
  };
  expect(finishJSON.person.github_login).toBe("alice");
  expect(finishJSON.person.github_id).toBeGreaterThan(0);
  expect(finishJSON.person.roles).toEqual(["admin"]);
});
