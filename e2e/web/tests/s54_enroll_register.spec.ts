import { test, expect } from "playwright/test";

import {
  CdpWebAuthn,
  PINNED_AUTHENTICATOR_OPTIONS,
  createCredential,
} from "./support/webauthn";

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

// S-54-4b: the passkey half of the S-54-4 enrollment contract. It completes
// the GitHub link in its own context to obtain the sealed enrollment proof
// cookie, redeems the invite and registers the first key through Chrome's
// virtual authenticator, then checks the replay and reuse refusals. Chromium
// and Brave run this after s54_enroll.spec.ts on the same stack; Firefox and
// WebKit have no CDP virtual authenticator and leave this file out.
test("S-54-4b Browser enrollment registration through the virtual authenticator", async ({
  page,
}) => {
  const appURL = process.env.MC_APP_URL;
  const inviteEndpoint = process.env.MC_E2E_INVITE_URL;
  expect(appURL).toBeTruthy();
  expect(inviteEndpoint).toBeTruthy();
  const parsedApp = new URL(appURL!);
  const origin = `http://localhost:${parsedApp.port}`;
  const rpId = "localhost";

  const inviteResp = await fetch(inviteEndpoint!);
  expect(inviteResp.status).toBe(200);
  const inviteData = (await inviteResp.json()) as { invite_url: string };
  const inviteURL = new URL(inviteData.invite_url);
  expect(inviteURL.origin).toBe(origin);
  expect(inviteURL.pathname).toBe("/create-organization");
  expect(inviteURL.hash.startsWith("#code=")).toBe(true);
  const inviteCode = inviteURL.hash.slice("#code=".length);
  const inviteToken = inviteCode.replace(/-/g, "");
  expect(inviteToken).toMatch(/^[0-9A-Z]{20}$/);

  await page.goto(origin + "/enroll", { waitUntil: "domcontentloaded" });

  // Complete the GitHub App OAuth link in this browser context so redeem has
  // the sealed __Host-mc_enroll proof cookie (the invite may already be linked
  // to alice by s54_enroll.spec.ts on the same stack).
  const begin = await postSameOrigin(page, "/v1/enroll/github/start", { invite_token: inviteToken });
  expect(begin.status).toBe(200);
  const beginJSON = begin.json as { authorize_url: string };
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
  const callback = new URL(ghRedirect.headers.get("location")!);
  expect(callback.origin).toBe(origin);
  expect(callback.pathname).toBe("/enroll/github/callback");
  const code = callback.searchParams.get("code");
  const state = callback.searchParams.get("state");
  expect(code).toBeTruthy();
  expect(state).toBeTruthy();
  const finish = await postSameOrigin(page, "/v1/enroll/github/finish", {
    invite_token: inviteToken,
    code,
    state,
  });
  expect(finish.status).toBe(200);

  // Redeem the invite and create the first key through the virtual
  // authenticator.
  const redeem = await postSameOrigin(page, "/v1/enroll/redeem", { invite_token: inviteToken });
  expect(redeem.status).toBe(200);
  const redeemJSON = redeem.json as {
    challenge_id: string;
    expires_at: string;
    options: {
      challenge: string;
      rp_id: string;
      rp_name: string;
      user_id: string;
      user_name: string;
      user_display_name: string;
      timeout_ms: number;
      attestation: string;
      resident_key: string;
      user_verification: string;
      exclude_credential_ids: string[];
    };
  };
  expect(redeemJSON.options.rp_id).toBe(rpId);
  expect(redeemJSON.options.attestation).toBe("none");
  expect(redeemJSON.options.resident_key).toBe("required");
  expect(redeemJSON.options.user_verification).toBe("required");
  expect(redeemJSON.options.exclude_credential_ids).toEqual([]);

  const cdp = await CdpWebAuthn.enable(page);
  try {
    const auth = await cdp.addAuthenticator(PINNED_AUTHENTICATOR_OPTIONS);
    const created = await createCredential(page, {
      rpId: redeemJSON.options.rp_id,
      rpName: redeemJSON.options.rp_name,
      userId: redeemJSON.options.user_id,
      userName: redeemJSON.options.user_name,
      userDisplayName: redeemJSON.options.user_display_name,
      challenge: redeemJSON.options.challenge,
      residentKey: "required",
      userVerification: "required",
      attestation: "none",
      alg: -7,
    });
    expect(created.ok, `${created.errorName} ${created.errorMessage}`).toBe(true);
    const cred = created.credential!;
    const register = await postSameOrigin(page, "/v1/enroll/register", {
      invite_token: inviteToken,
      challenge_id: redeemJSON.challenge_id,
      attestation: {
        credential_id: cred.id,
        client_data_json: cred.clientDataJSON,
        attestation_object: cred.attestationObject,
      },
    });
    expect(register.status).toBe(201);
    const regJSON = register.json as {
      person: { person_id: string; github_login: string };
      credential: {
        credential_id: string;
        algorithm: string;
        enrolled_at: string;
        usable_after: string;
        status: string;
        sign_count: number;
        backup_eligible: boolean;
      };
    };
    expect(regJSON.credential.credential_id).toBe(cred.id);
    expect(regJSON.credential.algorithm).toBe("ES256");
    expect(regJSON.credential.status).toBe("active");
    // usable_after is Unix seconds; the first key is usable at enrollment.
    expect(Date.parse(regJSON.credential.usable_after)).toBe(
      Math.floor(Date.parse(regJSON.credential.enrolled_at) / 1000) * 1000,
    );
    expect(regJSON.person.github_login).toBe("alice");
    const stored = await auth.getCredentials();
    expect(stored).toHaveLength(1);
    expect(stored[0]?.rpId).toBe(rpId);
    expect(stored[0]?.isResidentCredential).toBe(true);

    // Reused invite and reused challenge/token are refused; duplicate
    // credential paths are covered by the Go enrollment tests.
    const replay = await postSameOrigin(page, "/v1/enroll/register", {
      invite_token: inviteToken,
      challenge_id: redeemJSON.challenge_id,
      attestation: {
        credential_id: cred.id,
        client_data_json: cred.clientDataJSON,
        attestation_object: cred.attestationObject,
      },
    });
    expect(replay.status).toBe(401);
    const reuse = await postSameOrigin(page, "/v1/enroll/redeem", { invite_token: inviteToken });
    expect(reuse.status).toBe(401);
  } finally {
    await cdp.close();
  }
});
