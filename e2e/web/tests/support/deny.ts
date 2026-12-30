import { expect } from "playwright/test";

import type { M2Human } from "./ui";
import { getAssertion } from "./webauthn";

interface DenyBegin {
  deny_id: string;
  display: string;
  options: { challenge: string; rp_id: string; allow_credential_ids?: string[] };
}

/** Calls the gate as its own page would: same origin, with the person's session. */
async function post(human: M2Human, path: string, body: unknown): Promise<unknown> {
  const answer = await human.page.evaluate(
    async ([url, json]) => {
      const response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: json,
      });
      return { status: response.status, body: (await response.json()) as unknown };
    },
    [path, JSON.stringify(body)] as const,
  );
  expect(answer.status, `${path} answered ${JSON.stringify(answer.body)}`).toBe(200);
  return answer.body;
}

/**
 * Denies a pull request with the person's key through the two calls, from the page
 * that is open. Returns the deny's id. There is no button for it yet (#365).
 */
export async function denyPR(human: M2Human, path: string, reason: string): Promise<string> {
  const begun = (await post(human, `/v1${path}/deny/begin`, { reason })) as DenyBegin;
  expect(begun.display).toContain(`reason: ${JSON.stringify(reason)}`);
  const signed = await getAssertion(human.page, {
    rpId: begun.options.rp_id,
    challenge: begun.options.challenge,
    allowCredentials: (begun.options.allow_credential_ids ?? []).map((id) => ({ id })),
  });
  if (!signed.credential) {
    throw new Error(`the key did not sign: ${signed.errorName ?? "no credential"}`);
  }
  const { credential } = signed;
  const done = (await post(human, `/v1${path}/deny/finish`, {
    assertion: {
      credential_id: credential.rawId,
      authenticator_data: credential.authenticatorData,
      client_data_json: credential.clientDataJSON,
      signature: credential.signature,
      ...(credential.userHandle ? { user_handle: credential.userHandle } : {}),
    },
  })) as { deny_id: string };
  expect(done.deny_id).toBe(begun.deny_id);
  return done.deny_id;
}
