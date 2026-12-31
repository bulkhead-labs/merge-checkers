import { expect } from "playwright/test";

import type { M2Human } from "./ui";
import { getAssertion } from "./webauthn";

/** The options a begin call returns for the person's key. */
export interface SignOptions {
  challenge: string;
  rp_id: string;
  allow_credential_ids?: string[];
}

/** Calls the gate as its own page would: same origin, with the person's session. */
export async function post(human: M2Human, path: string, body?: unknown): Promise<unknown> {
  const answer = await human.page.evaluate(
    async ([url, json]) => {
      const response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: json === "" ? undefined : json,
      });
      return { status: response.status, body: (await response.json()) as unknown };
    },
    [path, body === undefined ? "" : JSON.stringify(body)] as const,
  );
  expect(answer.status, `${path} answered ${JSON.stringify(answer.body)}`).toBe(200);
  return answer.body;
}

/** Signs what a begin call asked for with the person's virtual key. */
export async function sign(human: M2Human, options: SignOptions): Promise<object> {
  const signed = await getAssertion(human.page, {
    rpId: options.rp_id,
    challenge: options.challenge,
    allowCredentials: (options.allow_credential_ids ?? []).map((id) => ({ id })),
  });
  if (!signed.credential) {
    throw new Error(`the key did not sign: ${signed.errorName ?? "no credential"}`);
  }
  const { credential } = signed;
  return {
    credential_id: credential.rawId,
    authenticator_data: credential.authenticatorData,
    client_data_json: credential.clientDataJSON,
    signature: credential.signature,
    ...(credential.userHandle ? { user_handle: credential.userHandle } : {}),
  };
}
