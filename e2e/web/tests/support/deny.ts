import { expect } from "playwright/test";

import { post, sign, type SignOptions } from "./keycalls";
import type { M2Human } from "./ui";

interface DenyBegin {
  deny_id: string;
  display: string;
  options: SignOptions;
}

/**
 * Denies a pull request with the person's key through the two calls, from the page
 * that is open. Returns the deny's id. There is no button for it yet (#365).
 */
export async function denyPR(human: M2Human, path: string, reason: string): Promise<string> {
  const begun = (await post(human, `/v1${path}/deny/begin`, { reason })) as DenyBegin;
  expect(begun.display).toContain(`reason: ${JSON.stringify(reason)}`);
  const done = (await post(human, `/v1${path}/deny/finish`, {
    assertion: await sign(human, begun.options),
  })) as { deny_id: string };
  expect(done.deny_id).toBe(begun.deny_id);
  return done.deny_id;
}
