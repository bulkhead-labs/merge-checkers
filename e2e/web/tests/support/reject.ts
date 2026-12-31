import { expect } from "playwright/test";

import { post, sign, type SignOptions } from "./keycalls";
import type { M2Human } from "./ui";

interface RejectBegin {
  action: { proposal_id: string };
  display: string;
  options: SignOptions;
}

/**
 * Rejects a suggested change with the person's key through the two calls, from the
 * page that is open. There is no button for it yet (#379).
 */
export async function rejectProposal(human: M2Human, proposalID: string): Promise<void> {
  const path = `/v1/proposals/${proposalID}/reject`;
  const begun = (await post(human, `${path}/begin`)) as RejectBegin;
  expect(begun.action.proposal_id).toBe(proposalID);
  expect(begun.display).toContain("Reject a suggested change. This does not approve it.");
  const done = (await post(human, `${path}/finish`, {
    assertion: await sign(human, begun.options),
  })) as { status: string };
  expect(done.status).toBe("rejected");
}
