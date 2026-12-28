import { test, expect } from "playwright/test";

import {
  createProposal,
  getBootstrapInvite,
  pushPR,
} from "./support/control";
import {
  approveProposal,
  enrollKey,
  newHuman,
  preflightUI,
  signIn,
  signOut,
} from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(120_000);

// S-60-4: policy proposal approval in the real browser UI, including the
// signed-out sign-in return path, exact signed fields/digest/display, delay 0
// apply, and the applied proposal after reload.
test("S-60-4 policy proposal approval in the browser", async ({ browser }) => {
  await preflightUI();
  const alice = await newHuman(browser);
  try {
    const boot = await getBootstrapInvite();
    await enrollKey(alice, boot.invite_url, "alice", "Hardware or device key");
    await signIn(alice, "alice");
    await signOut(alice);

    const proposal = await createProposal({
      type: "policy.change",
      repos: ["local/app"],
      approvers_logins: ["alice"],
      required: 1,
      allow_synced_passkeys: false,
      aaguids: [],
      enrollment_delay_seconds: 0,
    });
    expect(proposal.action.action).toBe("policy.change");

    await approveProposal(alice, proposal, {
      fromSignedOut: true,
      reloadAfter: true,
    });
    await expect(alice.page.getByTestId("signed-in-user")).toContainText(
      "alice",
    );
    await expectScreenFits(alice.page, {
      screen: "applied proposal after reload",
      loaded: alice.page.getByTestId("proposal"),
    });

    const pr = await pushPR({
      branch: "s60-4-ci",
      files: { ".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n" },
      title: "workflow change after proposal",
      author: "carol",
    });
    expect(pr.policy_hash).toBe(proposal.action.policy_hash);
  } finally {
    await alice.close();
  }
});
