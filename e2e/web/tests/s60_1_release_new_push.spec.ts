import { test, expect } from "playwright/test";

import {
  createProposal,
  getBootstrapInvite,
  mergePR,
  pushPR,
  waitCheck,
} from "./support/control";
import {
  approveProposal,
  approveReleaseSuccess,
  assertMergeAllowed,
  assertMergeRefused,
  assertReleaseSuperseded,
  enrollKey,
  newHuman,
  openHeldPR,
  openReleaseDialog,
  preflightUI,
  signIn,
  signReleaseDialog,
  startRelease,
} from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(120_000);

// S-60-1: browser-driven M2 release with a key for one commit, then a new push
// on the same PR gets a fresh decision and holds again (the old release does
// not cover it); a fresh release lets ghfake merge move main.
test("S-60-1 release with key, new push holds again", async ({ browser }) => {
  await preflightUI();
  const alice = await newHuman(browser);
  try {
    const boot = await getBootstrapInvite();
    await enrollKey(alice, boot.invite_url, "alice", "Hardware or device key");
    await signIn(alice, "alice");

    const policyProposal = await createProposal({
      type: "policy.change",
      repos: ["local/app"],
      approvers_logins: ["alice"],
      required: 1,
      allow_synced_passkeys: false,
      aaguids: [],
      enrollment_delay_seconds: 0,
    });
    expect(policyProposal.action.action).toBe("policy.change");
    await approveProposal(alice, policyProposal);
    await expectScreenFits(alice.page, {
      screen: "applied policy proposal",
      loaded: alice.page.getByTestId("proposal"),
    });

    const pr1 = await pushPR({
      branch: "s60-1-ci",
      files: { ".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n" },
      title: "workflow change",
      author: "carol",
    });
    expect(pr1.pr).toBe(1);

    await openHeldPR(alice, pr1);
    await expectScreenFits(alice.page, {
      screen: "held pr detail",
      loaded: alice.page.getByTestId("pr-detail"),
    });
    const req1 = await startRelease(alice, pr1, 1, 0);
    await expectScreenFits(alice.page, {
      screen: "open release request",
      loaded: alice.page.getByTestId("release-request"),
    });
    await approveReleaseSuccess(alice, 1);
    await expectScreenFits(alice.page, {
      screen: "signed release",
      loaded: alice.page.getByTestId("release-request"),
    });
    await waitCheck({
      head: pr1.head,
      decision_id: pr1.decision_id,
      conclusion: "success",
    });

    const pr2 = await pushPR({
      branch: "s60-1-ci",
      files: { "README.md": "follow-up commit after release\n" },
      title: "workflow change",
      author: "carol",
      existing_pr: pr1.pr,
    });
    expect(pr2.pr).toBe(pr1.pr);
    expect(pr2.head).not.toBe(pr1.head);
    expect(pr2.decision_id).not.toBe(pr1.decision_id);

    await assertReleaseSuperseded(alice, req1.path);
    await expectScreenFits(alice.page, {
      screen: "superseded release",
      loaded: alice.page.getByTestId("release-request"),
    });
    const refused = await mergePR({ pr: pr2.pr, author: "alice" });
    assertMergeRefused(refused, pr2.pr);

    await openHeldPR(alice, pr2);
    // This one is signed on the pull request page itself.
    expect(await openReleaseDialog(alice.page)).not.toBe(req1.path);
    await signReleaseDialog(alice.page);
    await expectScreenFits(alice.page, {
      screen: "pull request released in place",
      loaded: alice.page.getByTestId("pr-detail"),
    });
    await waitCheck({
      head: pr2.head,
      decision_id: pr2.decision_id,
      conclusion: "success",
    });
    const allowed = await mergePR({ pr: pr2.pr, author: "alice" });
    assertMergeAllowed(allowed, pr2.pr);
  } finally {
    await alice.close();
  }
});
