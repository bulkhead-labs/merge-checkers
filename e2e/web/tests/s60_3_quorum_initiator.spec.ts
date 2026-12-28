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
  approveReleaseRefusal,
  approveReleaseSuccess,
  approveReleaseWaiting,
  assertMergeAllowed,
  assertMergeRefused,
  createEnrollmentInvite,
  enrollKey,
  newHuman,
  openHeldPR,
  openReleaseRequest,
  preflightUI,
  signIn,
  startRelease,
} from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(120_000);

// S-60-3: two-person quorum across browser contexts, two keys of one person
// counting once, and the initiator rule.
test("S-60-3 two-person quorum and initiator rule", async ({ browser }) => {
  await preflightUI();
  const alice = await newHuman(browser);
  const aliceSecond = await newHuman(browser);
  const bob = await newHuman(browser);
  try {
    const boot = await getBootstrapInvite();
    await enrollKey(alice, boot.invite_url, "alice", "Hardware or device key");
    await signIn(alice, "alice");

    // Policy with alice as the only approver and no enrollment delay, so bob's
    // first key and alice's second key are usable immediately.
    const setupPolicy = await createProposal({
      type: "policy.change",
      repos: ["local/app"],
      approvers_logins: ["alice"],
      required: 1,
      allow_synced_passkeys: false,
      aaguids: [],
      enrollment_delay_seconds: 0,
    });
    await approveProposal(alice, setupPolicy);
    await expectScreenFits(alice.page, {
      screen: "applied setup policy",
      loaded: alice.page.getByTestId("proposal"),
    });

    // One approval round: person.add with first_key authorizes bob's first
    // enrollment invite.
    const addBob = await createProposal({
      type: "person.add",
      github_login: "bob",
      roles: ["member"],
    });
    expect(addBob.action.github_login).toBe("bob");
    expect(addBob.action.roles).toEqual(["member"]);
    expect(addBob.action.first_key).toBe(true);
    await approveProposal(alice, addBob);
    await expectScreenFits(alice.page, {
      screen: "applied person add",
      loaded: alice.page.getByTestId("proposal"),
    });
    const bobInvite = await createEnrollmentInvite(alice, addBob);
    await enrollKey(bob, bobInvite, "bob", "Hardware or device key");
    await signIn(bob, "bob");

    // Alice's second key uses the two-round style key.enroll proposal path.
    const aliceSecondProposal = await createProposal({
      type: "key.enroll",
      person_login: "alice",
    });
    await approveProposal(alice, aliceSecondProposal);
    const aliceSecondInvite = await createEnrollmentInvite(
      alice,
      aliceSecondProposal,
    );
    await enrollKey(
      aliceSecond,
      aliceSecondInvite,
      "alice",
      "Hardware or device key",
    );
    await signIn(aliceSecond, "alice");

    // Enroll both people before the two-person policy (#198 will require it).
    const policyTwo = await createProposal({
      type: "policy.change",
      repos: ["local/app"],
      approvers_logins: ["alice", "bob"],
      required: 2,
      allow_synced_passkeys: false,
      aaguids: [],
      enrollment_delay_seconds: 0,
    });
    await approveProposal(alice, policyTwo);
    await expectScreenFits(alice.page, {
      screen: "applied two-person policy",
      loaded: alice.page.getByTestId("proposal"),
    });

    const pr1 = await pushPR({
      branch: "s60-3-ci-1",
      files: { ".github/workflows/ci.yml": "name: ci-1\non: [push]\njobs: {}\n" },
      title: "workflow change 1",
      author: "carol",
    });

    await openHeldPR(alice, pr1);
    await expectScreenFits(alice.page, {
      screen: "held pr detail",
      loaded: alice.page.getByTestId("pr-detail"),
    });
    const req1 = await startRelease(alice, pr1, 2, 0);
    await expectScreenFits(alice.page, {
      screen: "open two-person release request",
      loaded: alice.page.getByTestId("release-request"),
    });
    const peopleAfterAlice = await approveReleaseWaiting(alice, 1, 2, 1);
    expect(peopleAfterAlice).toHaveLength(1);
    await expectScreenFits(alice.page, {
      screen: "release request waiting for one more person",
      loaded: alice.page.getByTestId("release-request"),
    });
    const refusedAfterAlice = await mergePR({ pr: pr1.pr, author: "alice" });
    assertMergeRefused(refusedAfterAlice, pr1.pr);

    await openReleaseRequest(aliceSecond, req1.path);
    await expectScreenFits(aliceSecond.page, {
      screen: "waiting release request from the second key",
      loaded: aliceSecond.page.getByTestId("release-request"),
    });
    const peopleAfterSecondKey = await approveReleaseWaiting(
      aliceSecond,
      1,
      2,
      2,
    );
    expect(peopleAfterSecondKey).toHaveLength(2);
    expect(peopleAfterSecondKey[0]).toBe(peopleAfterSecondKey[1]);
    await expectScreenFits(aliceSecond.page, {
      screen: "release request after the second key of the same person",
      loaded: aliceSecond.page.getByTestId("release-request"),
    });
    const refusedAfterSecondKey = await mergePR({ pr: pr1.pr, author: "alice" });
    assertMergeRefused(refusedAfterSecondKey, pr1.pr);

    await openReleaseRequest(bob, req1.path);
    await expectScreenFits(bob.page, {
      screen: "waiting release request seen by the second person",
      loaded: bob.page.getByTestId("release-request"),
    });
    await approveReleaseSuccess(bob, 2);
    await expectScreenFits(bob.page, {
      screen: "two-person signed release",
      loaded: bob.page.getByTestId("release-request"),
    });
    await waitCheck({
      head: pr1.head,
      decision_id: pr1.decision_id,
      conclusion: "success",
    });
    const allowed1 = await mergePR({ pr: pr1.pr, author: "alice" });
    assertMergeAllowed(allowed1, pr1.pr);

    // Team of two with required 1 for the initiator-rule scenario.
    const policyOne = await createProposal({
      type: "policy.change",
      repos: ["local/app"],
      approvers_logins: ["alice", "bob"],
      required: 1,
      allow_synced_passkeys: false,
      aaguids: [],
      enrollment_delay_seconds: 0,
    });
    await approveProposal(alice, policyOne);
    await expectScreenFits(alice.page, {
      screen: "applied initiator-rule policy",
      loaded: alice.page.getByTestId("proposal"),
    });

    const pr2 = await pushPR({
      branch: "s60-3-ci-2",
      files: { ".github/workflows/ci.yml": "name: ci-2\non: [push]\njobs: {}\n" },
      title: "alice workflow change",
      author: "alice",
    });
    await openHeldPR(alice, pr2);
    const req2 = await startRelease(alice, pr2, 1, 0);
    const initiatorRefusal = await approveReleaseRefusal(alice, 0, 1, 0);
    expect(initiatorRefusal).toContain("allowed");
    await expectScreenFits(alice.page, {
      screen: "initiator refusal release request",
      loaded: alice.page.getByTestId("release-request"),
    });
    const refusedInitiator = await mergePR({ pr: pr2.pr, author: "alice" });
    assertMergeRefused(refusedInitiator, pr2.pr);

    await openReleaseRequest(bob, req2.path);
    await approveReleaseSuccess(bob, 1);
    await expectScreenFits(bob.page, {
      screen: "signed initiator-rule release",
      loaded: bob.page.getByTestId("release-request"),
    });
    await waitCheck({
      head: pr2.head,
      decision_id: pr2.decision_id,
      conclusion: "success",
    });
    const allowed2 = await mergePR({ pr: pr2.pr, author: "alice" });
    assertMergeAllowed(allowed2, pr2.pr);
  } finally {
    await bob.close();
    await aliceSecond.close();
    await alice.close();
  }
});
