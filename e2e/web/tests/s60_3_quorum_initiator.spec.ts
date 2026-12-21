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
  enrollKey,
  newHuman,
  openHeldPR,
  openReleaseRequest,
  preflightUI,
  requestInvite,
  signIn,
  startRelease,
} from "./support/ui";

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

    const addBob = await createProposal({
      type: "person.add",
      github_login: "bob",
      roles: ["member"],
    });
    expect(addBob.action.github_login).toBe("bob");
    expect(addBob.action.roles).toEqual(["member"]);
    await approveProposal(alice, addBob);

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

    const bobInvite = await requestInvite(alice, {
      target_login: "bob",
      approved_login: "bob",
    });
    await enrollKey(bob, bobInvite, "bob", "Hardware or device key");
    await signIn(bob, "bob");

    const aliceSecondInvite = await requestInvite(alice, {
      target_login: "alice",
      approved_login: "alice",
    });
    await enrollKey(
      aliceSecond,
      aliceSecondInvite,
      "alice",
      "Hardware or device key",
    );
    await signIn(aliceSecond, "alice");

    const pr1 = await pushPR({
      branch: "s60-3-ci-1",
      files: { ".github/workflows/ci.yml": "name: ci-1\non: [push]\njobs: {}\n" },
      title: "workflow change 1",
      author: "carol",
    });

    await openHeldPR(alice, pr1);
    const req1 = await startRelease(alice, pr1, 2, 0);
    const peopleAfterAlice = await approveReleaseWaiting(alice, 1, 2, 1);
    expect(peopleAfterAlice).toHaveLength(1);
    const refusedAfterAlice = await mergePR({ pr: pr1.pr, author: "alice" });
    assertMergeRefused(refusedAfterAlice, pr1.pr);

    await openReleaseRequest(aliceSecond, req1.path);
    const peopleAfterSecondKey = await approveReleaseWaiting(
      aliceSecond,
      1,
      2,
      2,
    );
    expect(peopleAfterSecondKey).toHaveLength(2);
    expect(peopleAfterSecondKey[0]).toBe(peopleAfterSecondKey[1]);
    const refusedAfterSecondKey = await mergePR({ pr: pr1.pr, author: "alice" });
    assertMergeRefused(refusedAfterSecondKey, pr1.pr);

    await openReleaseRequest(bob, req1.path);
    await approveReleaseSuccess(bob, 2);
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
    const refusedInitiator = await mergePR({ pr: pr2.pr, author: "alice" });
    assertMergeRefused(refusedInitiator, pr2.pr);

    await openReleaseRequest(bob, req2.path);
    await approveReleaseSuccess(bob, 1);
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
