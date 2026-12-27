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

const FAKE_AAGUID = "01020304050607080102030405060708";
const WRONG_AAGUID = "ffffffffffffffffffffffffffffffff";

test.setTimeout(120_000);

// S-60-2: backup-flag policies with the virtual authenticator's backup flags
// (hardware key vs synced passkey) and the AAGUID allowlist.
test("S-60-2 backup-flag policies and AAGUID allowlist", async ({ browser }) => {
  await preflightUI();
  const hardware = await newHuman(browser);
  const passkey = await newHuman(browser, {
    backupEligible: true,
    backupState: true,
  });
  try {
    const boot = await getBootstrapInvite();
    await enrollKey(hardware, boot.invite_url, "alice", "Hardware or device key");
    await signIn(hardware, "alice");

    // Setup keeps synced passkeys allowed: a synced passkey can only be
    // enrolled while the current policy accepts it.
    const setupPolicy = await createProposal({
      type: "policy.change",
      repos: ["local/app"],
      approvers_logins: ["alice"],
      required: 1,
      allow_synced_passkeys: true,
      aaguids: [],
      enrollment_delay_seconds: 0,
    });
    await approveProposal(hardware, setupPolicy);

    const aliceSecond = await createProposal({
      type: "key.enroll",
      person_login: "alice",
    });
    await approveProposal(hardware, aliceSecond);
    const inviteURL = await createEnrollmentInvite(hardware, aliceSecond);
    await enrollKey(passkey, inviteURL, "alice", "Synced passkey");
    await signIn(passkey, "alice");

    // Policy 1: hardware-only (allow_synced_passkeys false and no AAGUID
    // allowlist), signed after the passkey was enrolled. The passkey signs but
    // is refused; the hardware key then releases the same request.
    const policy1 = await createProposal({
      type: "policy.change",
      repos: ["local/app"],
      approvers_logins: ["alice"],
      required: 1,
      allow_synced_passkeys: false,
      aaguids: [],
      enrollment_delay_seconds: 0,
    });
    await approveProposal(hardware, policy1);

    const pr1 = await pushPR({
      branch: "s60-2-ci-1",
      files: { ".github/workflows/ci.yml": "name: ci-1\non: [push]\njobs: {}\n" },
      title: "workflow change 1",
      author: "carol",
    });
    await openHeldPR(passkey, pr1);
    const req1 = await startRelease(passkey, pr1, 1, 0);
    const refusal = await approveReleaseRefusal(passkey, 0, 1, 0);
    expect(refusal).toContain("allowed");
    const refused1 = await mergePR({ pr: pr1.pr, author: "alice" });
    assertMergeRefused(refused1, pr1.pr);

    await openReleaseRequest(hardware, req1.path);
    await approveReleaseSuccess(hardware, 1);
    await waitCheck({
      head: pr1.head,
      decision_id: pr1.decision_id,
      conclusion: "success",
    });
    const allowed1 = await mergePR({ pr: pr1.pr, author: "alice" });
    assertMergeAllowed(allowed1, pr1.pr);

    // Policy 2: synced passkeys allowed and the virtual authenticator's fixed
    // AAGUID allowlisted.
    const policy2 = await createProposal({
      type: "policy.change",
      repos: ["local/app"],
      approvers_logins: ["alice"],
      required: 1,
      allow_synced_passkeys: true,
      aaguids: [FAKE_AAGUID],
      enrollment_delay_seconds: 0,
    });
    await approveProposal(hardware, policy2);

    const pr2 = await pushPR({
      branch: "s60-2-ci-2",
      files: { ".github/workflows/ci.yml": "name: ci-2\non: [push]\njobs: {}\n" },
      title: "workflow change 2",
      author: "carol",
    });
    expect(pr2.policy_hash).not.toBe(pr1.policy_hash);
    await openHeldPR(passkey, pr2);
    const req2 = await startRelease(passkey, pr2, 1, 0);
    await approveReleaseSuccess(passkey, 1);
    await waitCheck({
      head: pr2.head,
      decision_id: pr2.decision_id,
      conclusion: "success",
    });
    const allowed2 = await mergePR({ pr: pr2.pr, author: "alice" });
    assertMergeAllowed(allowed2, pr2.pr);
    expect(req2.request_id).not.toBe(req1.request_id);

    // Policy 3: synced passkeys allowed but a wrong AAGUID allowlist, so the
    // hardware key is refused at release time (no enrollment happens with a
    // non-empty allowlist).
    const policy3 = await createProposal({
      type: "policy.change",
      repos: ["local/app"],
      approvers_logins: ["alice"],
      required: 1,
      allow_synced_passkeys: true,
      aaguids: [WRONG_AAGUID],
      enrollment_delay_seconds: 0,
    });
    await approveProposal(hardware, policy3);

    const pr3 = await pushPR({
      branch: "s60-2-ci-3",
      files: { ".github/workflows/ci.yml": "name: ci-3\non: [push]\njobs: {}\n" },
      title: "workflow change 3",
      author: "carol",
    });
    expect(pr3.policy_hash).not.toBe(pr2.policy_hash);
    await openHeldPR(hardware, pr3);
    await startRelease(hardware, pr3, 1, 0);
    const refusal3 = await approveReleaseRefusal(hardware, 0, 1, 0);
    expect(refusal3).toContain("allowed");
    const refused3 = await mergePR({ pr: pr3.pr, author: "alice" });
    assertMergeRefused(refused3, pr3.pr);
  } finally {
    await passkey.close();
    await hardware.close();
  }
});
