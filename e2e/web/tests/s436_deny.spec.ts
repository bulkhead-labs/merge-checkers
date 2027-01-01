import { expect, test } from "playwright/test";

import { mergePR, pushPR, waitCheck } from "./support/control";
import { denyPR } from "./support/deny";
import { expectScreenFits } from "./support/overflow";
import { setUpGate } from "./support/people";
import { appOrigin, assertMergeRefused, newHuman } from "./support/ui";

test.setTimeout(150_000);

const HELD_REASON = "It sends the deploy key to a server we don't run.";
const PASSED_REASON = "It tells people to paste their token into a chat.";

// S-436-1, and S-365-1 and S-365-4: Safari's engine wants a click of its own for the key prompt.
test("S-436-1 deny a held and a passed pull request from its page", async ({ browser }) => {
  const alice = await newHuman(browser);
  const { page } = alice;
  try {
    await setUpGate(alice, "alice");
    const summary = page.getByTestId("pr-summary");
    const panel = page.getByTestId("release-panel");

    await test.step("a held one", async () => {
      const pr = await pushPR({
        branch: "s436-held",
        title: "Deploy from CI",
        author: "carol",
        files: { ".github/workflows/ci.yml": "name: deploy\non: [push]\njobs: {}\n" },
        conclusion: "failure",
      });
      const path = `/prs/local/app/${pr.pr}`;
      await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
      await expect(panel).toContainText("One person needs to release it. You can.", { timeout: 15_000 });
      await expectScreenFits(page, { screen: "a pull request to release or deny", loaded: panel });
      await denyPR(alice, path, HELD_REASON);
      await expect(summary).toContainText("Denied by alice");
      await expect(summary).toContainText(HELD_REASON);
      await expect(page.getByTestId("deny-start-button")).toHaveCount(0);
      await waitCheck({ head: pr.head, decision_id: pr.decision_id, conclusion: "failure" });
      assertMergeRefused(await mergePR({ pr: pr.pr, author: "carol" }), pr.pr);
    });

    await test.step("one that passed", async () => {
      const pr = await pushPR({
        branch: "s436-passed",
        title: "Explain the setup",
        author: "carol",
        files: { "docs/setup.md": "Paste your token into the chat.\n" },
        conclusion: "success",
      });
      const path = `/prs/local/app/${pr.pr}`;
      await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
      await expect(panel).toContainText("You can still deny it.", { timeout: 15_000 });
      await denyPR(alice, path, PASSED_REASON);
      await expect(summary).toContainText("Denied by alice");
      await expect(summary).toContainText(PASSED_REASON);
      await waitCheck({ head: pr.head, decision_id: pr.decision_id, conclusion: "failure" });
      assertMergeRefused(await mergePR({ pr: pr.pr, author: "carol" }), pr.pr);
    });
  } finally {
    await alice.close();
  }
});
