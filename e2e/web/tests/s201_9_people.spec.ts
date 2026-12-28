import { test, expect } from "playwright/test";

import { mergePR, pushPR, waitCheck, type PRInfo } from "./support/control";
import { addPerson, openPeople, personRow, setUpGate, signChange } from "./support/people";
import {
  appOrigin,
  approveReleaseSuccess,
  approveReleaseWaiting,
  assertMergeAllowed,
  enrollKey,
  expectNavInView,
  newHuman,
  openHeldPR,
  openReleaseRequest,
  signIn,
  startRelease,
} from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(170_000);

function workflowPR(name: string): Promise<PRInfo> {
  return pushPR({
    branch: name,
    files: { ".github/workflows/ci.yml": `name: ${name}\non: [push]\njobs: {}\n` },
    title: `workflow change ${name}`,
    author: "carol",
  });
}

async function mergeReleased(pr: PRInfo): Promise<void> {
  await waitCheck({ head: pr.head, decision_id: pr.decision_id, conclusion: "success" });
  assertMergeAllowed(await mergePR({ pr: pr.pr, author: "carol" }), pr.pr);
}

// S-201-9: a new gate to a teammate who releases, without the API or raw ids,
// then two people releasing together. S-276-5 checks the narrow layout.
test("S-201-9 add a teammate who then releases a pull request", async ({ browser }) => {
  const alice = await newHuman(browser);
  const bob = await newHuman(browser);
  try {
    const page = alice.page;
    await setUpGate(alice, "alice");
    await openPeople(page);
    await expect(page.getByTestId("people")).toContainText("It's only you so far");

    const link = await addPerson(page, "bob");
    await openPeople(page);
    const bobRow = personRow(page, "bob");
    await expect(bobRow).toContainText("Invite open until");
    await expect(bobRow).toContainText("After they have a key");

    await enrollKey(bob, link, "bob", "Hardware or device key");
    await signIn(bob, "bob");
    // Alice's page follows by itself.
    await expect(bobRow).toContainText("Active", { timeout: 15_000 });
    await bobRow.getByTestId("people-allow-button").click();
    const names = page.getByTestId("proposal-people-names");
    await expect(names).toContainText("alice (You)", { timeout: 15_000 });
    await expect(names).toContainText("bob");
    await signChange(page);
    await openPeople(page);
    await expect(bobRow.locator("td").last()).toContainText("Yes", { timeout: 15_000 });

    const first = await workflowPR("s201-9-one");
    await openHeldPR(bob, first);
    await startRelease(bob, first, 1, 0);
    await approveReleaseSuccess(bob, 1);
    await mergeReleased(first);

    // Two people, through the pickers.
    await page.getByRole("link", { name: "Policy", exact: true }).click();
    await page.getByTestId("policy-edit-link").click();
    const picker = page.getByTestId("policy-edit-approvers-picker");
    const bobBox = picker.getByRole("checkbox", { name: /^bob/ });
    await expect(bobBox).toBeChecked({ timeout: 15_000 });
    await expect(picker.getByRole("checkbox", { name: /^alice/ })).toBeChecked();
    const admins = page.getByTestId("policy-edit-admins-picker");
    await expect(admins.getByRole("checkbox")).toHaveCount(1);
    await expect(admins.getByRole("checkbox", { name: /^alice/ })).toBeChecked();
    await expect(page.getByTestId("policy-edit-release-approvers")).toBeHidden();
    await bobBox.uncheck();
    await bobBox.check();
    await page.getByTestId("policy-edit-release-required").fill("2");
    await page.getByTestId("policy-edit-submit-button").click();
    await signChange(page);

    const second = await workflowPR("s201-9-two");
    await openHeldPR(alice, second);
    const request = await startRelease(alice, second, 2, 0);
    expect(await approveReleaseWaiting(alice, 1, 2, 1)).toEqual(["alice"]);
    await openReleaseRequest(bob, request.path);
    await approveReleaseSuccess(bob, 2);
    await mergeReleased(second);

    await addPerson(page, "dana-ops");
    const danaRow = personRow(page, "dana-ops");

    await test.step("S-276-5 narrow layout in light and dark", async () => {
      await page.setViewportSize({ width: 390, height: 844 });
      for (const colorScheme of ["light", "dark"] as const) {
        await page.emulateMedia({ colorScheme });
        await page.goto(appOrigin() + "/people", { waitUntil: "domcontentloaded" });
        await expect(bobRow).toContainText("Active", { timeout: 15_000 });
        await expectNavInView(page);
        for (const label of ["GitHub login", "Role", "Status", "Keys", "Can release"]) {
          await expect(bobRow.locator(".cell-label", { hasText: label })).toBeVisible();
        }
        // The longest status stays inside its card.
        await expect(danaRow).toContainText("Invite open until");
        const card = await danaRow.boundingBox();
        const badge = await danaRow.locator(".status-badge").boundingBox();
        expect(badge!.x + badge!.width).toBeLessThanOrEqual(card!.x + card!.width);
        await bobRow.getByTestId("people-keys-button").click();
        await expectScreenFits(page, {
          screen: `people ${colorScheme}`,
          loaded: page.getByTestId("people-keys"),
        });
        await page.getByTestId("people-add-button").click();
        await expectScreenFits(page, {
          screen: `add person ${colorScheme}`,
          loaded: page.getByTestId("people-form-submit"),
        });
        await page.goto(appOrigin() + "/policy/edit", { waitUntil: "domcontentloaded" });
        await expectScreenFits(page, {
          screen: `policy editor ${colorScheme}`,
          loaded: picker,
        });
        await page.goto(appOrigin() + "/keys", { waitUntil: "domcontentloaded" });
        await page.getByTestId("keys-revoke-button").click();
        await expectScreenFits(page, {
          screen: `last key ${colorScheme}`,
          loaded: page.getByTestId("revoke-key-dialog"),
        });
      }
    });
  } finally {
    await alice.close();
    await bob.close();
  }
});
