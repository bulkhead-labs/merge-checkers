import { expect, test } from "playwright/test";
import type { Page } from "playwright";
import { createHash } from "node:crypto";

import { createProposal } from "./support/control";
import { expectScreenFits } from "./support/overflow";
import { setUpGate } from "./support/people";
import {
  appOrigin,
  createEnrollmentInvite,
  enrollKey,
  expectApplied,
  newHuman,
  signIn,
  signOut,
} from "./support/ui";

test.setTimeout(170_000);

/** What every change signs, and what each kind adds. */
const SIGNED = ["action", "applies_at", "base_policy_hash", "expires", "nonce", "org"];

interface ApiChange {
  digest: string;
  display: string;
  status: string;
  action: Record<string, string | number | boolean | string[]>;
  approvals: { credential_id: string }[];
}

async function readChange(page: Page, path: string): Promise<ApiChange> {
  const response = await page.request.get(`${appOrigin()}/v1${path}`);
  expect(response.status()).toBe(200);
  return (await response.json()) as ApiChange;
}

/** SHA-256 over the canonical JSON of the signed fields, which are plain text and whole numbers. */
function digestOf(action: ApiChange["action"]): string {
  const canonical = JSON.stringify(action, Object.keys(action).sort());
  return createHash("sha256").update(canonical).digest("base64url");
}

const challengeOf = (clientDataJSON: string): string =>
  (JSON.parse(Buffer.from(clientDataJSON, "base64url").toString("utf8")) as { challenge: string })
    .challenge;

interface Expected {
  kind: string;
  title: string;
  /** The signed fields of this kind, with their values where the test knows them. */
  fields: Record<string, unknown>;
}

/** Approves the change at `path` and checks what the key was asked to sign, and what was sent. */
async function approveAndCheck(page: Page, path: string, want: Expected): Promise<ApiChange> {
  const asked = await readChange(page, path);
  expect(asked.status).toBe("pending");
  expect(Object.keys(asked.action).sort()).toEqual([...SIGNED, ...Object.keys(want.fields)].sort());
  expect(asked.action).toMatchObject({ action: want.kind, org: "local", ...want.fields });
  expect(digestOf(asked.action)).toBe(asked.digest);

  const dialog = page.getByTestId("key-confirmation");
  await expect(page.locator("#proposal-title")).toHaveText(want.title, { timeout: 15_000 });
  await page.getByTestId("proposal-approve-button").click();
  await expect(dialog).toHaveAccessibleName(`${want.title}?`);
  await page.getByTestId("key-confirmation-signs").locator("summary").click();
  await expect(page.getByTestId("key-confirmation-digest")).toHaveText(asked.digest);
  expect(await page.getByTestId("key-confirmation-text").textContent()).toBe(asked.display);
  await expectScreenFits(page, { screen: `approve ${want.kind}`, loaded: dialog });

  const sending = page.waitForRequest(
    (request) => new URL(request.url()).pathname === `/v1${path}/approve`,
  );
  await page.getByTestId("key-confirmation-confirm").click();
  const body = (await sending).postDataJSON() as { assertion: { client_data_json: string } };
  expect(Object.keys(body)).toEqual(["assertion"]);
  expect(challengeOf(body.assertion.client_data_json)).toBe(asked.digest);
  await expect(dialog).toHaveCount(0, { timeout: 15_000 });
  await expectApplied(page);

  const after = await readChange(page, path);
  expect(after.status).toBe("applied");
  expect(after.action).toEqual(asked.action);
  expect(after.digest).toBe(asked.digest);
  return after;
}

// S-367-4: for every kind of change the key signs the hash of exactly the action the
// gate holds, and nothing but that signature is sent. A real key against the real gate.
test("S-367-4 the key signs exactly the change, whatever its kind", async ({ browser }) => {
  const alice = await newHuman(browser);
  const { page } = alice;
  const open = (path: string) =>
    page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
  try {
    await setUpGate(alice, "alice");
    const { person } = (await (await page.request.get(`${appOrigin()}/v1/session`)).json()) as {
      person: { person_id: string };
    };
    let oldKey = "";

    await test.step("a rule change", async () => {
      const change = await createProposal({ type: "policy.change", allow_synced_passkeys: false });
      await open(change.approve_url);
      const done = await approveAndCheck(page, change.approve_url, {
        kind: "policy.change",
        title: "Change the rules",
        fields: { policy_hash: change.action.policy_hash },
      });
      expect(done.approvals).toHaveLength(1);
      oldKey = done.approvals[0]!.credential_id;
    });

    await test.step("a new person", async () => {
      const change = await createProposal({
        type: "person.add",
        github_login: "bob",
        roles: ["member"],
      });
      await open(change.approve_url);
      await approveAndCheck(page, change.approve_url, {
        kind: "person.add",
        title: "Add bob as a member",
        fields: { github_login: "bob", roles: ["member"], first_key: true },
      });
    });

    await test.step("a new key", async () => {
      const change = await createProposal({ type: "key.enroll", person_login: "alice" });
      await open(change.approve_url);
      await approveAndCheck(page, change.approve_url, {
        kind: "key.enroll",
        title: "Add a key to your account",
        fields: { person_id: person.person_id },
      });
      const link = await createEnrollmentInvite(alice, change);
      await signOut(alice);
      await alice.takeAnotherKey();
      await enrollKey(alice, link, "alice", "Hardware or device key");
      await signIn(alice, "alice");
    });

    await test.step("a key removed, signed with the other one", async () => {
      await open("/keys");
      const revoke = page.getByTestId("keys-revoke-button");
      await expect(revoke).toHaveCount(2, { timeout: 15_000 });
      // The rows are in the order of the gate's answer.
      const { items } = (await (await page.request.get(`${appOrigin()}/v1/keys`)).json()) as {
        items: { credential_id: string }[];
      };
      await revoke.nth(items.findIndex((key) => key.credential_id === oldKey)).click();
      await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
      const path = new URL(page.url()).pathname;
      const done = await approveAndCheck(page, path, {
        kind: "key.revoke",
        title: "Remove one of your keys",
        fields: { credential_id: oldKey },
      });
      expect(done.approvals[0]!.credential_id).not.toBe(oldKey);
    });
  } finally {
    await alice.close();
  }
});
