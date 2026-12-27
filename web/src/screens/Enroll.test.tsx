import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { EnrollRedeemResponse, EnrollRegisterResponse } from "../api/client";
import { TEST_IDS } from "../testids";
import {
  EnrollScreen,
  enrollFailureMessage,
  enrollFragmentPlan,
  shouldInspectJoinOrg,
  type EnrollView,
} from "./Enroll";

const PERSON = { person_id: "per_" + "a".repeat(32), github_login: "alice" };

const REDEEM: EnrollRedeemResponse = {
  person: PERSON,
  expires_at: "2026-12-21T12:10:00Z",
  challenge_id: "chl_" + "a".repeat(32),
  options: {
    challenge: "A".repeat(43),
    rp_id: "gate.example.com",
    rp_name: "Merge Checkers",
    user_id: "AQID",
    user_name: "alice",
    user_display_name: "alice",
    timeout_ms: 60000,
    attestation: "none",
    resident_key: "required",
    user_verification: "required",
    exclude_credential_ids: [],
  },
};

function registered(overrides: { usable_after?: string; enrolled_at?: string; login?: string } = {}): EnrollRegisterResponse {
  return {
    person: {
      person_id: PERSON.person_id,
      github_login: overrides.login ?? "alice",
      github_id: 42,
      roles: ["admin"],
    },
    credential: {
      credential_id: "ZVoJ9f0_ykKAzlHb2WA5piQs3OXP-NgTbTT6Z8U7WLg",
      person: PERSON,
      algorithm: "ES256",
      aaguid: "01020304050607080102030405060708",
      backup_eligible: false,
      sign_count: 0,
      enrolled_at: overrides.enrolled_at ?? "2026-12-20T12:00:00Z",
      usable_after: overrides.usable_after ?? "2026-12-20T12:00:00Z",
      status: "active",
      revoked_at: null,
    },
  };
}

function render(view: EnrollView): string {
  return renderToStaticMarkup(<EnrollScreen view={view} />);
}

describe("N5 enrollment hash changes and Join ORG", () => {
  const TOKEN = "A".repeat(43);
  const SETUP_CODE = "ABCD-EFGH-JKMN-PQRS-TVWX";

  it("strips and handles every later fragment on /enroll", () => {
    expect(enrollFragmentPlan(`#token=${TOKEN}`)).toEqual({ kind: "token", token: TOKEN });
    expect(enrollFragmentPlan("#token=short")).toEqual({ kind: "invalid" });
    expect(enrollFragmentPlan(`#code=${SETUP_CODE}`)).toEqual({ kind: "invalid" });
    expect(enrollFragmentPlan("#code=short")).toEqual({ kind: "invalid" });
    expect(enrollFragmentPlan("#other=1")).toEqual({ kind: "none" });
    expect(enrollFragmentPlan("")).toEqual({ kind: "none" });
  });

  it("keeps Join ORG inspection on the GitHub callback route but not for setup codes", () => {
    expect(shouldInspectJoinOrg("enroll", TOKEN)).toBe(true);
    expect(shouldInspectJoinOrg("enroll-callback", TOKEN)).toBe(true);
    expect(shouldInspectJoinOrg("create-organization", TOKEN)).toBe(false);
    expect(shouldInspectJoinOrg("enroll", null)).toBe(false);
    expect(shouldInspectJoinOrg("enroll", SETUP_CODE)).toBe(false);
  });
});

describe("S-59-1 enrollment screens", () => {
  it("shows an invalid invite without any token", () => {
    const html = render({ kind: "invalid" });
    expect(html).toContain(TEST_IDS.enrollInvalid);
    expect(html).toContain("Ask an admin for a new link");
    expect(html).toContain(
      "This link has expired, was already used or isn&#x27;t valid. Ask an admin for a new link.",
    );
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("keeps non-401 server messages such as other 403 refusals", () => {
    expect(
      enrollFailureMessage({
        status: 403,
        message: "This GitHub account is already linked to someone else.",
      }),
    ).toBe("This GitHub account is already linked to someone else.");
    expect(
      enrollFailureMessage({
        status: 403,
        message: "This isn't the GitHub account the invite was made for. Switch accounts and try again.",
      }),
    ).toBe("This isn't the GitHub account the invite was made for. Switch accounts and try again.");
    expect(enrollFailureMessage({ status: 401, message: "expired" })).toBe(
      "This link has expired, was already used or isn't valid. Ask an admin for a new link.",
    );
    expect(
      enrollFailureMessage({
        status: 401,
        message: "GitHub sign-in didn't finish. Open the invite link again. If it still fails, ask for a new one.",
      }),
    ).toBe("GitHub sign-in didn't finish. Open the invite link again. If it still fails, ask for a new one.");
  });

  it("uses the shared invite failure, sign-in failure and wrong-account texts", () => {
    const wrong = render({
      kind: "github",
      error: "This isn't the GitHub account the invite was made for. Switch accounts and try again.",
    });
    expect(wrong).toContain(
      "This isn&#x27;t the GitHub account the invite was made for. Switch accounts and try again.",
    );
    const failed = render({
      kind: "github",
      error: "GitHub sign-in didn't finish. Open the invite link again. If it still fails, ask for a new one.",
    });
    expect(failed).toContain("GitHub sign-in didn&#x27;t finish. Open the invite link again.");
  });

  it("renders GitHub linking step, busy state and escaped errors", () => {
    const html = render({
      kind: "github",
      error: '<script>alert("gh")</script>',
      busy: false,
    });
    expect(html).toContain(TEST_IDS.enrollGitHubButton);
    expect(html).toContain("Continue with GitHub");
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;");

    const busy = render({ kind: "github", busy: true });
    expect(busy).toContain("disabled");
    expect(busy).toContain("Opening GitHub");

    const callback = render({ kind: "callback-loading" });
    expect(callback).toContain("Linking your GitHub account");
  });

  it("renders create-key step and retry states", () => {
    const ready = render({
      kind: "key",
      person: PERSON,
      redeem: REDEEM,
      redeemLoading: false,
      redeemError: null,
      error: null,
      busy: false,
    });
    expect(ready).toContain(TEST_IDS.enrollCreateKeyButton);
    expect(ready).toContain("Create key");
    expect(ready).toContain("alice");

    const busy = render({
      kind: "key",
      person: PERSON,
      redeem: REDEEM,
      redeemLoading: false,
      redeemError: null,
      error: null,
      busy: true,
    });
    expect(busy).toContain("disabled");
    expect(busy).toContain("Waiting for your authenticator");

    const pending = render({
      kind: "key",
      person: PERSON,
      redeem: null,
      redeemLoading: true,
      redeemError: null,
      error: null,
      busy: false,
    });
    expect(pending).toContain("Preparing key registration");
    expect(pending).not.toContain(TEST_IDS.enrollCreateKeyButton);

    const failed = renderToStaticMarkup(
      <EnrollScreen
        view={{
          kind: "key",
          person: { person_id: PERSON.person_id, github_login: '<img src=x onerror=alert(1)>' },
          redeem: null,
          redeemLoading: false,
          redeemError: "invite expired",
          error: null,
          busy: false,
        }}
        onRetryRedeem={() => undefined}
      />,
    );
    expect(failed).toContain("invite expired");
    expect(failed).toContain("Try again");
    expect(failed).not.toContain("<img src=x");
  });

  it("shows enrollment success details, delay note and sign-in link", () => {
    const immediate = render({ kind: "success", result: registered() });
    expect(immediate).toContain(TEST_IDS.enrollSuccess);
    expect(immediate).toContain("ZVoJ9f0_ykKAzlHb2WA5piQs3OXP-NgTbTT6Z8U7WLg");
    expect(immediate).toContain("01020304050607080102030405060708");
    expect(immediate).toContain("usable immediately");
    expect(immediate).not.toContain("first key");
    expect(immediate).toContain(TEST_IDS.enrollSignInLink);
    expect(immediate).toContain('href="/sign-in"');

    const delayed = render({
      kind: "success",
      result: registered({
        enrolled_at: "2026-12-20T12:00:00Z",
        usable_after: "2026-12-21T12:00:00Z",
      }),
    });
    expect(delayed).toContain("enrollment delay");
    expect(delayed).toContain("2026-12-21T12:00:00Z");

    const hostile = render({
      kind: "success",
      result: registered({ login: '<script>alert("user")</script>' }),
    });
    expect(hostile).not.toContain("<script>");
    expect(hostile).toContain("&lt;script&gt;");
  });
});
