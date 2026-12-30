import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ReleaseRequest } from "../api/client";
import { FlowError } from "../auth/flows";
import { TEST_IDS } from "../testids";
import {
  classifyReleaseApprovalFailure,
  formatExpiresUnix,
  ReleaseRequestScreen,
  releaseActionRows,
  releaseApprovalNotice,
  releaseRefusalMessage,
} from "./ReleaseRequest";

const PERSON_ID = "per_" + "a".repeat(32);
const OTHER_PERSON_ID = "per_" + "b".repeat(32);
const REQUEST_ID = "rrq_" + "c".repeat(32);
const SESSION = {
  org: "acme",
  person: { person_id: PERSON_ID, github_login: "alice", github_id: 42, roles: ["admin" as const] },
  expires_at: "2026-12-21T23:00:00Z",
};

export function openReleaseRequest(overrides: Partial<ReleaseRequest> = {}): ReleaseRequest {
  return {
    release_request_id: REQUEST_ID,
    action: {
      overrules: "",
      action: "release",
      org: "acme",
      repo: "app",
      pr: 7,
      head: "1".repeat(40),
      base: "2".repeat(40),
      base_ref: "main",
      decision: "d".repeat(64),
      policy_hash: "p".repeat(64),
      nonce: "n".repeat(43),
      expires: 1800000000,
    },
    digest: "A".repeat(43),
    display: "release action\n  org: \"acme\"\n  repo: \"app\"\n  pr: 7\none commit only",
    approve_url: `/release-requests/${REQUEST_ID}`,
    created_at: "2026-12-21T12:00:00Z",
    expires_at: "2027-01-15T08:00:00Z",
    status: "open",
    approvals: [
      {
        person_id: PERSON_ID,
        credential_id: "CredentialIdOne",
        signed_at: "2026-12-21T12:05:00Z",
        seq: 99,
      },
    ],
    quorum: { required_people: 2, approved_people: 1, satisfied: false },
    overrules: [],
    ...overrides,
  };
}

describe("S-59-1 release confirmation screen", () => {
  it("renders every exact signed action field, digest, display, quorum and approvals", () => {
    const request = openReleaseRequest();
    const html = renderToStaticMarkup(
      <ReleaseRequestScreen
        view={{ kind: "loaded", request }}
        session={SESSION}
        onApprove={() => undefined}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.releaseRequest}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.releaseQuorum}"`);
    for (const row of releaseActionRows(request.action)) {
      expect(html).toContain(row.label);
      expect(html).toContain(row.value.replace(/&/g, "&amp;"));
    }
    for (const label of [
      "action",
      "org",
      "repo",
      "pr",
      "head",
      "base",
      "base_ref",
      "check",
      "decision",
      "policy_hash",
      "nonce",
      "expires",
    ]) {
      expect(html).toContain(`<th scope="row">${label}</th>`);
    }
    expect(html).toContain("1800000000 (2027-01-15T08:00:00Z)");
    expect(html).toContain(request.digest);
    expect(html).toContain("release action");
    expect(html).toContain("one commit only");
    expect(html).toContain("one commit only. A new push after a release gets a fresh decision and holds again.");
    expect(html).toContain("1 / 2");
    expect(html).toContain("not yet satisfied");
    expect(html).toContain(PERSON_ID);
    expect(html).toContain("(You)");
    expect(html).toContain("CredentialIdOne");
    expect(html).toContain("2026-12-21T12:05:00Z");
    expect(html).toContain("99");
    expect(html).toContain('href="/prs/acme/app/7"');
    expect(html).toContain(`data-testid="${TEST_IDS.releaseApproveButton}"`);
    expect(html).toContain("Sign release with your key");
    expect(html).toContain("2026-12-21T12:00:00Z");
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("escapes hostile display, action fields, approval fields and problems as text only", () => {
    const hostile = '<script>alert("release")</script><img src=x onerror=alert(1)>';
    const request = openReleaseRequest({
      action: {
        ...openReleaseRequest().action,
        org: "acme",
        repo: hostile,
        nonce: hostile,
      },
      display: hostile,
      approvals: [
        {
          person_id: OTHER_PERSON_ID,
          credential_id: hostile,
          signed_at: "2026-12-21T12:05:00Z",
          seq: 99,
        },
      ],
    });
    const html = renderToStaticMarkup(
      <ReleaseRequestScreen
        view={{ kind: "loaded", request }}
        session={SESSION}
        error={hostile}
        notice={hostile}
        onApprove={() => undefined}
      />,
    );
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
    expect(html).not.toContain("(You)");
  });

  it("updates quorum/released state, hides approval when closed and explains expired/superseded", () => {
    const released = openReleaseRequest({
      status: "released",
      quorum: { required_people: 2, approved_people: 2, satisfied: true },
      approvals: [
        { person_id: PERSON_ID, credential_id: "CredA", signed_at: "2026-12-21T12:05:00Z", seq: 99 },
        { person_id: OTHER_PERSON_ID, credential_id: "CredB", signed_at: "2026-12-21T12:06:00Z", seq: 100 },
      ],
    });
    const html = renderToStaticMarkup(
      <ReleaseRequestScreen
        view={{ kind: "loaded", request: released }}
        session={SESSION}
        notice="Release recorded."
      />,
    );
    expect(html).toContain("released");
    expect(html).toContain("2 / 2");
    expect(html).toContain("satisfied");
    expect(html).toContain("Release recorded.");
    expect(html).toContain("Release complete");
    expect(html).not.toContain(`data-testid="${TEST_IDS.releaseApproveButton}"`);
    expect(html).toContain("CredB");

    for (const status of ["expired", "superseded"] as const) {
      const closed = renderToStaticMarkup(
        <ReleaseRequestScreen
          view={{ kind: "loaded", request: openReleaseRequest({ status }) }}
          session={SESSION}
        />,
      );
      expect(closed).toContain(status);
      expect(closed).not.toContain(`data-testid="${TEST_IDS.releaseApproveButton}"`);
      expect(closed).toContain("View pull request");
    }
    expect(releaseApprovalNotice(released)).toBe("Release recorded.");
    expect(
      releaseApprovalNotice(
        openReleaseRequest({
          status: "open",
          quorum: { required_people: 2, approved_people: 1, satisfied: true },
        }),
      ),
    ).toBe("Release recorded.");
    expect(releaseApprovalNotice(openReleaseRequest())).toBe(
      "Approval recorded — waiting for 1 more people.",
    );
  });

  it("renders loading and error states and classifies approval failures", () => {
    const loading = renderToStaticMarkup(
      <ReleaseRequestScreen view={{ kind: "loading" }} session={SESSION} />,
    );
    expect(loading).toContain(`data-testid="${TEST_IDS.releaseRequestLoading}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.releaseRequest}"`);
    expect(loading).not.toContain(TEST_IDS.statusBanner);
    expect(loading).toContain("Loading release request");
    const error = renderToStaticMarkup(
      <ReleaseRequestScreen
        view={{ kind: "error", message: "no such request" }}
        session={SESSION}
      />,
    );
    expect(error).toContain("no such request");
    expect(error).not.toContain(`data-testid="${TEST_IDS.releaseRequest}"`);
    expect(error).not.toContain(`data-testid="${TEST_IDS.releaseRequestLoading}"`);

    expect(classifyReleaseApprovalFailure(new FlowError("gone", 401, "unauthenticated"))).toBe(
      "unauthorized",
    );
    expect(classifyReleaseApprovalFailure(new FlowError("stale", 409, "invalid_state"))).toBe(
      "conflict",
    );
    expect(classifyReleaseApprovalFailure(new FlowError("no", 403, "forbidden"))).toBe("refused");
    expect(classifyReleaseApprovalFailure(new FlowError("boom", 500, "internal"))).toBe("error");
    expect(classifyReleaseApprovalFailure(new Error("network"))).toBe("error");
    expect(formatExpiresUnix(1800000000)).toBe("1800000000 (2027-01-15T08:00:00Z)");
  });
});

describe("S-258-5 signing panel states and signers", () => {
  it("puts signers with logins and signed-at in the panel and credentials in closed technical details", () => {
    const names = {
      [PERSON_ID]: "alice",
      [OTHER_PERSON_ID]: "bob",
    };
    const html = renderToStaticMarkup(
      <ReleaseRequestScreen
        view={{
          kind: "loaded",
          request: openReleaseRequest({
            approvals: [
              {
                person_id: PERSON_ID,
                credential_id: "CredentialIdOne",
                signed_at: "2026-12-21T12:05:00Z",
                seq: 99,
              },
              {
                person_id: OTHER_PERSON_ID,
                credential_id: "CredentialIdTwo",
                signed_at: "2026-12-21T12:06:00Z",
                seq: 100,
              },
            ],
          }),
        }}
        session={SESSION}
        names={names}
        onApprove={() => undefined}
      />,
    );
    expect(html).toContain('data-testid="sign-panel"');
    expect(html).toContain(`data-testid="${TEST_IDS.releaseDisplay}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.releaseDigest}"`);
    expect(html).toContain("alice (You)");
    expect(html).toContain("bob");
    const panelTable = html.slice(
      html.indexOf("approvals-table"),
      html.indexOf("</table>", html.indexOf("approvals-table")),
    );
    expect(panelTable).toContain("Person");
    expect(panelTable).toContain("Signed at");
    expect(panelTable).not.toContain("Credential ID");
    expect(panelTable).not.toContain("CredentialIdOne");
    expect(panelTable).not.toContain(PERSON_ID);
    expect(html).toContain('<details class="details technical-details" data-testid="technical-details">');
    expect(html).toContain("Technical details");
    expect(html).toContain("CredentialIdOne");
    expect(html).toContain(PERSON_ID);
    expect(html).toContain("99");
    expect(html).toContain("(You)");
  });

  it("explains an expired request with a link back to the pull request", () => {
    const html = renderToStaticMarkup(
      <ReleaseRequestScreen
        view={{ kind: "loaded", request: openReleaseRequest({ status: "expired" }) }}
        session={SESSION}
      />,
    );
    expect(html).toContain("This request expired before enough people signed it.");
    expect(html).toContain('href="/prs/acme/app/7"');
    expect(html).toContain("Back to the pull request");
    expect(html).not.toContain(`data-testid="${TEST_IDS.releaseApproveButton}"`);
  });

  it("adds the viewer reason to a release refusal", () => {
    expect(releaseRefusalMessage(null)).toBe(
      "Nothing was released. You're not allowed to release this.",
    );
    expect(releaseRefusalMessage("You worked on this pull request, so someone else has to release it.")).toBe(
      "Nothing was released. You're not allowed to release this. You worked on this pull request, so someone else has to release it.",
    );
  });
});

describe("S-258-6 never swap what is being signed", () => {
  it("blocks Sign and says to reload when the request changed", () => {
    const html = renderToStaticMarkup(
      <ReleaseRequestScreen
        view={{ kind: "loaded", request: openReleaseRequest() }}
        session={SESSION}
        changed={true}
        onApprove={() => undefined}
      />,
    );
    expect(html).toContain("This request changed. Reload the page before signing.");
    expect(html).toMatch(/data-testid="release-approve-button"[^>]*disabled=""/);
  });
});
