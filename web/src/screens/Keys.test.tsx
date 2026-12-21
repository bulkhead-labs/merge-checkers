import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { CredentialSummary } from "../api/client";
import { TEST_IDS } from "../testids";
import { KeysScreen, backupKind, formatTimestamp } from "./Keys";

const NOW = Date.parse("2026-12-21T12:00:00Z");

function credential(overrides: Partial<CredentialSummary> = {}): CredentialSummary {
  return {
    credential_id: "ZVoJ9f0_ykKAzlHb2WA5piQs3OXP-NgTbTT6Z8U7WLg",
    person: { person_id: "per_" + "a".repeat(32), github_login: "alice" },
    algorithm: "ES256",
    aaguid: "01020304050607080102030405060708",
    backup_eligible: false,
    sign_count: 3,
    enrolled_at: "2026-12-20T12:00:00Z",
    usable_after: "2026-12-20T12:00:00Z",
    status: "active",
    revoked_at: null,
    ...overrides,
  };
}

describe("S-59-1 my keys screen", () => {
  it("renders active, delayed and revoked keys with full credential ids", () => {
    const html = renderToStaticMarkup(
      <KeysScreen
        items={[
          credential(),
          credential({
            credential_id: "SecondKeyId",
            backup_eligible: true,
            aaguid: "01020304050607080102030405060709",
            usable_after: "2026-12-22T12:00:00Z",
          }),
          credential({
            credential_id: "RevokedKeyId",
            status: "revoked",
            revoked_at: "2026-12-21T01:02:03Z",
          }),
        ]}
        loading={false}
        error={null}
        now={NOW}
        onRefresh={() => undefined}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.keysTable}"`);
    expect(html).toContain(TEST_IDS.keysRefreshButton);
    expect(html).toContain("Hardware or device key");
    expect(html).toContain("Synced passkey");
    expect(html).toContain("Usable now");
    expect(html).toContain("Not yet usable until");
    expect(html).toContain("2026-12-22T12:00:00Z");
    expect(html).toContain("revoked");
    expect(html).toContain("2026-12-21T01:02:03Z");
    expect(html).toContain("ZVoJ9f0_ykKAzlHb2WA5piQs3OXP-NgTbTT6Z8U7WLg");
    expect(html).toContain("SecondKeyId");
    expect(html).toContain("RevokedKeyId");
    expect(html).toContain("ES256");
    expect(html).toContain("01020304050607080102030405060708");
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("renders empty, loading and error states", () => {
    const empty = renderToStaticMarkup(
      <KeysScreen items={[]} loading={false} error={null} now={NOW} />,
    );
    expect(empty).toContain(`data-testid="${TEST_IDS.keysEmpty}"`);
    expect(empty).not.toContain(TEST_IDS.keysTable);

    const loading = renderToStaticMarkup(
      <KeysScreen items={null} loading={true} error={null} now={NOW} />,
    );
    expect(loading).toContain(TEST_IDS.statusBanner);
    expect(loading).toContain("Loading keys");

    const failed = renderToStaticMarkup(
      <KeysScreen
        items={null}
        loading={false}
        error={'<script>alert("keys")</script>'}
        now={NOW}
      />,
    );
    expect(failed).toContain(TEST_IDS.errorBanner);
    expect(failed).not.toContain("<script>");
    expect(failed).toContain("&lt;script&gt;");
  });

  it("escapes hostile key fields as text only", () => {
    const html = renderToStaticMarkup(
      <KeysScreen
        items={[
          credential({
            credential_id: '"><script>alert(1)</script>',
            aaguid: "<img src=x onerror=alert(2)>",
          }),
        ]}
        loading={false}
        error={null}
        now={NOW}
      />,
    );
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
  });

  it("formats timestamps and backup kinds deterministically", () => {
    expect(formatTimestamp("2026-12-20T12:00:00.000Z")).toBe("2026-12-20T12:00:00Z");
    expect(formatTimestamp("not-a-date")).toBe("not-a-date");
    expect(backupKind(true)).toBe("Synced passkey");
    expect(backupKind(false)).toBe("Hardware or device key");
  });
});
