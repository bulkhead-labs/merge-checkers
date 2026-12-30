import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { TEST_IDS } from "../testids";
import { AppShell, INVITE_BUSY_SHELL_MESSAGE } from "./AppShell";

const SESSION = {
  org: "acme",
  person: {
    person_id: "per_" + "a".repeat(32),
    github_login: "alice",
    github_id: 42,
    roles: ["admin" as const],
  },
  expires_at: "2026-12-21T00:00:00Z",
};

const NAV_PATHS = ["/", "/holds", "/people", "/policy", "/posture", "/audit", "/keys", "/setup"];

function anchor(html: string, href: string): string {
  const index = html.indexOf(`href="${href}"`);
  expect(index, href).toBeGreaterThanOrEqual(0);
  const start = html.lastIndexOf("<a ", index);
  const end = html.indexOf(">", index);
  return html.slice(start, end + 1);
}

describe("S-147-1 S-363-4 (lock) shell invite-busy lock", () => {
  it("locks nav links and header sign-out while navigationLocked with an explanation", () => {
    const html = renderToStaticMarkup(
      <AppShell
        session={SESSION}
        onSignOut={() => undefined}
        navigationLocked={true}
      >
        <p>proposal</p>
      </AppShell>,
    );
    for (const href of NAV_PATHS) {
      const tag = anchor(html, href);
      expect(tag, href).toContain('aria-disabled="true"');
      expect(tag, href).toContain(`title="${INVITE_BUSY_SHELL_MESSAGE}"`);
    }
    expect(html).toMatch(
      new RegExp(
        `<button[^>]*data-testid="${TEST_IDS.signOutButton}"[^>]*disabled=""[^>]*title="${INVITE_BUSY_SHELL_MESSAGE}"[^>]*>Sign out</button>`,
      ),
    );
    // Every link the shell shows is one of these, so none misses the lock.
    expect(html.match(/<a /g)).toHaveLength(NAV_PATHS.length);
    expect(html.match(/aria-disabled="true"/g)).toHaveLength(NAV_PATHS.length + 1);
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("re-enables nav links and sign-out after the invite settles", () => {
    const html = renderToStaticMarkup(
      <AppShell session={SESSION} onSignOut={() => undefined} navigationLocked={false}>
        <p>proposal</p>
      </AppShell>,
    );
    for (const href of NAV_PATHS) {
      const tag = anchor(html, href);
      expect(tag, href).not.toContain("aria-disabled");
      expect(tag, href).not.toContain("title=");
    }
    expect(html).toMatch(
      new RegExp(
        `<button[^>]*data-testid="${TEST_IDS.signOutButton}"[^>]*>Sign out</button>`,
      ),
    );
    expect(html).not.toContain(`data-testid="${TEST_IDS.signOutButton}" disabled`);
    expect(html).not.toContain(INVITE_BUSY_SHELL_MESSAGE);
    expect(html).not.toMatch(/<button[^>]*data-testid="sign-out-button"[^>]*disabled/);
  });

  it("keeps sign-out busy label and disabled state independent of navigation lock", () => {
    const html = renderToStaticMarkup(
      <AppShell session={SESSION} onSignOut={() => undefined} signOutBusy={true}>
        <p>proposal</p>
      </AppShell>,
    );
    expect(html).toContain("Signing out…");
    expect(html).toMatch(
      /<button[^>]*data-testid="sign-out-button"[^>]*disabled=""[^>]*>Signing out…<\/button>/,
    );
    for (const href of NAV_PATHS) {
      expect(anchor(html, href), href).not.toContain("aria-disabled");
    }
  });
});
