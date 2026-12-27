import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { LiveStatus } from "./components/LiveStatus";
import { TEST_IDS } from "./testids";

const SRC = fileURLToPath(new URL(".", import.meta.url));

function read(relative: string): string {
  return readFileSync(join(SRC, relative), "utf8");
}

describe("S-258-11 polish CSS and markup", () => {
  it("keeps the CopyField focus ring on the row and removes its clipping", () => {
    const components = read("styles/components.css");
    expect(components).not.toMatch(/\.copy-field-row\s*\{[^}]*overflow:\s*hidden/);
    expect(components).toMatch(
      /\.copy-field-row:focus-within\s*\{[^}]*outline:\s*2px solid var\(--color-accent-text\)/,
    );
    const copy = read("components/CopyField.tsx");
    expect(copy).toContain("copy-field-row");
  });

  it("wraps long hashes and keeps the base hash smaller than the check name", () => {
    expect(read("styles/screens.css")).toMatch(
      /\.field-row dd\s*\{[^}]*overflow-wrap:\s*anywhere/,
    );
    expect(read("components/FieldList.tsx")).toContain('field.mono ? "mono break-all"');
    expect(read("styles/components.css")).toMatch(
      /\.check-context-base\s*\{[^}]*font-size:\s*12px/,
    );
  });

  it("keeps the Edit policy button look and the nav wrap without clipping", () => {
    const policy = read("screens/Policy.tsx");
    expect(policy).toContain(
      'className="button button-secondary" data-testid={TEST_IDS.policyEditLink}',
    );
    const shell = read("styles/shell.css");
    expect(shell).toMatch(/\.app-nav\s*\{[^}]*flex-wrap:\s*wrap/);
    expect(shell).not.toMatch(/\.app-nav\s*\{[^}]*overflow-x:\s*auto/);
  });

  it("uses amber finding markers on a neutral background, not deleted-line red or green", () => {
    const screens = read("styles/screens.css");
    expect(screens).toMatch(
      /\.diff-line-finding\s*\{[^}]*background:\s*var\(--color-sunken\)/,
    );
    expect(screens).toMatch(
      /\.diff-finding-marker\s*\{[^}]*color:\s*var\(--color-warning\)/,
    );
    expect(screens).not.toMatch(/\bstyle\s*=/);
  });

  it("shows the off and unhealthy live status copy with one testid", () => {
    const off = renderToStaticMarkup(<LiveStatus status="off" />);
    expect(off).toContain(`data-testid="${TEST_IDS.liveStatus}"`);
    expect(off).toContain("Live updates are off. Use Refresh.");
    const unhealthy = renderToStaticMarkup(<LiveStatus status="unhealthy" />);
    expect(unhealthy).toContain(
      "The gate&#x27;s event log failed its check. Don&#x27;t release anything until an admin has looked at it.",
    );
    const live = renderToStaticMarkup(<LiveStatus status="live" />);
    expect(live).toContain("Live updates are on.");
  });
});
