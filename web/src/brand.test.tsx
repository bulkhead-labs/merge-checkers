import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { AppShell, isLocalHostname } from "./components/AppShell";
import { Button } from "./components/Button";
import { Callout } from "./components/Callout";
import { Card } from "./components/Card";
import { CopyField } from "./components/CopyField";
import { Details } from "./components/Details";
import { Dialog, shouldNotifyDialogClose } from "./components/Dialog";
import { EmptyState } from "./components/EmptyState";
import { PageHeader } from "./components/PageHeader";
import { ProblemBanner } from "./components/ProblemBanner";
import { Skeleton } from "./components/Skeleton";
import { StatusBadge } from "./components/StatusBadge";
import { Stepper } from "./components/Stepper";
import { TEST_IDS } from "./testids";

const SRC = fileURLToPath(new URL(".", import.meta.url));
const WEB = fileURLToPath(new URL("..", import.meta.url));
const REPO = fileURLToPath(new URL("../..", import.meta.url));

function read(path: string): string {
  return readFileSync(path, "utf8");
}

function hexToRgb(hex: string): [number, number, number] {
  const value = hex.replace("#", "");
  return [
    parseInt(value.slice(0, 2), 16) / 255,
    parseInt(value.slice(2, 4), 16) / 255,
    parseInt(value.slice(4, 6), 16) / 255,
  ];
}

function luminance(hex: string): number {
  const [r, g, b] = hexToRgb(hex).map((channel) =>
    channel <= 0.03928 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4,
  ) as [number, number, number];
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
  const first = luminance(a);
  const second = luminance(b);
  const lighter = Math.max(first, second);
  const darker = Math.min(first, second);
  return (lighter + 0.05) / (darker + 0.05);
}

function mixColor(foreground: string, background: string, percent: number): string {
  const fg = hexToRgb(foreground);
  const bg = hexToRgb(background);
  const amount = percent / 100;
  const channels = fg.map((channel, index) =>
    Math.round((channel * amount + bg[index]! * (1 - amount)) * 255),
  );
  return `#${channels.map((channel) => channel.toString(16).padStart(2, "0")).join("")}`;
}

interface ThemeTokens {
  [name: string]: string;
}

function colorTokens(source: string): ThemeTokens {
  const out: ThemeTokens = {};
  for (const match of source.matchAll(/--color-([a-z-]+):\s*(#[0-9a-fA-F]{6});/g)) {
    out[match[1]!] = match[2]!.toUpperCase();
  }
  return out;
}

function themes(): { light: ThemeTokens; dark: ThemeTokens } {
  const css = read(join(SRC, "styles", "tokens.css"));
  const darkStart = css.indexOf("@media (prefers-color-scheme: dark)");
  expect(darkStart).toBeGreaterThan(0);
  const reduceStart = css.indexOf("@media (prefers-reduced-motion: reduce)");
  expect(reduceStart).toBeGreaterThan(darkStart);
  return {
    light: colorTokens(css.slice(0, darkStart)),
    dark: colorTokens(css.slice(darkStart, reduceStart)),
  };
}

const EXPECTED_LIGHT: ThemeTokens = {
  bg: "#ECEFF2",
  surface: "#FFFFFF",
  text: "#111417",
  muted: "#535B63",
  accent: "#EC5A20",
  "accent-ink": "#111417",
  "accent-text": "#B23C0C",
  good: "#1E7A46",
  warning: "#8A5A00",
  bad: "#B4235A",
  divider: "#C9D0D6",
  "input-border": "#76808A",
  sunken: "#F5F7F8",
  hover: "#E3E7EB",
};

const EXPECTED_DARK: ThemeTokens = {
  bg: "#15191D",
  surface: "#1E2328",
  text: "#E8EBEE",
  muted: "#9AA3AB",
  accent: "#FF6B35",
  "accent-ink": "#111417",
  "accent-text": "#FF8A5C",
  good: "#4CC07E",
  warning: "#FF9F43",
  bad: "#F06A8A",
  divider: "#2E353C",
  "input-border": "#75808A",
  sunken: "#191D22",
  hover: "#272D33",
};

// Every foreground/background pair the tokens are used for in components and screens.
const TEXT_PAIRS: Array<[string, string]> = [
  ["text", "bg"],
  ["text", "surface"],
  ["muted", "bg"],
  ["muted", "surface"],
  ["accent-text", "bg"],
  ["accent-text", "surface"],
  ["good", "bg"],
  ["good", "surface"],
  ["warning", "bg"],
  ["warning", "surface"],
  ["bad", "bg"],
  ["bad", "surface"],
  ["accent-ink", "accent"],
  ["muted", "sunken"],
  ["text", "hover"],
  ["muted", "hover"],
];

// Non-text UI components (accent indicator, input borders) need 3:1.
const UI_PAIRS: Array<[string, string]> = [
  ["accent", "bg"],
  ["accent", "surface"],
  ["input-border", "bg"],
  ["input-border", "surface"],
  ["input-border", "sunken"],
  ["good", "surface"],
  ["warning", "surface"],
  ["bad", "surface"],
];

describe("S-257-1 design tokens and contrast", () => {
  it("defines the Brand Board values for light and dark", () => {
    const { light, dark } = themes();
    expect(light).toEqual(EXPECTED_LIGHT);
    expect(dark).toEqual(EXPECTED_DARK);
  });

  it("computes AA contrast for every text token pair in both themes", () => {
    const { light, dark } = themes();
    for (const [themeName, theme] of Object.entries({ light, dark })) {
      for (const [foreground, background] of TEXT_PAIRS) {
        const ratio = contrast(theme[foreground]!, theme[background]!);
        expect(
          ratio,
          `${themeName} ${foreground} on ${background} = ${ratio.toFixed(2)}:1`,
        ).toBeGreaterThanOrEqual(4.5);
      }
    }
  });

  it("keeps non-text indicators and control borders at 3:1 in both themes", () => {
    const { light, dark } = themes();
    for (const [themeName, theme] of Object.entries({ light, dark })) {
      for (const [foreground, background] of UI_PAIRS) {
        const ratio = contrast(theme[foreground]!, theme[background]!);
        expect(
          ratio,
          `${themeName} ${foreground} on ${background} = ${ratio.toFixed(2)}:1`,
        ).toBeGreaterThanOrEqual(3);
      }
    }
  });

  it("keeps white text off the accent and uses dark accent-ink instead", () => {
    const { light, dark } = themes();
    expect(contrast("#FFFFFF", light.accent!)).toBeLessThan(3.5);
    expect(contrast("#FFFFFF", dark.accent!)).toBeLessThan(4.5);
    expect(contrast(light["accent-ink"]!, light.accent!)).toBeGreaterThanOrEqual(5.3);
    expect(contrast(dark["accent-ink"]!, dark.accent!)).toBeGreaterThanOrEqual(6.2);
  });

  it("uses accent-text for a ~5:1 focus ring and keeps tinted status chips AA", () => {
    const { light, dark } = themes();
    for (const [themeName, theme] of Object.entries({ light, dark })) {
      expect(
        contrast(theme["accent-text"]!, theme.bg!),
        `${themeName} focus ring on bg`,
      ).toBeGreaterThanOrEqual(5);
      expect(
        contrast(theme["accent-text"]!, theme.surface!),
        `${themeName} focus ring on surface`,
      ).toBeGreaterThanOrEqual(5);
    }
    const tokenCss = read(join(SRC, "styles", "tokens.css"));
    expect(tokenCss).toContain("--chip-tint: 9%");
    expect(tokenCss).toContain("--chip-tint: 12%");
    for (const [themeName, theme, tint] of [
      ["light", light, 9],
      ["dark", dark, 12],
    ] as const) {
      for (const tone of ["good", "warning", "bad"] as const) {
        const background = mixColor(theme[tone]!, theme.surface!, tint);
        const ratio = contrast(theme[tone]!, background);
        expect(
          ratio,
          `${themeName} ${tone} on tinted chip = ${ratio.toFixed(2)}:1`,
        ).toBeGreaterThanOrEqual(4.5);
      }
    }
  });

  it("aligns radii, flat panels, focus and disabled styling with the approved mockup", () => {
    const tokenCss = read(join(SRC, "styles", "tokens.css"));
    const base = read(join(SRC, "styles", "base.css"));
    const shell = read(join(SRC, "styles", "shell.css"));
    const components = read(join(SRC, "styles", "components.css"));
    const screens = read(join(SRC, "styles", "screens.css"));
    const all = [base, shell, components, screens].join("\n");

    expect(tokenCss).toContain("--radius-xs: 4px;");
    expect(tokenCss).toContain("--radius-lg: 8px;");
    expect(tokenCss).toContain("--rail-width: 208px;");
    expect(tokenCss).not.toContain("--shadow-card");
    expect(tokenCss).not.toContain("--focus-ring");
    expect(all).not.toContain("box-shadow: var(--shadow-card)");
    expect(all).not.toMatch(/border-left:\s*[1-9][0-9]*px solid var\(--color-(?:accent|good|warning|bad)/);
    expect(all).not.toContain("text-transform: uppercase");
    expect(all).not.toContain("opacity: 0.55");
    expect(all).not.toMatch(/outline:\s*none/);
    expect(base).toMatch(/:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--color-accent-text\)/s);
    expect(base).toMatch(/:disabled,[\s\S]*?\{[^}]*background:\s*var\(--color-sunken\)[^}]*color:\s*var\(--color-muted\)/s);
    expect(base).not.toContain("box-shadow: var(--focus-ring)");
    expect(shell).toContain("grid-template-columns: minmax(0, 1fr)");
    expect(shell).toContain("grid-template-columns: var(--rail-width) minmax(0, 1fr)");
    expect(components).toMatch(/\.status-badge\s*\{[^}]*border-radius:\s*var\(--radius-xs\)[^}]*background:\s*color-mix/s);
    expect(components).toMatch(/\.callout\s*\{[^}]*display:\s*flex/s);
    expect(components).not.toMatch(
      /\.callout,\s*\.problem-banner,\s*\.warning-banner\s*\{[^}]*display:\s*flex/s,
    );
    expect(components).toMatch(/\.problem-banner,\s*\.warning-banner\s*\{[^}]*display:\s*block/s);
    expect(components).toMatch(
      /\.page-header h2,\s*\.screen-heading h2,\s*\.screen > h2\s*\{[^}]*font-family:\s*var\(--font-heading\)[^}]*font-weight:\s*700/s,
    );
    expect(screens).toMatch(/\.data-table th\s*\{[^}]*text-transform:\s*none/s);
    expect(screens).toMatch(/\.action-fields th\[scope="row"\]\s*\{[^}]*text-transform:\s*none/s);
    expect(screens).toMatch(/\.form-field input:focus-visible[^{]*\{[^}]*outline:\s*2px solid var\(--color-accent-text\)/s);
  });

  it("uses 120ms control and 200ms panel motion with no bounce, off under reduced motion", () => {
    const css = read(join(SRC, "styles", "tokens.css"));
    expect(css).toContain("--motion-control: 120ms cubic-bezier(.2,.7,.2,1)");
    expect(css).toContain("--motion-panel: 200ms cubic-bezier(.2,.7,.2,1)");
    expect(css).toContain("@media (prefers-reduced-motion: reduce)");
    expect(css).toContain("--motion-control: 0ms linear");
    expect(css).toContain("--motion-panel: 0ms linear");
    for (const file of readdirSync(join(SRC, "styles"))) {
      if (!file.endsWith(".css") || file === "tokens.css") {
        continue;
      }
      const source = read(join(SRC, "styles", file));
      expect(source).not.toMatch(/\b(?:cubic-bezier|ease-in-out|ease-out)\b/);
      expect(source).not.toContain("bounce");
    }
  });
});

describe("S-257-2 self-hosted fonts and licenses", () => {
  it("ships Latin woff2 files with the matching OFL license texts", () => {
    const fontsDir = join(SRC, "fonts");
    const licensesDir = join(fontsDir, "licenses");
    const fonts = readdirSync(fontsDir).filter((file) => file.endsWith(".woff2")).sort();
    expect(fonts).toEqual([
      "atkinson-hyperlegible-latin-400.woff2",
      "atkinson-hyperlegible-latin-700.woff2",
      "big-shoulders-display-latin-variable.woff2",
      "big-shoulders-stencil-display-latin-variable.woff2",
      "jetbrains-mono-latin-variable.woff2",
    ]);
    for (const font of fonts) {
      expect(statSync(join(fontsDir, font)).size).toBeGreaterThan(1000);
    }
    const css = read(join(SRC, "styles", "fonts.css"));
    for (const font of fonts) {
      expect(css).toContain(`url("../fonts/${font}")`);
    }
    expect(css).not.toContain("data:");
    expect(css).not.toContain("http://");
    expect(css).not.toContain("https://");
    expect(css).toMatch(/Big Shoulders Stencil Display[\s\S]*?font-weight:\s*800/);
    expect(css).toMatch(/Big Shoulders Display[\s\S]*?font-weight:\s*700/);
    for (const license of [
      "OFL-AtkinsonHyperlegible.txt",
      "OFL-BigShouldersDisplay.txt",
      "OFL-BigShouldersStencilDisplay.txt",
      "OFL-JetBrainsMono.txt",
    ]) {
      const path = join(licensesDir, license);
      expect(existsSync(path), license).toBe(true);
      const text = read(path);
      expect(text).toContain("SIL Open Font License");
      expect(text).toMatch(/Copyright \d{4}/);
    }
  });

  it("splits styles into styles/* and keeps fonts out of data URLs for the CSP", () => {
    const stylesCss = read(join(SRC, "styles.css"));
    for (const part of ["tokens", "fonts", "base", "shell", "components", "screens"]) {
      expect(stylesCss).toContain(`@import "./styles/${part}.css";`);
      expect(existsSync(join(SRC, "styles", `${part}.css`))).toBe(true);
    }
    const vite = read(join(WEB, "vite.config.ts"));
    expect(vite).toContain("assetsInlineLimit: 0");
    expect(vite).toContain("emitFontLicenses");
    expect(vite).toContain("assets/licenses/");
    const handler = read(join(REPO, "internal/webui/handler.go"));
    expect(handler).toContain('case ".woff2":');
    expect(handler).toContain('return "font/woff2"');
    expect(handler).toContain('const ContentSecurityPolicy = "default-src \'self\'; frame-ancestors \'none\'"');
  });

  it("maps each type family to its intended role", () => {
    const tokens = read(join(SRC, "styles", "tokens.css"));
    const base = read(join(SRC, "styles", "base.css"));
    const shell = read(join(SRC, "styles", "shell.css"));
    const screens = read(join(SRC, "styles", "screens.css"));
    expect(tokens).toContain('--font-brand: "Big Shoulders Stencil Display"');
    expect(tokens).toContain('--font-heading: "Big Shoulders Display"');
    expect(tokens).toContain('--font-body: "Atkinson Hyperlegible"');
    expect(tokens).toContain('--font-mono: "JetBrains Mono"');
    const components = read(join(SRC, "styles", "components.css"));
    expect(base).toContain("font-family: var(--font-body)");
    expect(base).toContain("font-family: var(--font-mono)");
    expect(base).not.toContain("font-family: var(--font-heading)");
    expect(shell).toMatch(/\.app-brand h1\s*\{[^}]*font-family: var\(--font-brand\)[^}]*font-weight:\s*800/s);
    expect(screens).toMatch(/\.sign-in-headline\s*\{[^}]*font-family: var\(--font-brand\)[^}]*font-weight:\s*800/s);
    expect(components).not.toMatch(/\.dialog-header h2\s*\{[^}]*font-family:\s*var\(--font-heading\)/s);
    expect([base, shell, screens].join("\n").match(/font-family:\s*var\(--font-heading\)/g)).toBeNull();
    expect(components.match(/font-family:\s*var\(--font-heading\)/g)).toHaveLength(1);
  });
});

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

describe("S-257-3 shell", () => {
  it("renders the wide/narrow rail markup with Home, Pull requests, Rules, People, Status and Activity log only", () => {
    const html = renderToStaticMarkup(
      <AppShell session={SESSION} currentPath="/holds">
        <p>content</p>
      </AppShell>,
    );
    expect(html).toContain("Home");
    expect(html).toContain('href="/"');
    expect(html).toContain("Pull requests");
    expect(html).toContain('href="/holds"');
    expect(html).not.toContain("All PRs");
    expect(html).not.toContain('href="/prs"');
    expect(html).toContain('href="/policy"');
    expect(html).toContain('href="/posture"');
    expect(html).toContain('href="/audit"');
    for (const old of ["Overview", "Policy", "Posture", "Audit"]) {
      expect(html).not.toContain(old);
    }
    expect(html.indexOf('href="/"')).toBeLessThan(html.indexOf('href="/holds"'));
    expect(html.indexOf('href="/holds"')).toBeLessThan(html.indexOf('href="/policy"'));
    expect(html.indexOf('href="/policy"')).toBeLessThan(html.indexOf('href="/people"'));
    expect(html).toContain('aria-current="page"');
    expect(html).toContain("My keys");
    expect(html).toContain(TEST_IDS.accountMenu);
    expect(html).toContain(TEST_IDS.signedInUser);
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("shows the Local label only on localhost and renders the session org", () => {
    expect(isLocalHostname("localhost")).toBe(true);
    expect(isLocalHostname("gate.example.com")).toBe(false);
    const local = renderToStaticMarkup(
      <AppShell session={SESSION} hostname="localhost">
        <p>content</p>
      </AppShell>,
    );
    expect(local).toContain(TEST_IDS.localBadge);
    expect(local).toContain("Local");
    expect(local).toContain(TEST_IDS.signedInOrg);
    expect(local).toContain("acme");
    const remote = renderToStaticMarkup(
      <AppShell session={SESSION} hostname="gate.example.com">
        <p>content</p>
      </AppShell>,
    );
    expect(remote).not.toContain(TEST_IDS.localBadge);
    expect(remote).not.toContain("Local");
  });

  it("shows no account links or Local badge on public routes", () => {
    const html = renderToStaticMarkup(
      <AppShell session={null} hostname="localhost">
        <p>sign in</p>
      </AppShell>,
    );
    expect(html).toContain("<h1>Merge Checkers</h1>");
    expect(html).toContain(TEST_IDS.localBadge);
    expect(html).not.toContain(TEST_IDS.accountMenu);
    expect(html).not.toContain("Pull requests");
  });
});

describe("S-257-4 hand-written components", () => {
  it("renders Button, Card, PageHeader, Callout, EmptyState, Skeleton, Stepper, CopyField, Dialog and Details", () => {
    const button = renderToStaticMarkup(<Button variant="primary">Go</Button>);
    expect(button).toContain("<button");
    expect(button).toContain('type="button"');
    expect(button).toContain("button-primary");
    expect(button).toContain(">Go</button>");

    const card = renderToStaticMarkup(
      <Card title="Title" eyebrow="Eyebrow" tone="good" actions={<span>act</span>} testId="card">
        <p>body</p>
      </Card>,
    );
    expect(card).toContain('class="card card-good"');
    expect(card).toContain('data-testid="card"');
    expect(card).toContain("Title");
    expect(card).toContain("Eyebrow");

    const header = renderToStaticMarkup(
      <PageHeader id="h" title="Heading" description="Desc" actions={<button type="button">A</button>} />,
    );
    expect(header).toContain("<header");
    expect(header).toContain('<h2 id="h">Heading</h2>');
    expect(header).toContain("Desc");

    const callout = renderToStaticMarkup(
      <Callout tone="bad" title="Careful" testId="callout">
        message
      </Callout>,
    );
    expect(callout).toContain('role="alert"');
    expect(callout).toContain('data-testid="callout"');
    expect(callout).toContain("callout callout-bad");
    expect(callout).toContain("Careful");

    const empty = renderToStaticMarkup(
      <EmptyState title="Nothing" action={<a href="/x">Next</a>} testId="empty">
        Try later
      </EmptyState>,
    );
    expect(empty).toContain('data-testid="empty"');
    expect(empty).toContain("Nothing");
    expect(empty).toContain("Try later");
    expect(empty).toContain('href="/x"');

    const skeleton = renderToStaticMarkup(<Skeleton lines={2} label="Loading items" />);
    expect(skeleton).toContain('role="status"');
    expect(skeleton).toContain('aria-label="Loading items"');
    expect(skeleton.match(/skeleton-line/g)?.length).toBe(2);

    const stepper = renderToStaticMarkup(
      <Stepper
        steps={[
          { label: "One", state: "done" },
          { label: "Two", state: "current" },
          { label: "Three", state: "upcoming" },
        ]}
      />,
    );
    expect(stepper).toContain('aria-current="step"');
    expect(stepper).toContain("stepper-step-done");
    expect(stepper).toContain("stepper-step-current");
    expect(stepper).toContain("stepper-step-upcoming");
    expect(stepper).toContain("visually-hidden");
    expect(stepper).toContain("(completed)");

    const copy = renderToStaticMarkup(<CopyField label="Invite link" value="https://gate.example/x" />);
    expect(copy).toMatch(/readonly=""/i);
    expect(copy).toContain('value="https://gate.example/x"');
    expect(copy).toContain("Copy");
    expect(copy).toContain('role="status"');
    expect(copy).toContain('aria-live="polite"');

    const dialog = renderToStaticMarkup(
      <Dialog
        open={true}
        title="Confirm"
        onClose={() => undefined}
        actions={<button type="button">Close</button>}
      >
        <p>Body</p>
      </Dialog>,
    );
    expect(dialog).toContain("<dialog");
    expect(dialog).toContain('data-open="true"');
    expect(dialog).toContain("Confirm");
    expect(shouldNotifyDialogClose(true, false)).toBe(true);
    expect(shouldNotifyDialogClose(false, true)).toBe(false);
    expect(shouldNotifyDialogClose(false, false)).toBe(false);

    const details = renderToStaticMarkup(
      <Details summary="More" defaultOpen={true}>
        <p>Inside</p>
      </Details>,
    );
    expect(details).toContain("<details");
    expect(details).toContain("<summary");
    expect(details).toContain("More");
    expect(details).toContain("Inside");

    for (const html of [button, card, header, callout, empty, skeleton, stepper, copy, dialog, details]) {
      expect(html).not.toMatch(/\sstyle=/i);
    }
  });

  it("keeps ProblemBanner working through Callout with escaped text", () => {
    const html = renderToStaticMarkup(
      <ProblemBanner message={'<script>alert("x")</script>'} />,
    );
    expect(html).toContain(TEST_IDS.errorBanner);
    expect(html).toContain("problem-banner");
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;");
  });

  it("renders every status as icon, word and colour tone, with a key for released", () => {
    const held = renderToStaticMarkup(<StatusBadge status="held" />);
    expect(held).toContain("status-badge-held");
    expect(held).toContain("tone-warning");
    expect(held).toContain('data-icon="clock"');
    expect(held).toContain(">held<");

    const approved = renderToStaticMarkup(<StatusBadge status="approved" />);
    expect(approved).toContain("tone-good");
    expect(approved).toContain('data-icon="check"');

    const released = renderToStaticMarkup(<StatusBadge status="released" />);
    expect(released).toContain("tone-good");
    expect(released).toContain('data-icon="key"');

    for (const status of ["deny", "error", "revoked", "rejected"]) {
      const badge = renderToStaticMarkup(<StatusBadge status={status} />);
      expect(badge, status).toContain("tone-bad");
      expect(badge, status).toContain('data-icon="alert"');
    }

    const superseded = renderToStaticMarkup(<StatusBadge status="superseded" />);
    expect(superseded).toContain("status-badge-superseded");
    expect(superseded).toContain("tone-neutral");
    expect(superseded).toContain('data-icon="dot"');

    const labelled = renderToStaticMarkup(<StatusBadge status="deny" label="ci-workflow-edits: deny" />);
    expect(labelled).toContain("ci-workflow-edits: deny");
  });
});
