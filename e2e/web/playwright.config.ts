import { readFileSync } from "node:fs";

import { defineConfig } from "playwright/test";

import { chromiumLaunchOptions } from "./tests/support/webauthn";

interface BrowserMatrix {
  browsers: Record<string, Record<string, string[]>>;
}

// MC_E2E_BROWSER selects the browser for the whole real-stack run; it defaults
// to chromium and must be one of the browsers in browser-matrix.json. Brave
// is Chromium by executable path (MC_E2E_BRAVE_PATH), never a Playwright
// built-in browser. The Go harness passes which spec files to run; this config
// only picks the browser and rejects an unknown or missing-browser setting.
const browser = process.env.MC_E2E_BROWSER || "chromium";
const matrix = JSON.parse(
  readFileSync(new URL("./browser-matrix.json", import.meta.url), "utf8"),
) as BrowserMatrix;
if (!Object.prototype.hasOwnProperty.call(matrix.browsers, browser)) {
  throw new Error(
    `MC_E2E_BROWSER=${browser} is not supported; allowed values: ${Object.keys(matrix.browsers).join(", ")}`,
  );
}
const bravePath = process.env.MC_E2E_BRAVE_PATH ?? "";
if (browser === "brave" && !bravePath.startsWith("/")) {
  throw new Error(
    "MC_E2E_BROWSER=brave requires MC_E2E_BRAVE_PATH to be an absolute path to the Brave executable",
  );
}

const commonUse = {
  actionTimeout: 10_000,
  navigationTimeout: 15_000,
  trace: "off",
  screenshot: "off",
  video: "off",
} as const;

const browserUse =
  browser === "firefox" || browser === "webkit"
    ? { browserName: browser as "firefox" | "webkit", ...commonUse }
    : browser === "brave"
      ? {
          browserName: "chromium" as const,
          ...chromiumLaunchOptions,
          launchOptions: { executablePath: bravePath },
          ...commonUse,
        }
      : {
          browserName: "chromium" as const,
          ...chromiumLaunchOptions,
          ...commonUse,
        };

export default defineConfig({
  testDir: "./tests",
  testMatch: "**/*.spec.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: true,
  timeout: 60_000,
  expect: {
    timeout: 5_000,
  },
  outputDir: "test-results",
  reporter: [["list"]],
  use: {
    ...browserUse,
  },
});
