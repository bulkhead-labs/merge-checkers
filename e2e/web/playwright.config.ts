import { defineConfig } from "playwright/test";

import { chromiumLaunchOptions } from "./tests/support/webauthn";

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
    browserName: "chromium",
    ...chromiumLaunchOptions,
    actionTimeout: 10_000,
    navigationTimeout: 15_000,
    trace: "off",
    screenshot: "off",
    video: "off",
  },
});
