import { test, expect } from "playwright/test";

// S-52-1: the Playwright harness runs against the real stack started by the Go
// e2e test. It receives only the non-secret loopback app URL, never tokens,
// keys or the database DSN.
test("S-52-1 Playwright harness loads the real stack UI with security headers", async ({ page }) => {
  const appURL = process.env.MC_APP_URL;
  expect(appURL, "MC_APP_URL is set by the Go e2e harness").toBeTruthy();
  const parsed = new URL(appURL as string);
  expect(parsed.protocol).toBe("http:");
  expect(["127.0.0.1", "localhost"]).toContain(parsed.hostname);

  // /sign-in is a public route with no client-side root redirect, so the URL
  // stays stable once the real SPA is embedded (unlike / which redirects to
  // /holds).
  const uiURL = new URL("/sign-in", parsed).toString();
  const response = await page.goto(uiURL, { waitUntil: "domcontentloaded" });
  expect(response, "UI response").not.toBeNull();
  if (!response) throw new Error("no response");
  expect(page.url()).toBe(uiURL);

  const headers = response.headers();
  const status = response.status();
  expect([200, 503]).toContain(status);

  const csp = headers["content-security-policy"] ?? "";
  expect(csp).toContain("default-src 'self'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(headers["x-content-type-options"]).toBe("nosniff");
  expect(headers["referrer-policy"]).toBe("no-referrer");

  if (status === 200) {
    expect(headers["content-type"] ?? "").toContain("text/html");
    expect(headers["cache-control"]).toBe("no-cache");
    const html = await response.text();
    expect(html).toContain("<!doctype html>");
    expect(html).toContain('<div id="root">');
  } else {
    expect(headers["content-type"] ?? "").toContain("application/problem+json");
    expect(headers["cache-control"]).toBe("no-store");
    const problem = (await response.json()) as { status?: number; code?: string };
    expect(problem.status).toBe(503);
    expect(problem.code).toBe("ui_not_built");
  }
});
