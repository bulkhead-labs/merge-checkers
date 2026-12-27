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
  await page.addInitScript(() => {
    const target = window as unknown as { __mcCspViolations: string[] };
    target.__mcCspViolations = [];
    document.addEventListener("securitypolicyviolation", (event) => {
      target.__mcCspViolations.push(
        `${event.effectiveDirective || event.violatedDirective} ${event.blockedURI}`,
      );
    });
  });
  const fontResponses: Array<{ url: string; contentType: string; status: number }> = [];
  page.on("response", (response) => {
    if (response.url().endsWith(".woff2")) {
      fontResponses.push({
        url: response.url(),
        contentType: response.headers()["content-type"] ?? "",
        status: response.status(),
      });
    }
  });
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

    // Brand foundation: the real UI loads self-hosted woff2 fonts with no CSP
    // violations, uses the brand faces, and marks localhost in the shell.
    await expect(page.getByTestId("sign-in-button")).toBeVisible({ timeout: 15_000 });
    if (parsed.hostname === "localhost") {
      await expect(page.getByTestId("local-badge")).toBeVisible();
    }
    const fontFamilies = await page.evaluate(() => ({
      brand: getComputedStyle(document.querySelector(".app-brand h1") as HTMLElement).fontFamily,
      headline: getComputedStyle(document.querySelector(".sign-in-headline") as HTMLElement).fontFamily,
      body: getComputedStyle(document.body).fontFamily,
    }));
    expect(fontFamilies.brand).toContain("Big Shoulders Stencil Display");
    expect(fontFamilies.headline).toContain("Big Shoulders Stencil Display");
    expect(fontFamilies.body).toContain("Atkinson Hyperlegible");

    const fontCheck = await page.evaluate(async () => {
      const loads = await Promise.all([
        document.fonts.load('700 40px "Big Shoulders Stencil Display"', "Merge Checkers Sign in"),
        document.fonts.load('700 32px "Big Shoulders Display"', "Heading"),
        document.fonts.load('400 16px "Atkinson Hyperlegible"', "Body text"),
        document.fonts.load('600 14px "JetBrains Mono"', "abc123"),
      ]);
      await document.fonts.ready;
      const faces = Array.from(document.fonts).map((face) => ({
        family: face.family.replace(/^"|"$/g, ""),
        status: face.status,
      }));
      const target = window as unknown as { __mcCspViolations: string[] };
      return {
        loadedCounts: loads.map((list) => list.length),
        faces,
        cspViolations: target.__mcCspViolations,
      };
    });
    for (const count of fontCheck.loadedCounts) {
      expect(count).toBeGreaterThanOrEqual(1);
    }
    for (const family of [
      "Big Shoulders Stencil Display",
      "Big Shoulders Display",
      "Atkinson Hyperlegible",
      "JetBrains Mono",
    ]) {
      const matching = fontCheck.faces.filter((face) => face.family === family);
      expect(matching.length, family).toBeGreaterThan(0);
      expect(matching.some((face) => face.status === "loaded"), family).toBe(true);
    }
    expect(fontCheck.cspViolations).toEqual([]);
    expect(fontResponses.length).toBeGreaterThanOrEqual(5);
    for (const font of fontResponses) {
      expect(font.status).toBe(200);
      expect(font.contentType).toBe("font/woff2");
      const fontURL = new URL(font.url);
      expect(fontURL.origin).toBe(parsed.origin);
      expect(fontURL.pathname.startsWith("/assets/")).toBe(true);
      expect(fontURL.pathname).toMatch(/\.woff2$/);
    }
  } else {
    expect(headers["content-type"] ?? "").toContain("application/problem+json");
    expect(headers["cache-control"]).toBe("no-store");
    const problem = (await response.json()) as { status?: number; code?: string };
    expect(problem.status).toBe(503);
    expect(problem.code).toBe("ui_not_built");
  }
});
