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
  // The harness opens /sign-in on an unclaimed gate; treat the gate as already
  // set up so the sign-in screen stays on screen (S-259 routing).
  await page.route("**/v1/setup", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ setup_required: false }),
    });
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
        document.fonts.load('800 40px "Big Shoulders Stencil Display"', "Merge Checkers Sign in"),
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

    // Font weights and page-title-only display face match the approved mockup.
    const brandWeights = await page.evaluate(() => ({
      wordmark: getComputedStyle(document.querySelector(".app-brand h1") as HTMLElement).fontWeight,
      headline: getComputedStyle(document.querySelector(".sign-in-headline") as HTMLElement).fontWeight,
      headlineFamily: getComputedStyle(document.querySelector(".sign-in-headline") as HTMLElement).fontFamily,
    }));
    expect(brandWeights.wordmark).toBe("800");
    expect(brandWeights.headline).toBe("800");
    expect(brandWeights.headlineFamily).toContain("Big Shoulders Stencil Display");

    // The built binary serves the OFL license texts alongside the fonts.
    const licenseResponse = await page.request.get(
      new URL("/assets/licenses/OFL-AtkinsonHyperlegible.txt", parsed).toString(),
    );
    expect(licenseResponse.status()).toBe(200);
    expect(licenseResponse.headers()["content-type"] ?? "").toContain("text/plain");
    expect(await licenseResponse.text()).toContain("SIL Open Font License");

    // Mock a signed-in session for layout checks that need a table and the
    // exact signed-action field names (the real stack session is anonymous).
    const session = {
      person: {
        person_id: "per_" + "a".repeat(32),
        github_login: "alice",
        github_id: 42,
        roles: ["admin"],
      },
      expires_at: "2026-12-27T23:00:00Z",
      org: "acme",
    };
    const heldItem = {
      owner: "acme",
      repo: "storefront",
      number: 7,
      title: "Update storefront workflow",
      passes: false,
      decision: {
        decision_id: "d".repeat(64),
        head_sha: "1".repeat(40),
        base_sha: "2".repeat(40),
        policy_hash: "p".repeat(64),
        class: "ordinary",
        status: "held",
        complete: true,
        valid: true,
        opened_seq: 12,
        recorded_seq: 15,
        verdicts: [{ check: "ci-workflow-edits", kind: "deny" }],
      },
    };
    const proposalId = "prp_" + "c".repeat(32);
    const proposal = {
      proposal_id: proposalId,
      action: {
        action: "key.enroll",
        org: "acme",
        base_policy_hash: "b".repeat(64),
        applies_at: 1800000000,
        nonce: "n".repeat(43),
        expires: 1800086400,
        person_id: "per_" + "a".repeat(32),
      },
      digest: "A".repeat(43),
      display: 'Settings or key change proposal.\n\naction: "key.enroll"\norg: "acme"\n',
      base_policy_hash: "b".repeat(64),
      applies_at: "2027-01-15T08:00:00Z",
      expires_at: "2027-01-16T08:00:00Z",
      created_at: "2026-12-21T12:00:00Z",
      status: "pending",
      approvals: [],
      quorum: { required_people: 1, approved_people: 0, satisfied: false },
      approve_url: `/proposals/${proposalId}`,
      effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
    };
    await page.route("**/v1/session", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(session),
      });
    });
    await page.route("**/v1/prs*", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ items: [heldItem], next_cursor: null }),
      });
    });
    await page.route(`**/v1/proposals/${proposalId}`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(proposal),
      });
    });
    await page.route("**/v1/keys", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ items: [] }),
      });
    });
    const policyView = {
      policy: {
        checks: [
          { id: "ci-workflow-edits", mode: "required", weight: 1, class_weights: null },
          {
            id: "first-check",
            mode: "required",
            weight: 1,
            class_weights: { privileged: 2 },
            kind: "llm",
            llm: {
              prompt: "Review this diff.",
              model: "m",
              max_input_bytes: 4096,
              max_output_tokens: 512,
              max_cost_micros: 5000,
              timeout_seconds: 30,
              rate_limit: { runs: 2, window_seconds: 60 },
              spend_cap: { micros: 100000, window_seconds: 3600 },
              fallback: true,
            },
          },
        ],
        thresholds: {
          ordinary: { hold: 1, pass: 2 },
          sensitive: { hold: 1, pass: 2 },
          privileged: { hold: 1, pass: 4 },
        },
        release: {
          required: 1,
          approvers: [session.person.person_id],
          allow_initiators: true,
          allow_synced_passkeys: true,
          aaguids: null,
        },
        class_paths: { sensitive: ["payments"], privileged: [".github/workflows"] },
        repos: ["acme/app"],
        governance: {
          admins: [session.person.person_id],
          admin_quorum: 1,
          enrollment_delay_seconds: 3600,
          change_delay_seconds: 0,
          person_add_rounds: 2,
        },
        models: {
          m: {
            provider: "anthropic",
            model: "claude-example",
            base_url: "https://api.example.com/v1",
            key_name: "worker_key",
            price: { input_micros_per_mtok: 3, output_micros_per_mtok: 15 },
            limits: { context_tokens: 200000, max_output_tokens: 8192 },
            capability: {
              v: 1,
              structured_output_tier: 2,
              reasoning_output: { think_tags: true, reasoning_content: false },
              refusals: "error",
            },
          },
        },
      },
      policy_hash: "a".repeat(64),
      policy_seq: 7,
    };
    await page.route("**/v1/policy", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(policyView),
      });
    });

    // B1: exact signed-action field names stay lower-case on screen, including
    // their computed text-transform; the display face is only on the page title.
    await page.goto(new URL(`/proposals/${proposalId}`, parsed).toString(), {
      waitUntil: "domcontentloaded",
    });
    await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
    const fieldNames = page.locator("table.action-fields th[scope=row]");
    // The proposal test id is also on the loading screen, so wait for the
    // loaded fields before the one-shot reads below.
    await expect(fieldNames.filter({ hasText: /^base_policy_hash$/ })).toBeVisible({
      timeout: 15_000,
    });
    const renderedNames = (await fieldNames.allInnerTexts()).map((text) => text.trim());
    expect(renderedNames).toContain("base_policy_hash");
    expect(renderedNames).toContain("applies_at");
    expect(renderedNames).not.toContain("BASE_POLICY_HASH");
    const basePolicyHeader = fieldNames.filter({ hasText: /^base_policy_hash$/ });
    await expect(basePolicyHeader).toHaveCount(1);
    expect(await basePolicyHeader.evaluate((el) => getComputedStyle(el).textTransform)).toBe("none");
    const headingFaces = await page.evaluate(() => {
      const title = document.querySelector(".screen-heading h2") as HTMLElement;
      const section = document.querySelector(".detail-section h3") as HTMLElement;
      return {
        titleFamily: getComputedStyle(title).fontFamily,
        titleWeight: getComputedStyle(title).fontWeight,
        sectionFamily: getComputedStyle(section).fontFamily,
      };
    });
    expect(headingFaces.titleFamily).toContain("Big Shoulders Display");
    expect(headingFaces.titleWeight).toBe("700");
    expect(headingFaces.sectionFamily).not.toContain("Big Shoulders Display");
    expect(headingFaces.sectionFamily).toContain("Atkinson Hyperlegible");

    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto(new URL("/holds", parsed).toString(), { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("holds-table")).toBeVisible({ timeout: 15_000 });
    expect(
      await page.locator(".app-rail").evaluate((el) => Math.round(el.getBoundingClientRect().width)),
    ).toBe(208);

    // B2: at 390 px the page itself does not overflow sideways; the table
    // scrolls inside its wrapper.
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(page.getByTestId("holds-table")).toBeVisible({ timeout: 15_000 });
    const overflow = await page.evaluate(() => ({
      innerWidth: window.innerWidth,
      docWidth: document.documentElement.scrollWidth,
      bodyWidth: document.body.scrollWidth,
    }));
    expect(overflow.innerWidth).toBe(390);
    expect(overflow.docWidth).toBeLessThanOrEqual(overflow.innerWidth);
    expect(overflow.bodyWidth).toBeLessThanOrEqual(overflow.innerWidth);

    // Person menu closes on navigation, Escape and outside pointer down.
    const menu = page.locator("details.person-menu");
    await menu.locator("summary").click();
    expect(await menu.evaluate((el) => (el as HTMLDetailsElement).open)).toBe(true);
    await menu.getByTestId("my-keys-link").click();
    await expect(page).toHaveURL(new URL("/keys", parsed).toString());
    expect(await menu.evaluate((el) => (el as HTMLDetailsElement).open)).toBe(false);
    await expect(page.getByTestId("keys-empty")).toBeVisible({ timeout: 15_000 });
    await menu.locator("summary").click();
    await page.keyboard.press("Escape");
    expect(await menu.evaluate((el) => (el as HTMLDetailsElement).open)).toBe(false);
    await menu.locator("summary").click();
    await page.locator(".app-main").click({ position: { x: 5, y: 5 } });
    expect(await menu.evaluate((el) => (el as HTMLDetailsElement).open)).toBe(false);

    // B3: the policy editor error summary stacks its message above the list
    // at narrow width instead of splitting into two flex columns.
    await page.goto(new URL("/policy/edit", parsed).toString(), {
      waitUntil: "domcontentloaded",
    });
    await expect(page.getByTestId("policy-edit")).toBeVisible({ timeout: 15_000 });
    await page.getByTestId("policy-edit-repos-text").fill("acme/app\nbrokenrepo");
    await page.getByTestId("policy-edit-submit-button").click();
    const summary = page.getByTestId("policy-edit-error-summary");
    await expect(summary).toBeVisible({ timeout: 15_000 });
    const summaryLayout = await summary.evaluate((el) => {
      const paragraph = el.querySelector("p") as HTMLElement;
      const list = el.querySelector("ul") as HTMLElement;
      const pRect = paragraph.getBoundingClientRect();
      const ulRect = list.getBoundingClientRect();
      return {
        display: getComputedStyle(el).display,
        pBottom: pRect.bottom,
        ulTop: ulRect.top,
        pLeft: pRect.left,
        ulLeft: ulRect.left,
      };
    });
    expect(summaryLayout.display).toBe("block");
    expect(summaryLayout.ulTop).toBeGreaterThanOrEqual(summaryLayout.pBottom - 1);
    expect(Math.abs(summaryLayout.ulLeft - summaryLayout.pLeft)).toBeLessThanOrEqual(1);

    // Every mocked screen stayed within the policy too.
    const finalViolations = await page.evaluate(
      () => (window as unknown as { __mcCspViolations: string[] }).__mcCspViolations,
    );
    expect(finalViolations).toEqual([]);
  } else {
    expect(headers["content-type"] ?? "").toContain("application/problem+json");
    expect(headers["cache-control"]).toBe("no-store");
    const problem = (await response.json()) as { status?: number; code?: string };
    expect(problem.status).toBe(503);
    expect(problem.code).toBe("ui_not_built");
  }
});
