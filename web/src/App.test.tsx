import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import App, { homeRouteKind, isGateClaimed, needsSetupStatus, shellLocked } from "./App";

describe("S-51-4 scaffold shell", () => {
  it("renders the minimal shell without inline styles", () => {
    const html = renderToStaticMarkup(<App />);
    expect(html).toContain("<h1>Merge Checkers</h1>");
    expect(html).not.toContain("style=");
  });

  it("keeps index.html free of inline scripts and styles for the CSP", () => {
    const indexHtml = readFileSync(fileURLToPath(new URL("../index.html", import.meta.url)), "utf8");
    expect(indexHtml).toContain('<script type="module" src="/src/main.tsx"></script>');
    expect(indexHtml).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/i);
    expect(indexHtml).not.toMatch(/<style\b/i);
    expect(indexHtml).not.toMatch(/\sstyle=/i);
  });
});

describe("S-59-1 app shell and public/protected routing", () => {
  const session = {
    org: "acme",
    person: {
      person_id: "per_" + "a".repeat(32),
      github_login: "alice",
      github_id: 42,
      roles: ["admin" as const],
    },
    expires_at: "2026-12-21T00:00:00Z",
  };

  it("shows the product shell with nav, login and sign out when signed in", () => {
    const html = renderToStaticMarkup(<App initialPath="/keys" initialSession={session} />);
    expect(html).toContain("<h1>Merge Checkers</h1>");
    expect(html).toContain("My keys");
    expect(html).toContain('data-testid="signed-in-user"');
    expect(html).toContain("alice");
    expect(html).toContain('data-testid="sign-out-button"');
    expect(html).toContain("Loading keys");
    expect(html).toContain('data-testid="keys-loading"');
    expect(html).not.toContain('data-testid="keys"');
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("renders sign-in for a protected route when signed out", () => {
    const html = renderToStaticMarkup(<App initialPath="/keys" initialSession={null} />);
    expect(html).toContain('data-testid="sign-in-button"');
    expect(html).not.toContain('data-testid="keys-table"');
  });

  it("serves public sign-in and enroll routes without a session", () => {
    const signIn = renderToStaticMarkup(<App initialPath="/sign-in" initialSession={null} />);
    expect(signIn).toContain('data-testid="sign-in-button"');

    const enroll = renderToStaticMarkup(
      <App initialPath="/enroll" initialSession={null} hash="" storage={null} />,
    );
    expect(enroll).toContain('data-testid="enroll-invalid"');

    const enrollWithToken = renderToStaticMarkup(
      <App
        initialPath="/enroll"
        initialSession={null}
        hash={`#token=${"A".repeat(43)}`}
        storage={null}
      />,
    );
    expect(enrollWithToken).toContain('data-testid="enroll-github-button"');
    expect(enrollWithToken).not.toContain("A".repeat(43));

    const setupCode = "ABCD-EFGH-JKMN-PQRS-TVWX";
    const createOrg = renderToStaticMarkup(
      <App
        initialPath="/create-organization"
        initialSession={null}
        hash={`#code=${setupCode}`}
        storage={null}
      />,
    );
    expect(createOrg).toContain('data-testid="create-org"');
    expect(createOrg).toContain('data-testid="create-org-code-input"');
    expect(createOrg).not.toContain(setupCode);
    expect(createOrg).not.toContain("ABCDEFGHJKMNPQRSTVWX");
  });

  it("shows a plain not-found and the PR 2 and PR 3 screens", () => {
    const notFound = renderToStaticMarkup(<App initialPath="/nope" initialSession={null} />);
    expect(notFound).toContain('data-testid="not-found"');
    expect(notFound).not.toContain('data-testid="sign-in-button"');

    const holds = renderToStaticMarkup(<App initialPath="/holds" initialSession={session} />);
    expect(holds).toContain("Pull requests");
    expect(holds).toContain("Loading pull requests that need a release");
    expect(holds).toContain('data-testid="holds-loading"');
    expect(holds).not.toContain('data-testid="holds"');
    expect(holds).not.toContain("not-built");

    const policy = renderToStaticMarkup(<App initialPath="/policy" initialSession={session} />);
    expect(policy).not.toContain('data-testid="policy"');
    expect(policy).toContain('data-testid="policy-loading"');
    expect(policy).toContain("Loading rules");
    expect(policy).not.toContain("not-built");

    const pr = renderToStaticMarkup(<App initialPath="/prs/acme/app/1" initialSession={session} />);
    expect(pr).not.toContain('data-testid="pr-detail"');
    expect(pr).toContain('data-testid="pr-detail-loading"');
    expect(pr).toContain("Loading pull request");
    expect(pr).not.toContain("not-built");

    const release = renderToStaticMarkup(
      <App initialPath={`/release-requests/rrq_${"a".repeat(32)}`} initialSession={session} />,
    );
    expect(release).not.toContain('data-testid="release-request"');
    expect(release).toContain('data-testid="release-request-loading"');
    expect(release).toContain("Loading release request");
    expect(release).not.toContain("not-built");

    const proposal = renderToStaticMarkup(
      <App initialPath={`/proposals/prp_${"a".repeat(32)}`} initialSession={session} />,
    );
    expect(proposal).not.toContain('data-testid="proposal"');
    expect(proposal).toContain('data-testid="proposal-loading"');
    expect(proposal).toContain("Loading proposal");
    expect(proposal).not.toContain("not-built");
  });

  it("shows the Home, Pull requests, Rules, Status and Activity log navigation links and renders Home at /", () => {
    const html = renderToStaticMarkup(<App initialPath="/keys" initialSession={session} />);
    expect(html).toContain('href="/"');
    expect(html).toContain("Home</a>");
    expect(html).toContain('href="/holds"');
    expect(html).toContain("Pull requests");
    expect(html).not.toContain("All PRs");
    expect(html).not.toContain('href="/prs"');
    expect(html).toContain('href="/policy"');
    expect(html).toContain("Rules</a>");
    expect(html).toContain('href="/posture"');
    expect(html).toContain("Status</a>");
    expect(html).toContain('href="/audit"');
    expect(html).toContain("Activity log</a>");
    expect(html.indexOf('href="/"')).toBeLessThan(html.indexOf('href="/holds"'));
    expect(html.indexOf('href="/posture"')).toBeLessThan(html.indexOf('href="/audit"'));
    expect(html.indexOf('href="/audit"')).toBeLessThan(html.indexOf('href="/keys"'));
    const home = renderToStaticMarkup(<App initialPath="/" initialSession={session} />);
    expect(home).not.toContain("Redirecting…");
    expect(home).toContain('data-testid="overview-loading"');
    expect(home).not.toContain('data-testid="overview"');
  });

  it("renders the protected PRs route and gates it behind sign-in", () => {
    const signedIn = renderToStaticMarkup(<App initialPath="/prs" initialSession={session} />);
    expect(signedIn).not.toContain('data-testid="prs"');
    expect(signedIn).toContain('data-testid="prs-loading"');
    expect(signedIn).toContain("All pull requests that have a gate decision");
    expect(signedIn).toContain("Loading pull requests");
    expect(signedIn).not.toContain("not-built");

    const signedOut = renderToStaticMarkup(<App initialPath="/prs" initialSession={null} />);
    expect(signedOut).toContain('data-testid="sign-in-button"');
    expect(signedOut).not.toContain('data-testid="prs-table"');
  });

  it("renders the protected Posture route and gates it behind sign-in", () => {
    const signedIn = renderToStaticMarkup(<App initialPath="/posture" initialSession={session} />);
    expect(signedIn).not.toContain('data-testid="posture"');
    expect(signedIn).toContain('data-testid="posture-loading"');
    expect(signedIn).toContain("Loading status");
    expect(signedIn).not.toContain("not-built");

    const signedOut = renderToStaticMarkup(<App initialPath="/posture" initialSession={null} />);
    expect(signedOut).toContain('data-testid="sign-in-button"');
    expect(signedOut).not.toContain('data-testid="posture-checks"');
  });

  it("renders the protected Audit route and gates it behind sign-in", () => {
    const signedIn = renderToStaticMarkup(<App initialPath="/audit" initialSession={session} />);
    expect(signedIn).not.toContain('data-testid="audit"');
    expect(signedIn).toContain('data-testid="audit-loading"');
    expect(signedIn).toContain("Loading the activity log");
    expect(signedIn).not.toContain("not-built");

    const signedOut = renderToStaticMarkup(<App initialPath="/audit" initialSession={null} />);
    expect(signedOut).toContain('data-testid="sign-in-button"');
    expect(signedOut).not.toContain('data-testid="audit-table"');
  });

  it("renders the protected policy editor route and gates it behind sign-in", () => {
    const signedIn = renderToStaticMarkup(<App initialPath="/policy/edit" initialSession={session} />);
    expect(signedIn).not.toContain('data-testid="policy-edit"');
    expect(signedIn).toContain('data-testid="policy-edit-loading"');
    expect(signedIn).toContain("Loading the rules editor");
    expect(signedIn).not.toContain("not-built");

    const signedOut = renderToStaticMarkup(<App initialPath="/policy/edit" initialSession={null} />);
    expect(signedOut).toContain('data-testid="sign-in-button"');
    expect(signedOut).not.toContain('data-testid="policy-edit-form"');
  });

  it("guards shell route and sign-out changes while an invite is in flight", () => {
    expect(shellLocked(true)).toBe(true);
    expect(shellLocked(false)).toBe(false);
  });

  it("fetches setup status for create-organization while signed in and never leaves / stuck on Redirecting", () => {
    expect(needsSetupStatus("create-organization", false, false)).toBe(true);
    expect(needsSetupStatus("create-organization", false, true)).toBe(true);
    expect(needsSetupStatus("home", false, false)).toBe(true);
    expect(needsSetupStatus("home", false, true)).toBe(false);
    expect(needsSetupStatus("keys", true, false)).toBe(true);
    expect(needsSetupStatus("keys", true, true)).toBe(false);
    // The GitHub callback asks only when it is finishing a setup code.
    expect(needsSetupStatus("enroll-callback", false, false, true)).toBe(true);
    expect(needsSetupStatus("enroll-callback", false, false)).toBe(false);

    expect(homeRouteKind("error", false, false)).toBe("session-error");
    expect(homeRouteKind("error", false, true)).toBe("session-error");
    expect(homeRouteKind("ready", false, true)).toBe("create-organization");
    expect(homeRouteKind("ready", false, false)).toBe("sign-in");
    expect(homeRouteKind("ready", true, false)).toBe("overview");
    expect(homeRouteKind("ready", true, false, true)).toBe("sign-in");
    expect(homeRouteKind("loading", true, false)).toBe("redirecting");
  });

  it("treats the gate as claimed only on a definite false", () => {
    expect(isGateClaimed(false)).toBe(true);
    expect(isGateClaimed(true)).toBe(false);
    expect(isGateClaimed(null)).toBe(false);
  });

  it("never renders the invite token from the fragment or attributes", () => {
    const token = "B".repeat(43);
    const html = renderToStaticMarkup(
      <App
        initialPath="/enroll"
        initialSession={null}
        hash={`#token=${token}`}
        storage={null}
      />,
    );
    expect(html).not.toContain(token);
  });
});
