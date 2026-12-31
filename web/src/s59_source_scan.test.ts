import { readdirSync, readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { parseRoute } from "./routes";

const SRC_ROOT = fileURLToPath(new URL(".", import.meta.url));
const WEB_ROOT = fileURLToPath(new URL("..", import.meta.url));
const REPO_ROOT = fileURLToPath(new URL("../..", import.meta.url));

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const info = statSync(full);
    if (info.isDirectory()) {
      out.push(...sourceFiles(full));
      continue;
    }
    if (!/\.(ts|tsx|css)$/.test(entry)) {
      continue;
    }
    if (/\.test\.(ts|tsx)$/.test(entry) || entry === "schema.d.ts") {
      continue;
    }
    out.push(full);
  }
  return out;
}

describe("S-59-2 text-only safety and dependency rules", () => {
  it("keeps source free of HTML sinks, inline styles, eval and browser storage secrets", () => {
    const files = sourceFiles(SRC_ROOT);
    expect(files.length).toBeGreaterThan(0);
    const forbidden: Array<[string, RegExp]> = [
      ["dangerouslySetInnerHTML", /dangerouslySetInnerHTML/],
      ["innerHTML", /\binnerHTML\b/],
      ["outerHTML", /\bouterHTML\b/],
      ["document.write", /\bdocument\s*\.\s*write\s*\(/],
      ["eval", /\beval\s*\(/],
      ["new Function", /\bnew\s+Function\b/],
      ["inline style attribute", /\bstyle\s*=/],
      ["import.meta.env", /import\.meta\.env/],
      ["localStorage", /\blocalStorage\b/],
      ["document.cookie", /\bdocument\s*\.\s*cookie\b/],
      ["javascript URL", /javascript\s*:/i],
      ["data URL", /data\s*:\s*text\/html/i],
      ["console output", /\bconsole\s*\./],
    ];
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      for (const [name, pattern] of forbidden) {
        expect(pattern.test(text), `${relative(SRC_ROOT, file)} contains ${name}`).toBe(false);
      }
    }
    // The typed client is the only place that calls fetch.
    for (const file of files) {
      if (relative(SRC_ROOT, file) === "api/client.ts") {
        continue;
      }
      expect(/\bfetch\s*\(/.test(readFileSync(file, "utf8")), relative(SRC_ROOT, file)).toBe(false);
    }
    // localStorage appears nowhere in the web source either.
    for (const file of sourceFiles(SRC_ROOT)) {
      expect(readFileSync(file, "utf8")).not.toContain("localStorage");
    }
  });

  it("keeps exactly react and react-dom as runtime dependencies", () => {
    const pkg = JSON.parse(readFileSync(join(WEB_ROOT, "package.json"), "utf8")) as {
      dependencies?: Record<string, string>;
    };
    expect(Object.keys(pkg.dependencies ?? {}).sort()).toEqual(["react", "react-dom"]);
  });

  it("keeps index.html and the CSP free of inline scripts and styles", () => {
    const indexHtml = readFileSync(join(WEB_ROOT, "index.html"), "utf8");
    expect(indexHtml).toContain('<script type="module" src="/src/main.tsx"></script>');
    expect(indexHtml).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/i);
    expect(indexHtml).not.toMatch(/<style\b/i);
    expect(indexHtml).not.toMatch(/\sstyle=/i);
    expect(indexHtml).not.toMatch(/\son[a-z]+\s*=/i);

    const handler = readFileSync(join(REPO_ROOT, "internal/webui/handler.go"), "utf8");
    expect(handler).toContain('const ContentSecurityPolicy = "default-src \'self\'; frame-ancestors \'none\'"');
    expect(handler).not.toContain("unsafe-inline");
  });
});

describe("S-125-3 policy editor safety guards", () => {
  it("keeps the editor, form mapping and validator free of browser storage, console and direct fetch", () => {
    for (const file of [
      "screens/PolicyEdit.tsx",
      "policy/form.ts",
      "policy/validate.ts",
    ]) {
      const text = readFileSync(join(SRC_ROOT, file), "utf8");
      for (const [name, pattern] of [
        ["sessionStorage", /\bsessionStorage\b/],
        ["localStorage", /\blocalStorage\b/],
        ["document.cookie", /\bdocument\s*\.\s*cookie\b/],
        ["console", /\bconsole\s*\./],
        ["window.history", /\bhistory\s*\./],
        ["window.location", /\blocation\s*\./],
        ["fetch", /\bfetch\s*\(/],
        ["dangerouslySetInnerHTML", /dangerouslySetInnerHTML/],
        ["innerHTML", /\binnerHTML\b/],
        ["eval", /\beval\s*\(/],
      ] as const) {
        expect(pattern.test(text), `${file} contains ${name}`).toBe(false);
      }
    }
  });

  it("adds only the protected /policy/edit route for the policy editor", () => {
    expect(parseRoute("/policy")).toEqual({ kind: "policy" });
    expect(parseRoute("/policy/edit")).toEqual({ kind: "policy-edit" });
    for (const path of [
      "/policy/edit/",
      "/policy/editor",
      "/policy/new",
      "/policy/edit/person",
      "/policy/edit/key",
    ]) {
      expect(parseRoute(path), path).toEqual({ kind: "not-found" });
    }
    expect(readFileSync(join(SRC_ROOT, "testids.ts"), "utf8")).toContain(
      'policyEditSubmitButton: "policy-edit-submit-button"',
    );
  });
});

describe("S-259 V6b setup screen safety guards", () => {
  it("keeps the create-organization and setup screens free of storage, console, cookies, history, location and fetch", () => {
    for (const file of [
      "screens/CreateOrganization.tsx",
      "screens/Setup.tsx",
      "setup/steps.ts",
      "setup/doctor.ts",
      "setup/enforce.ts",
      "policy/setup.ts",
      "components/KeyType.tsx",
      "components/StarterSummary.tsx",
    ]) {
      const text = readFileSync(join(SRC_ROOT, file), "utf8");
      for (const [name, pattern] of [
        ["sessionStorage", /\bsessionStorage\b/],
        ["localStorage", /\blocalStorage\b/],
        ["document.cookie", /\bdocument\s*\.\s*cookie\b/],
        ["console", /\bconsole\s*\./],
        ["window.history", /\bhistory\s*\./],
        ["window.location", /\blocation\s*\./],
        ["fetch", /\bfetch\s*\(/],
        ["dangerouslySetInnerHTML", /dangerouslySetInnerHTML/],
        ["innerHTML", /\binnerHTML\b/],
        ["eval", /\beval\s*\(/],
      ] as const) {
        expect(pattern.test(text), `${file} contains ${name}`).toBe(false);
      }
    }
  });

  it("adds the protected /setup route without query strings", () => {
    expect(parseRoute("/setup")).toEqual({ kind: "setup" });
    expect(parseRoute("/setup?x=1")).toEqual({ kind: "not-found" });
    expect(parseRoute("/create-organization?code=1")).toEqual({ kind: "not-found" });
  });
});

describe("S-126-3 key invite and revoke UI safety guards", () => {
  it("keeps invite and revoke screens free of storage, console, cookie and history writes", () => {
    for (const file of [
      "screens/Proposal.tsx",
      "screens/Keys.tsx",
      "lib/addkey.ts",
      "lib/useAddKey.ts",
      "lib/useKeyList.ts",
      "components/AddKeyDialog.tsx",
      "components/AddKeyStatus.tsx",
      "screens/People.tsx",
      "components/ChangePeople.tsx",
      "components/ChangeBox.tsx",
      "components/ChangeConfirmation.tsx",
      "components/ChangeRisks.tsx",
      "lib/changestate.ts",
      "lib/changewords.ts",
      "lib/policyleaves.ts",
      "components/CopyField.tsx",
      "components/RevokeKeyDialog.tsx",
    ]) {
      const text = readFileSync(join(SRC_ROOT, file), "utf8");
      for (const [name, pattern] of [
        ["sessionStorage", /\bsessionStorage\b/],
        ["localStorage", /\blocalStorage\b/],
        ["document.cookie", /\bdocument\s*\.\s*cookie\b/],
        ["console", /\bconsole\s*\./],
        ["window.history", /\bhistory\s*\./],
        ["window.location", /\blocation\s*\./],
      ] as const) {
        expect(pattern.test(text), `${file} contains ${name}`).toBe(false);
      }
    }
  });

  it("adds no new UI routes for invite creation or key revocation", () => {
    for (const path of [
      "/keys/revoke",
      "/keys/abc/revoke",
      "/enroll/invites",
      "/people/add",
      "/people/invite",
    ]) {
      expect(parseRoute(path), path).toEqual({ kind: "not-found" });
    }
    expect(parseRoute("/keys")).toEqual({ kind: "keys" });
    expect(parseRoute("/proposals/prp_" + "a".repeat(32))).toEqual({
      kind: "proposal",
      id: "prp_" + "a".repeat(32),
    });
  });
});

describe("S-258 V3 PR screens safety guards", () => {
  it("keeps the new screens, hooks and components free of storage, console, cookie, history, location and fetch", () => {
    for (const file of [
      "screens/ReleaseRequest.tsx",
      "screens/PRDetail.tsx",
      "screens/PullRequests.tsx",
      "screens/Proposal.tsx",
      "screens/People.tsx",
      "components/ChangePeople.tsx",
      "components/ChangeBox.tsx",
      "components/ChangeConfirmation.tsx",
      "components/ChangeRisks.tsx",
      "lib/changestate.ts",
      "lib/changewords.ts",
      "lib/policyleaves.ts",
      "components/PersonPicker.tsx",
      "components/RevokeKeyDialog.tsx",
      "components/DiffView.tsx",
      "components/CodeText.tsx",
      "components/DecisionBox.tsx",
      "components/PRState.tsx",
      "components/Words.tsx",
      "lib/decisionbox.ts",
      "components/KeyConfirmation.tsx",
      "components/ReleaseConfirmation.tsx",
      "components/SignedFields.tsx",
      "components/SignPanel.tsx",
      "components/PRRow.tsx",
      "components/LiveStatus.tsx",
      "screens/Overview.tsx",
      "lib/overview.ts",
      "lib/activity.ts",
      "lib/useOverview.ts",
      "lib/useEvents.ts",
      "lib/usePRList.ts",
      "lib/usePeopleNames.ts",
      "lib/releasefacts.ts",
      "lib/releasewords.ts",
      "lib/signing.ts",
      "lib/useReleaseSigning.ts",
      "lib/diff.ts",
      "lib/keystate.ts",
      "lib/prcontent.ts",
      "lib/prwords.ts",
      "lib/prlist.ts",
      "lib/prpaths.ts",
      "lib/text.ts",
      "policy/people.ts",
    ]) {
      let text = readFileSync(join(SRC_ROOT, file), "utf8");
      if (file === "screens/PRDetail.tsx") {
        // getPR's own `history` field, not window.history.
        text = text.replace(/\bdetail\.history\b/g, "detail.decisions");
      }
      for (const [name, pattern] of [
        ["sessionStorage", /\bsessionStorage\b/],
        ["localStorage", /\blocalStorage\b/],
        ["document.cookie", /\bdocument\s*\.\s*cookie\b/],
        ["console", /\bconsole\s*\./],
        ["window.history", /\bhistory\s*\./],
        ["window.location", /\blocation\s*\./],
        ["fetch", /\bfetch\s*\(/],
        ["dangerouslySetInnerHTML", /dangerouslySetInnerHTML/],
        ["innerHTML", /\binnerHTML\b/],
        ["eval", /\beval\s*\(/],
        ["inline style", /\bstyle\s*=/],
      ] as const) {
        expect(pattern.test(text), `${file} contains ${name}`).toBe(false);
      }
    }
  });

  it("keeps event payloads out of the UI and EventSource same-origin", () => {
    const useEvents = readFileSync(join(SRC_ROOT, "lib/useEvents.ts"), "utf8");
    expect(useEvents).toContain("client.eventsUrl(after)");
    expect(useEvents).not.toMatch(/JSON\.parse\(data\)[\s\S]{0,200}payload/);
    const client = readFileSync(join(SRC_ROOT, "api/client.ts"), "utf8");
    expect(client).toContain("eventsUrl(after: number): string");
    expect(client).toContain("return `${this.baseUrl}/events?after=${cursor}`;");
  });
});
