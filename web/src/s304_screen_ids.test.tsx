/**
 * S-304: a screen's own test id is on the page only once its data is shown.
 * S-304-2 guards the source, S-304-1 renders every screen in its loading,
 * error and loaded/empty states, and S-304-3 checks refreshes that fail keep
 * the loaded screen on the page.
 */
import { findAll, byTestId, buttonNamed, click, miniDocument } from "./testing/miniDom";
import { FakeGate } from "./testing/gate";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join, relative } from "node:path";
import { act, type ComponentProps } from "react";
import { createRoot } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  ApiClient,
  CredentialSummary,
  Decision,
  PersonEntry,
  PolicyDocument,
  PolicyView,
  PRContent,
  PRDetail,
  PRSummary,
  Proposal,
  ReleaseRequest,
  Session,
} from "./api/client";
import type { WebAuthnClient } from "./auth/webauthn";
import firstPolicy from "./policy/firstPolicy.json";
import { TEST_IDS, screenTestId } from "./testids";
import { AuditScreen } from "./screens/Audit";
import { CreateOrganizationPage } from "./screens/CreateOrganization";
import { HoldsScreen } from "./screens/Holds";
import { KeysScreen } from "./screens/Keys";
import { OverviewScreen } from "./screens/Overview";
import { initialOverviewReads, type OverviewReads } from "./lib/useOverview";
import { PeopleScreen } from "./screens/People";
import { PolicyEditScreen } from "./screens/PolicyEdit";
import { PolicyScreen } from "./screens/Policy";
import { PostureScreen } from "./screens/Posture";
import { PRDetailScreen } from "./screens/PRDetail";
import { PRsScreen } from "./screens/PRs";
import { ProposalScreen } from "./screens/Proposal";
import { ReleaseRequestScreen } from "./screens/ReleaseRequest";
import { SetupScreen, type SetupScreenProps } from "./screens/Setup";

const SRC_ROOT = fileURLToPath(new URL(".", import.meta.url));

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const info = statSync(full);
    if (info.isDirectory()) {
      out.push(...sourceFiles(full));
      continue;
    }
    if (!/\.(ts|tsx)$/.test(entry)) {
      continue;
    }
    if (/\.test\.(ts|tsx)$/.test(entry) || entry === "schema.d.ts") {
      continue;
    }
    out.push(full);
  }
  return out;
}

function testIdEntries(): Map<string, string> {
  const text = readFileSync(join(SRC_ROOT, "testids.ts"), "utf8");
  const out = new Map<string, string>();
  for (const match of text.matchAll(/^\s{2}([A-Za-z0-9_]+):\s*"([^"]+)",$/gm)) {
    out.set(match[1]!, match[2]!);
  }
  return out;
}

function lineAt(text: string, index: number): number {
  return text.slice(0, index).split("\n").length;
}

interface ScreenUse {
  key: string;
  file: string;
  line: number;
}

describe("S-304-2 source guard: screen ids only once loaded", () => {
  it("puts every screen container id through screenTestId(…, loaded) with a loading id and view", () => {
    const problems: string[] = [];
    const entries = testIdEntries();
    const screenFiles = sourceFiles(join(SRC_ROOT, "screens"));
    const recorded: ScreenUse[] = [];
    const texts = new Map<string, string>();

    for (const full of screenFiles) {
      const rel = relative(SRC_ROOT, full);
      const text = readFileSync(full, "utf8");
      texts.set(rel, text);
      for (const match of text.matchAll(/<section\b[^>]*>/gs)) {
        const tag = match[0]!;
        const line = lineAt(text, match.index!);
        const classMatch = tag.match(/className\s*=\s*"([^"]*)"/);
        if (!classMatch || !classMatch[1]!.split(/\s+/).includes("screen")) {
          continue;
        }
        const idMatch = tag.match(
          /data-testid\s*=\s*(?:"([^"]*)"|'([^']*)'|\{((?:[^{}]|\{[^{}]*\})*)\})/,
        );
        if (!idMatch) {
          continue;
        }
        const literal = idMatch[1] ?? idMatch[2];
        const expr = idMatch[3];
        if (literal !== undefined) {
          problems.push(
            `${rel}:${line} puts screen id "${literal}" (string literal) on the screen container without screenTestId(…, loaded)`,
          );
          continue;
        }
        const helper = expr!.match(
          /^screenTestId\(\s*TEST_IDS\.([A-Za-z0-9_]+)\s*,\s*(.+)\s*\)$/s,
        );
        if (!helper) {
          const bare = expr!.match(/^\s*TEST_IDS\.([A-Za-z0-9_]+)\s*$/);
          const key = bare ? bare[1]! : expr!.trim();
          problems.push(
            `${rel}:${line} puts screen id "${key}" on the screen container without screenTestId(…, loaded)`,
          );
          continue;
        }
        const key = helper[1]!;
        const loaded = helper[2]!.trim();
        if (loaded === "true") {
          problems.push(
            `${rel}:${line} puts screen id "${key}" on the screen container with screenTestId(…, true)`,
          );
          continue;
        }
        recorded.push({ key, file: rel, line });
      }
    }

    expect(problems).toEqual([]);
    expect(recorded.length).toBeGreaterThan(0);
    const keys = [...new Set(recorded.map((use) => use.key))].sort();
    for (const key of keys) {
      const uses = recorded.filter((use) => use.key === key);
      const where = uses.map((use) => `${use.file}:${use.line}`).join(", ");
      const screenValue = entries.get(key);
      if (screenValue === undefined) {
        problems.push(`${where}: screen id "${key}" has no TEST_IDS.${key} entry`);
        continue;
      }
      const loadingKey = `${key}Loading`;
      const loadingValue = entries.get(loadingKey);
      if (loadingValue === undefined) {
        problems.push(
          `${where}: screen id "${key}" has no TEST_IDS.${loadingKey} entry (want "${screenValue}-loading")`,
        );
      } else if (loadingValue !== `${screenValue}-loading`) {
        problems.push(
          `${where}: TEST_IDS.${loadingKey} = "${loadingValue}", want "${screenValue}-loading" for screen id "${key}"`,
        );
      }
      const loadingPattern = new RegExp(
        `data-testid\\s*=\\s*\\{\\s*TEST_IDS\\.${loadingKey}\\s*\\}`,
      );
      if (![...texts.values()].some((text) => loadingPattern.test(text))) {
        problems.push(
          `${where}: screen id "${key}" has no loading view rendered with data-testid={TEST_IDS.${loadingKey}} under web/src/screens/`,
        );
      }
    }

    for (const full of sourceFiles(SRC_ROOT)) {
      const rel = relative(SRC_ROOT, full);
      if (rel === "testids.ts") {
        continue;
      }
      const text = readFileSync(full, "utf8");
      for (const key of keys) {
        const occurrence = new RegExp(`TEST_IDS\\.${key}(?![A-Za-z0-9_])`, "g");
        for (const match of text.matchAll(occurrence)) {
          const before = text.slice(0, match.index!).trimEnd();
          if (!before.endsWith("screenTestId(")) {
            const line = lineAt(text, match.index!);
            problems.push(
              `${rel}:${line} uses screen id TEST_IDS.${key} outside screenTestId(…, loaded)`,
            );
          }
        }
        const value = entries.get(key);
        if (value === undefined) {
          continue;
        }
        const escaped = value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const literal = new RegExp(
          `data-testid\\s*=\\s*(?:"${escaped}"|'${escaped}'|\\{\\s*["']${escaped}["']\\s*\\})`,
          "g",
        );
        for (const match of text.matchAll(literal)) {
          const line = lineAt(text, match.index!);
          problems.push(
            `${rel}:${line} puts screen id "${value}" as a string literal in data-testid`,
          );
        }
      }
    }

    expect(problems).toEqual([]);
  });

  it("hides a screen id until loaded", () => {
    expect(screenTestId(TEST_IDS.holds, false)).toBeUndefined();
    expect(screenTestId(TEST_IDS.holds, true)).toBe(TEST_IDS.holds);
    for (const key of ["holds", "prs", "keys", "people", "policy", "policyEdit", "posture", "audit", "prDetail", "releaseRequest", "proposal", "setup", "createOrg", "overview"] as const) {
      expect(screenTestId(TEST_IDS[key], false), key).toBeUndefined();
      expect(screenTestId(TEST_IDS[key], true), key).toBe(TEST_IDS[key]);
    }
  });
});

const NOW = Date.UTC(2026, 11, 27, 12);
const PERSON_ID = "per_" + "a".repeat(32);
const SESSION: Session = {
  org: "acme",
  person: { person_id: PERSON_ID, github_login: "alice", github_id: 42, roles: ["admin"] },
  expires_at: "2030-01-01T00:00:00Z",
};

function policyView(): PolicyView {
  return {
    policy: firstPolicy as unknown as PolicyDocument,
    policy_hash: "a".repeat(64),
    policy_seq: 4,
  };
}

function credential(overrides: Partial<CredentialSummary> = {}): CredentialSummary {
  return {
    credential_id: "KeyOne",
    person: { person_id: PERSON_ID, github_login: "alice" },
    algorithm: "ES256",
    aaguid: "01020304050607080102030405060708",
    backup_eligible: false,
    sign_count: 1,
    enrolled_at: "2026-12-20T12:00:00Z",
    usable_after: "2026-12-20T12:00:00Z",
    status: "active",
    revoked_at: null,
    ...overrides,
  };
}

const ALICE_PERSON: PersonEntry = {
  person_id: PERSON_ID,
  roles: ["admin"],
  added_at: "2026-12-26T12:00:00Z",
  github_login: "alice",
  github_id: 42,
  link_status: "linked",
  linked_at: "2026-12-26T12:00:00Z",
  added_by_proposal_id: null,
  open_invite_expires_at: null,
};

function heldPR(number = 7, title = "Edit CI"): PRSummary {
  return {
    owner: "acme",
    repo: "app",
    number,
    title,
    passes: false,
    decision: {
      deny_state: "none",
      decision_id: "d".repeat(64),
      head_sha: "1".repeat(40),
      base_sha: "2".repeat(40),
      base_ref: "main",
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
}

function decision(): Decision {
  return {
    denies: { state: "none", needed: 0, people: 0, items: [] },
    decision_id: "d".repeat(64),
    repo: "app",
    number: 7,
    head_sha: "1".repeat(40),
    base_sha: "2".repeat(40),
    base_ref: "main",
    policy_hash: "p".repeat(64),
    class: "ordinary",
    status: "held",
    complete: true,
    valid: true,
    opened_seq: 12,
    recorded_seq: 15,
    input_hash: "f".repeat(64),
    snapshot_seq: 3,
    passes: false,
    reasons: [],
    verdicts: [],
    settlement: null,
  };
}

function detail(): PRDetail {
  return {
    owner: "acme",
    repo: "app",
    number: 7,
    snapshot: {
      seq: 3,
      head_sha: "1".repeat(40),
      base_sha: "2".repeat(40),
      base_ref: "main",
      complete: true,
    },
    input: { input_hash: "f".repeat(64), readable: true, reasons: [] },
    current: true,
    decision: decision(),
    history: [],
    history_truncated: false,
    denies: { state: "none", needed: 0, people: 0, items: [] },
  };
}

function content(): PRContent {
  return {
    owner: "acme",
    repo: "app",
    number: 7,
    input_hash: "f".repeat(64),
    head: "1".repeat(40),
    base: "2".repeat(40),
    title: "Add workflow",
    body: "",
    title_truncated: false,
    body_truncated: false,
    diff: { state: "unavailable", text: "", truncated: false },
    runs: [],
  };
}

function releaseRequest(): ReleaseRequest {
  const id = "rrq_" + "c".repeat(32);
  return {
    release_request_id: id,
    action: {
      overrules: "",
      action: "release",
      org: "acme",
      repo: "app",
      pr: 7,
      head: "1".repeat(40),
      base: "2".repeat(40),
      base_ref: "main",
      decision: "d".repeat(64),
      policy_hash: "p".repeat(64),
      nonce: "n".repeat(43),
      expires: 1800000000,
    },
    digest: "A".repeat(43),
    display: 'release action\n  org: "acme"',
    approve_url: `/release-requests/${id}`,
    created_at: "2026-12-21T12:00:00Z",
    expires_at: "2027-01-15T08:00:00Z",
    status: "open",
    approvals: [],
    quorum: { required_people: 2, approved_people: 0, satisfied: false },
    overrules: [],
  };
}

function proposalFixture(): Proposal {
  const id = "prp_" + "c".repeat(32);
  return {
    proposal_id: id,
    action: {
      action: "key.enroll",
      org: "acme",
      base_policy_hash: "b".repeat(64),
      applies_at: 1800000000,
      nonce: "n".repeat(43),
      expires: 1800086400,
      person_id: PERSON_ID,
    },
    digest: "A".repeat(43),
    display: 'action: "key.enroll"',
    base_policy_hash: "b".repeat(64),
    applies_at: "2027-01-15T08:00:00Z",
    expires_at: "2027-01-16T08:00:00Z",
    created_at: "2026-12-21T12:00:00Z",
    status: "pending",
    approvals: [],
    quorum: { required_people: 2, approved_people: 0, satisfied: false },
    approve_url: `/proposals/${id}`,
    effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
  };
}

function setupProps(overrides: Partial<SetupScreenProps> = {}): SetupScreenProps {
  return {
    session: SESSION,
    policyState: { kind: "loaded", view: policyView() },
    openChange: null,
    repoInput: "app",
    repoCheck: { kind: "idle" },
    continueStep: false,
    waitChoice: null,
    ownPRsChoice: null,
    submitBusy: false,
    submitError: null,
    staleNotice: null,
    enforce: { kind: "idle" },
    ...overrides,
  };
}

function expectScreenStates(
  id: string,
  loadingHtml: string,
  errorHtml: string | null,
  loadedHtml: string,
): void {
  expect(loadingHtml, `${id} loading shows ${id}-loading`).toContain(
    `data-testid="${id}-loading"`,
  );
  expect(loadingHtml, `${id} loading hides ${id}`).not.toContain(`data-testid="${id}"`);
  if (errorHtml !== null) {
    expect(errorHtml, `${id} first-load error shows error-banner`).toContain(
      `data-testid="${TEST_IDS.errorBanner}"`,
    );
    expect(errorHtml, `${id} first-load error hides ${id}`).not.toContain(
      `data-testid="${id}"`,
    );
  }
  expect(loadedHtml, `${id} loaded shows ${id}`).toContain(`data-testid="${id}"`);
  expect(loadedHtml, `${id} loaded hides ${id}-loading`).not.toContain(
    `data-testid="${id}-loading"`,
  );
}

describe("S-304-1 a screen id appears only once its data is shown", () => {
  it("shows each screen's loading id while loading and its own id only when loaded or empty", () => {
    expectScreenStates(
      "holds",
      renderToStaticMarkup(
        <HoldsScreen items={null} nextCursor={null} loading loadingMore={false} error={null} />,
      ),
      renderToStaticMarkup(
        <HoldsScreen
          items={null}
          nextCursor={null}
          loading={false}
          loadingMore={false}
          error="The gate is down."
        />,
      ),
      renderToStaticMarkup(
        <HoldsScreen items={[]} nextCursor={null} loading={false} loadingMore={false} error={null} />,
      ),
    );
    expectScreenStates(
      "prs",
      renderToStaticMarkup(
        <PRsScreen items={null} nextCursor={null} loading loadingMore={false} error={null} />,
      ),
      renderToStaticMarkup(
        <PRsScreen
          items={null}
          nextCursor={null}
          loading={false}
          loadingMore={false}
          error="The gate is down."
        />,
      ),
      renderToStaticMarkup(
        <PRsScreen items={[]} nextCursor={null} loading={false} loadingMore={false} error={null} />,
      ),
    );
    expectScreenStates(
      "keys",
      renderToStaticMarkup(
        <KeysScreen items={null} loading error={null} now={NOW} />,
      ),
      renderToStaticMarkup(
        <KeysScreen items={null} loading={false} error="The gate is down." now={NOW} />,
      ),
      renderToStaticMarkup(<KeysScreen items={[]} loading={false} error={null} now={NOW} />),
    );
    expectScreenStates(
      "people",
      renderToStaticMarkup(
        <PeopleScreen
          session={SESSION}
          people={null}
          facts={{ keys: undefined, policy: undefined }}
          loading
          error={null}
          now={NOW}
        />,
      ),
      renderToStaticMarkup(
        <PeopleScreen
          session={SESSION}
          people={null}
          facts={{ keys: undefined, policy: undefined }}
          loading={false}
          error="The gate is down."
          now={NOW}
          onRefresh={() => undefined}
        />,
      ),
      renderToStaticMarkup(
        <PeopleScreen
          session={SESSION}
          people={[ALICE_PERSON]}
          facts={{ keys: [credential()], policy: policyView() }}
          loading={false}
          error={null}
          now={NOW}
        />,
      ),
    );
    expectScreenStates(
      "policy",
      renderToStaticMarkup(<PolicyScreen view={{ kind: "loading" }} />),
      renderToStaticMarkup(<PolicyScreen view={{ kind: "error", message: "The gate is down." }} />),
      renderToStaticMarkup(<PolicyScreen view={{ kind: "empty" }} />),
    );
    const editBase = {
      form: null,
      issues: [],
      showErrors: false,
      busy: false,
      error: null,
      stale: null,
      canSubmit: false,
    };
    expectScreenStates(
      "policy-edit",
      renderToStaticMarkup(<PolicyEditScreen {...editBase} view={{ kind: "loading" }} />),
      renderToStaticMarkup(
        <PolicyEditScreen {...editBase} view={{ kind: "error", message: "The gate is down." }} />,
      ),
      renderToStaticMarkup(<PolicyEditScreen {...editBase} view={{ kind: "empty" }} />),
    );
    expectScreenStates(
      "posture",
      renderToStaticMarkup(<PostureScreen view={{ kind: "loading" }} />),
      renderToStaticMarkup(<PostureScreen view={{ kind: "error", message: "The gate is down." }} />),
      renderToStaticMarkup(<PostureScreen view={{ kind: "empty" }} />),
    );
    expectScreenStates(
      "audit",
      renderToStaticMarkup(
        <AuditScreen
          events={null}
          head={0}
          loading
          loadingOlder={false}
          loadingNewer={false}
          error={null}
          chainError={null}
        />,
      ),
      renderToStaticMarkup(
        <AuditScreen
          events={null}
          head={0}
          loading={false}
          loadingOlder={false}
          loadingNewer={false}
          error="The gate is down."
          chainError={null}
        />,
      ),
      renderToStaticMarkup(
        <AuditScreen
          events={[]}
          head={0}
          loading={false}
          loadingOlder={false}
          loadingNewer={false}
          error={null}
          chainError={null}
        />,
      ),
    );
    expectScreenStates(
      "pr-detail",
      renderToStaticMarkup(<PRDetailScreen view={{ kind: "loading" }} />),
      renderToStaticMarkup(
        <PRDetailScreen view={{ kind: "error", message: "The gate is down." }} />,
      ),
      renderToStaticMarkup(
        <PRDetailScreen
          view={{ kind: "loaded", detail: detail(), content: content() }}
          onStartRelease={() => undefined}
        />,
      ),
    );
    expectScreenStates(
      "release-request",
      renderToStaticMarkup(<ReleaseRequestScreen view={{ kind: "loading" }} session={SESSION} />),
      renderToStaticMarkup(
        <ReleaseRequestScreen view={{ kind: "error", message: "The gate is down." }} session={SESSION} />,
      ),
      renderToStaticMarkup(
        <ReleaseRequestScreen
          view={{ kind: "loaded", request: releaseRequest() }}
          session={SESSION}
          onApprove={() => undefined}
        />,
      ),
    );
    expectScreenStates(
      "proposal",
      renderToStaticMarkup(<ProposalScreen view={{ kind: "loading" }} session={SESSION} />),
      renderToStaticMarkup(
        <ProposalScreen view={{ kind: "error", message: "The gate is down." }} session={SESSION} />,
      ),
      renderToStaticMarkup(
        <ProposalScreen
          view={{ kind: "loaded", proposal: proposalFixture() }}
          session={SESSION}
          onApprove={() => undefined}
        />,
      ),
    );
    expectScreenStates(
      "setup",
      renderToStaticMarkup(<SetupScreen {...setupProps({ policyState: { kind: "loading" } })} />),
      renderToStaticMarkup(
        <SetupScreen
          {...setupProps({ policyState: { kind: "error", message: "The gate is down." } })}
        />,
      ),
      renderToStaticMarkup(<SetupScreen {...setupProps({ policyState: { kind: "empty" } })} />),
    );
    const overviewFailed: OverviewReads = {
      ...initialOverviewReads(),
      held: { data: undefined, error: "The gate is down.", settled: true },
      changes: { data: undefined, error: "The gate is down.", settled: true },
      policy: { data: undefined, error: "The gate is down.", settled: true },
      people: { data: undefined, error: "The gate is down.", settled: true },
      keys: { data: undefined, error: "The gate is down.", settled: true },
      events: { data: undefined, error: "The gate is down.", settled: true },
    };
    const overviewLoaded: OverviewReads = {
      ...initialOverviewReads(),
      held: { data: { items: [], nextCursor: null }, error: null, settled: true },
      changes: { data: { items: [], nextCursor: null }, error: null, settled: true },
      policy: { data: null, error: null, settled: true },
      people: { data: [ALICE_PERSON], error: null, settled: true },
      keys: { data: [], error: null, settled: true },
      events: { data: { events: [], head: 0 }, error: null, settled: true },
    };
    expectScreenStates(
      "overview",
      renderToStaticMarkup(
        <OverviewScreen session={SESSION} reads={initialOverviewReads()} />,
      ),
      renderToStaticMarkup(
        <OverviewScreen session={SESSION} reads={overviewFailed} />,
      ),
      renderToStaticMarkup(<OverviewScreen session={SESSION} reads={overviewLoaded} />),
    );
  });

  it("keeps create-org off the callback-loading stage and shows it once a stage is shown", async () => {
    const claimed = renderToStaticMarkup(
      <CreateOrganizationPage
        client={{} as ApiClient}
        webauthn={{} as WebAuthnClient}
        storage={null}
        hash=""
        gateClaimed
      />,
    );
    expect(claimed).toContain(`data-testid="${TEST_IDS.createOrg}"`);
    expect(claimed).not.toContain(`data-testid="${TEST_IDS.createOrgLoading}"`);

    const values = new Map<string, string>();
    const storage = {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => void values.set(key, value),
      removeItem: (key: string) => void values.delete(key),
    };
    // A stored setup code on the GitHub callback route shows callback-loading
    // while the GitHub finish request is in flight.
    storage.setItem("mc.enrollInviteToken", "ABCDEFGHJKMNPQRSTVWX");
    const client = { post: () => new Promise<never>(() => undefined) } as unknown as ApiClient;
    const container = miniDocument.createElement("div");
    miniDocument.body.appendChild(container);
    const root = createRoot(container as unknown as Element);
    try {
      await act(async () => {
        root.render(
          <CreateOrganizationPage
            client={client}
            webauthn={{} as WebAuthnClient}
            storage={storage}
            hash=""
            search="?code=abc&state=xyz"
            pathname="/create-organization/callback"
            gateClaimed={false}
            callbackMode
          />,
        );
        for (let i = 0; i < 4; i++) {
          await new Promise<void>((done) => setImmediate(done));
        }
      });
      expect(
        findAll(container, (el) => el.getAttribute("data-testid") === TEST_IDS.createOrgLoading),
      ).toHaveLength(1);
      expect(
        findAll(container, (el) => el.getAttribute("data-testid") === TEST_IDS.createOrg),
      ).toEqual([]);
    } finally {
      await act(async () => root.unmount());
      miniDocument.body.removeChild(container);
    }
  });
});

describe("S-304-3 refreshes that fail keep the loaded screen on the page", () => {
  let gate: FakeGate;

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: Date.UTC(2026, 11, 27) });
    gate = new FakeGate();
  });

  afterEach(async () => {
    await gate.close();
    vi.useRealTimers();
  });

  const event = (type: string) => gate.event(type, (ms) => vi.advanceTimersByTimeAsync(ms));

  it("keeps holds and its rows through a failing live refetch and a failing Refresh", async () => {
    const listURL = "/prs?status=needs_release";
    const page = (items: PRSummary[]) => ({ items, next_cursor: null });
    const drainPolicy = async () => {
      for (const request of gate.waiting("/policy")) {
        await request.problem(404, "not_found");
      }
    };
    await gate.open("/holds");
    await gate.request(listURL).json(page([heldPR(1, "First hold")]));
    await drainPolicy();
    expect(byTestId(gate.page, TEST_IDS.holds)).not.toBeNull();
    expect(byTestId(gate.page, TEST_IDS.holdsTable)).not.toBeNull();
    expect(gate.text).toContain("First hold");

    await event("decision.recorded");
    await gate.request(listURL).problem(500, "internal");
    await drainPolicy();
    expect(byTestId(gate.page, TEST_IDS.holds)).not.toBeNull();
    expect(byTestId(gate.page, TEST_IDS.holdsTable)).not.toBeNull();
    expect(gate.text).toContain("First hold");
    expect(byTestId(gate.page, TEST_IDS.errorBanner)).toBeNull();

    await gate.act(() => click(buttonNamed(gate.page, "Refresh")));
    await gate.request(listURL).problem(500, "internal");
    await drainPolicy();
    expect(byTestId(gate.page, TEST_IDS.holds)).not.toBeNull();
    expect(byTestId(gate.page, TEST_IDS.holdsTable)).not.toBeNull();
    expect(gate.text).toContain("First hold");
    expect(byTestId(gate.page, TEST_IDS.errorBanner)).not.toBeNull();
  });

  it.each([
    {
      name: "release-request",
      screenId: TEST_IDS.releaseRequest,
      path: `/release-requests/${releaseRequest().release_request_id}`,
      record: releaseRequest(),
      event: "release.recorded",
      digestId: TEST_IDS.releaseDigest,
      displayId: TEST_IDS.releaseDisplay,
    },
    {
      name: "proposal",
      screenId: TEST_IDS.proposal,
      path: `/proposals/${proposalFixture().proposal_id}`,
      record: proposalFixture(),
      event: "proposal.approved",
      digestId: TEST_IDS.proposalDigest,
      displayId: TEST_IDS.proposalDisplay,
    },
  ])(
    "keeps $name loaded with its old digest and display when a live refetch fails",
    async (page) => {
      await gate.open(page.path);
      await gate.request(page.path).json(page.record);
      expect(byTestId(gate.page, page.screenId)).not.toBeNull();
      const digest = byTestId(gate.page, page.digestId)?.textContent;
      const display = byTestId(gate.page, page.displayId)?.textContent;
      expect(digest).toBeTruthy();
      expect(display).toBeTruthy();

      await event(page.event);
      await gate.request(page.path).problem(500, "internal");
      expect(byTestId(gate.page, page.screenId)).not.toBeNull();
      expect(byTestId(gate.page, page.digestId)?.textContent).toBe(digest);
      expect(byTestId(gate.page, page.displayId)?.textContent).toBe(display);
    },
  );
});
