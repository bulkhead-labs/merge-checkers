import { miniDocument } from "../testing/miniDom";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, describe, expect, it } from "vitest";
import { ApiClient, type DoctorReport } from "../api/client";
import type { DoctorRead } from "../lib/overview";
import { useRepoDoctors, type RepoDoctorsControls } from "./useRepoDoctors";

const FIXED_NOW = Date.UTC(2026, 11, 28, 12, 0);

interface Pending {
  url: string;
  repo: string | null;
  answer(value: unknown, status?: number): Promise<void>;
  fail(status: number, code: string): Promise<void>;
}

function report(): DoctorReport {
  return {
    schema: "mc-doctor-report-v1",
    findings: [],
  };
}

class FakeFetch {
  pending: Array<{
    url: string;
    repo: string | null;
    settle: (response: Response | Error) => void;
  }> = [];
  calls: string[] = [];

  readonly fetch = (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    this.calls.push(url);
    const parsed = new URL(url, "https://gate.example");
    const repo = parsed.searchParams.get("repo");
    return new Promise<Response>((resolve, reject) => {
      const entry = {
        url,
        repo,
        settle: (response: Response | Error) => {
          this.pending = this.pending.filter((item) => item !== entry);
          if (response instanceof Error) {
            reject(response);
          } else {
            resolve(response);
          }
        },
      };
      init?.signal?.addEventListener("abort", () => {
        this.pending = this.pending.filter((item) => item !== entry);
        reject(new DOMException("aborted", "AbortError"));
      });
      this.pending.push(entry);
    });
  };

  requestsFor(repo: string): number {
    return this.calls.filter(
      (url) => new URL(url, "https://gate.example").searchParams.get("repo") === repo,
    ).length;
  }

  pendingFor(repo: string): Pending {
    const entry = [...this.pending].reverse().find((item) => item.repo === repo);
    if (!entry) {
      throw new Error(
        `no pending doctor for ${repo}; pending: ${this.pending.map((p) => p.repo).join(", ")}`,
      );
    }
    return {
      url: entry.url,
      repo: entry.repo,
      answer: (value, status = 200) => settle(entry, jsonResponse(value, status)),
      fail: (status, code) =>
        settle(
          entry,
          jsonResponse(
            { type: "about:blank", title: code, status, code },
            status,
          ),
        ),
    };
  }
}

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      "Content-Type": status < 400 ? "application/json" : "application/problem+json",
    },
  });
}

async function flush(): Promise<void> {
  for (let i = 0; i < 6; i += 1) {
    await new Promise<void>((done) => setImmediate(done));
  }
}

async function settle(
  entry: { settle: (response: Response | Error) => void },
  response: Response | Error,
): Promise<void> {
  await act(async () => {
    entry.settle(response);
    await flush();
  });
}

let controls: RepoDoctorsControls | null = null;

function Harness({
  client,
  onUnauthorized,
}: {
  client: ApiClient;
  onUnauthorized: () => void;
}) {
  const hook = useRepoDoctors({ client, onUnauthorized, now: () => FIXED_NOW });
  controls = hook;
  return (
    <div>
      {Object.entries(hook.states)
        .map(([repo, state]) => `${repo}:${(state as DoctorRead).kind}`)
        .join(",")}
    </div>
  );
}

const mounts: Array<{ root: Root; container: ReturnType<typeof miniDocument.createElement> }> = [];

async function mount(
  options: { onUnauthorized?: () => void } = {},
): Promise<{
  fake: FakeFetch;
  onUnauthorized: () => void;
  container: ReturnType<typeof miniDocument.createElement>;
  root: Root;
}> {
  const fake = new FakeFetch();
  const client = new ApiClient({ fetch: fake.fetch as typeof fetch });
  const onUnauthorized = options.onUnauthorized ?? (() => undefined);
  const container = miniDocument.createElement("div");
  miniDocument.body.appendChild(container);
  const root = createRoot(container as unknown as Element);
  mounts.push({ root, container });
  controls = null;
  await act(async () => {
    root.render(<Harness client={client} onUnauthorized={onUnauthorized} />);
    await flush();
  });
  return { fake, onUnauthorized, container, root };
}

async function run(action: () => void): Promise<void> {
  await act(async () => {
    action();
    await flush();
  });
}

function kinds(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [repo, state] of Object.entries(controls!.states)) {
    out[repo] = (state as DoctorRead).kind;
  }
  return out;
}

afterEach(async () => {
  for (const { root, container } of mounts.splice(0)) {
    await act(async () => {
      root.unmount();
    });
    miniDocument.body.removeChild(container);
  }
  controls = null;
});

describe("S-261-8 useRepoDoctors", () => {
  it("checks two at a time and only the first 10 repos by itself", async () => {
    const { fake } = await mount();
    const repos = Array.from({ length: 12 }, (_, index) => `acme/r${index + 1}`);
    await run(() => controls!.start(repos));

    expect(fake.pending).toHaveLength(2);
    const state = kinds();
    for (let i = 0; i < 10; i += 1) {
      expect(state[repos[i]!]).toBe("checking");
    }
    expect(state[repos[10]!]).toBe("idle");
    expect(state[repos[11]!]).toBe("idle");

    let maxPending = fake.pending.length;
    for (let done = 0; done < 10; done += 1) {
      await act(async () => {
        const entry = fake.pending[0];
        if (!entry) {
          throw new Error("expected a pending doctor request");
        }
        entry.settle(jsonResponse(report()));
        await flush();
      });
      maxPending = Math.max(maxPending, fake.pending.length);
    }
    expect(maxPending).toBe(2);
    expect(fake.pending).toHaveLength(0);
    for (let i = 0; i < 10; i += 1) {
      expect(fake.requestsFor(repos[i]!)).toBe(1);
      expect(controls!.states[repos[i]!]?.kind).toBe("done");
    }
    expect(fake.requestsFor(repos[10]!)).toBe(0);
    expect(fake.requestsFor(repos[11]!)).toBe(0);
    expect(controls!.states[repos[10]!]?.kind).toBe("idle");
    expect(controls!.states[repos[11]!]?.kind).toBe("idle");
  });

  it("keeps one repo failing alone and reports 401 and 403 honestly", async () => {
    const { fake } = await mount();
    await run(() => controls!.start(["acme/a", "acme/b"]));
    const a = fake.pendingFor("acme/a");
    const b = fake.pendingFor("acme/b");
    await a.answer(report());
    await b.fail(500, "internal");
    const bError = controls!.states["acme/b"]!;
    expect(bError.kind).toBe("error");
    if (bError.kind === "error") {
      expect(bError.message).toBe("The gate had an error.");
      expect(bError.forbidden).toBe(false);
    }
    const aDone = controls!.states["acme/a"]!;
    expect(aDone.kind).toBe("done");
    if (aDone.kind === "done") {
      expect(aDone.checkedAt).toBe(FIXED_NOW);
    }

    await run(() => controls!.checkRepo("acme/b"));
    await fake.pendingFor("acme/b").fail(403, "forbidden");
    const forbidden = controls!.states["acme/b"]!;
    expect(forbidden.kind).toBe("error");
    if (forbidden.kind === "error") {
      expect(forbidden.forbidden).toBe(true);
      expect(forbidden.message).toBe("Your role can't see this.");
    }
  });

  it("drops an old answer after a newer run or Refresh", async () => {
    const { fake } = await mount();
    await run(() => controls!.start(["acme/a"]));
    const first = fake.pendingFor("acme/a");
    await run(() => controls!.start(["acme/a"]));
    const second = fake.pendingFor("acme/a");
    expect(fake.pending.filter((item) => item.repo === "acme/a")).toHaveLength(2);

    await first.answer(report());
    expect(controls!.states["acme/a"]?.kind).toBe("checking");
    await second.answer(report());
    expect(controls!.states["acme/a"]?.kind).toBe("done");
  });

  it("clears the old OK when a repo is re-checked and drops a stale answer", async () => {
    const { fake } = await mount();
    await run(() => controls!.start(["acme/a"]));
    await fake.pendingFor("acme/a").answer(report());
    expect(controls!.states["acme/a"]?.kind).toBe("done");

    await run(() => {
      void controls!.checkRepo("acme/a");
    });
    expect(controls!.states["acme/a"]?.kind).toBe("checking");
    await fake.pendingFor("acme/a").fail(500, "internal");
    expect(controls!.states["acme/a"]?.kind).toBe("error");

    // A slower run from before the re-check cannot repaint the card.
    await run(() => controls!.start(["acme/a"]));
    const started = fake.pendingFor("acme/a");
    await run(() => {
      void controls!.checkRepo("acme/a");
    });
    const rechecked = fake.pendingFor("acme/a");
    await started.answer(report());
    expect(controls!.states["acme/a"]?.kind).toBe("checking");
    await rechecked.answer(report());
    expect(controls!.states["acme/a"]?.kind).toBe("done");
  });

  it("signs out once on a 401 and drops the rest of the run", async () => {
    let unauthorized = 0;
    const { fake } = await mount({ onUnauthorized: () => (unauthorized += 1) });
    await run(() => controls!.start(["acme/a", "acme/b"]));
    const a = fake.pendingFor("acme/a");
    const b = fake.pendingFor("acme/b");
    await a.fail(401, "unauthorized");
    expect(unauthorized).toBe(1);
    await b.answer(report());
    expect(controls!.states["acme/b"]?.kind).toBe("checking");
    expect(unauthorized).toBe(1);
  });

  it("drops answers after leaving the page", async () => {
    const { fake, root, container } = await mount();
    mounts.splice(mounts.findIndex((item) => item.root === root), 1);
    await run(() => controls!.start(["acme/a"]));
    const pending = fake.pendingFor("acme/a");
    await act(async () => {
      root.unmount();
    });
    miniDocument.body.removeChild(container);
    await act(async () => {
      pending.answer(report());
      await flush();
    });
    // Nothing threw and no sign-out happened; the unmounted page kept no state.
    expect(controls!.states["acme/a"]?.kind).toBe("checking");
  });
});
