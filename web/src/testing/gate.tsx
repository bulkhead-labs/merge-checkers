import { miniDocument, miniWindow, type MiniElement } from "./miniDom";
import { act, type ReactElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import App from "../App";
import {
  ApiClient,
  type Session,
  type WebAuthnAssertion,
  type WebAuthnAttestation,
  type WebAuthnCreationOptions,
} from "../api/client";
import type { StorageLike } from "../auth/flows";
import { WebAuthnError, type WebAuthnClient, type WebAuthnErrorCode } from "../auth/webauthn";

export const PERSON_ID = "per_" + "a".repeat(32);
export const SESSION: Session = {
  org: "acme",
  person: { person_id: PERSON_ID, github_login: "alice", github_id: 42, roles: ["admin"] },
  expires_at: "2030-01-01T00:00:00Z",
};

/** One request the page made, answered by the test when it chooses. */
export interface PendingRequest {
  method: string;
  path: string;
  body: unknown;
  json(value: unknown, status?: number): Promise<void>;
  problem(status: number, code: string, detail?: string): Promise<void>;
  drop(): Promise<void>;
}

export interface KeyPrompt {
  /** What the key is asked to sign: the digest or challenge. */
  digest: string;
  /** The one key that may answer, when the page named it. */
  credentialId?: string | undefined;
  /** Every key that may answer, when the page named several. */
  credentialIds?: readonly string[] | undefined;
  /** The page closed this prompt itself. */
  readonly aborted: boolean;
  /** A new key gets this credential id. */
  touchKey(newId?: string): Promise<void>;
  cancel(): Promise<void>;
  fail(code: WebAuthnErrorCode, message: string): Promise<void>;
}

class PageEventSource {
  static open: PageEventSource[] = [];
  readyState = 0;
  private listeners = new Map<string, Array<(event: unknown) => void>>();

  constructor(readonly url: string) {
    PageEventSource.open.push(this);
  }

  addEventListener(type: string, listener: (event: unknown) => void): void {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }

  removeEventListener(): void {
    // The feed closes streams instead of removing listeners.
  }

  close(): void {
    this.readyState = 2;
    PageEventSource.open = PageEventSource.open.filter((source) => source !== this);
  }

  emit(type: string, event: unknown): void {
    for (const listener of this.listeners.get(type) ?? []) {
      listener(event);
    }
  }
}

const EMPTY_ANSWERS: Record<string, unknown> = {
  "/people": { items: [{ person_id: PERSON_ID, github_login: "alice", roles: ["admin"] }] },
  "/events": { events: [], head: 5, next_after: 5 },
};

/**
 * The real App against a gate the test plays by hand: requests wait in
 * `pending` until answered, the key prompt waits until `touchKey`, and `event`
 * sends one live event through the page's own feed.
 */
export class FakeGate {
  pending: PendingRequest[] = [];
  prompts: KeyPrompt[] = [];
  /** Prompts for a new key. */
  newKeyPrompts: Array<KeyPrompt & { exclude: string[] }> = [];
  /** Prompts stay open when the page aborts them, so the key can still be touched. */
  ignoreAbort = false;
  /** Makes /people wait in `pending` like any other request. */
  holdPeople = false;
  /** Makes /events wait in `pending` instead of answering at once. */
  holdEvents = false;
  private root: Root | null = null;
  private container: MiniElement;
  private seq = 5;

  constructor() {
    PageEventSource.open = [];
    Object.defineProperty(globalThis, "EventSource", {
      value: PageEventSource,
      configurable: true,
      writable: true,
    });
    this.container = miniDocument.createElement("div");
    miniDocument.body.appendChild(this.container);
  }

  private readonly fetch = (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = String(input).replace(/^\/v1/, "");
    const path = url.split("?")[0]!;
    const respond = (value: unknown, status = 200) =>
      new Response(JSON.stringify(value), {
        status,
        headers: {
          "Content-Type": status < 400 ? "application/json" : "application/problem+json",
        },
      });
    if (
      path in EMPTY_ANSWERS &&
      !(this.holdPeople && path === "/people") &&
      !(this.holdEvents && path === "/events")
    ) {
      return Promise.resolve(respond(EMPTY_ANSWERS[path]));
    }
    return new Promise((resolve, reject) => {
      const settle = async (finish: () => void) => {
        this.pending = this.pending.filter((request) => request !== entry);
        await act(async () => {
          finish();
          await flush();
        });
      };
      const entry: PendingRequest = {
        method: init?.method ?? "GET",
        path: url,
        body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
        json: (value, status) => settle(() => resolve(respond(value, status))),
        problem: (status, code, detail) =>
          settle(() =>
            resolve(
              respond({ type: "about:blank", title: `problem ${code}`, status, code, detail }, status),
            ),
          ),
        drop: () => settle(() => reject(new TypeError("failed to fetch"))),
      };
      // Like a browser, a request that its caller gives up on fails.
      init?.signal?.addEventListener("abort", () => {
        this.pending = this.pending.filter((request) => request !== entry);
        reject(init.signal!.reason);
      });
      this.pending.push(entry);
    });
  };

  private prompt<T>(
    digest: string,
    signal: AbortSignal | undefined,
    answer: (newId: string) => unknown,
    add: (prompt: KeyPrompt) => void,
  ): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const settle = (finish: () => void) =>
        act(async () => {
          finish();
          await flush();
        });
      const fail = (code: WebAuthnErrorCode, message: string) =>
        settle(() => reject(new WebAuthnError(code, message)));
      signal?.addEventListener("abort", () => {
        if (!this.ignoreAbort) {
          reject(new WebAuthnError("cancelled", "aborted"));
        }
      });
      add({
        digest,
        get aborted() {
          return signal?.aborted ?? false;
        },
        touchKey: (newId = "NewKey") => settle(() => resolve(answer(newId) as T)),
        cancel: () => fail("cancelled", "cancelled"),
        fail,
      });
    });
  }

  private readonly webauthn = {
    signIn: () => Promise.resolve({ signed: "sign-in" } as unknown as WebAuthnAssertion),
    freshAssertion: (options: {
      digest: string;
      credentialId?: string;
      credentialIds?: readonly string[];
      signal?: AbortSignal;
    }) =>
      this.prompt<WebAuthnAssertion>(
        options.digest,
        options.signal,
        () => ({ signed: options.digest }),
        // Assigned, because a copy would freeze `aborted`.
        (prompt) =>
          this.prompts.push(
            Object.assign(prompt, { credentialId: options.credentialId, credentialIds: options.credentialIds }),
          ),
      ),
    createEnrollment: (options: WebAuthnCreationOptions, signal?: AbortSignal) =>
      this.prompt<WebAuthnAttestation>(
        options.challenge,
        signal,
        (newId) => ({ credential_id: newId, made: options.challenge }),
        (prompt) =>
          this.newKeyPrompts.push(Object.assign(prompt, { exclude: options.exclude_credential_ids })),
      ),
  } as unknown as WebAuthnClient;

  private readonly client = new ApiClient({ fetch: this.fetch as typeof fetch });

  /** Mounts one component on its own, without the App around it. */
  async mount(
    render: (deps: { client: ApiClient; webauthn: WebAuthnClient }) => ReactElement,
  ): Promise<void> {
    this.root = createRoot(this.container as unknown as Element);
    await act(async () => {
      this.root!.render(render({ client: this.client, webauthn: this.webauthn }));
      await flush();
    });
  }

  async open(path: string, options: { session?: Session | null } = {}): Promise<void> {
    miniWindow.open(path);
    const storage: StorageLike = { getItem: () => null, setItem: () => undefined, removeItem: () => undefined };
    const session = options.session === undefined ? SESSION : options.session;
    await this.mount(({ client, webauthn }) => (
      <App client={client} webauthn={webauthn} storage={storage} initialSession={session} />
    ));
  }

  async close(): Promise<void> {
    await act(async () => this.root?.unmount());
    miniDocument.body.removeChild(this.container);
  }

  get page(): MiniElement {
    return this.container;
  }

  get text(): string {
    return this.container.textContent;
  }

  /** Runs a user action and lets the page settle. */
  async act(action: () => void): Promise<void> {
    await act(async () => {
      action();
      await flush();
    });
  }

  /** The oldest unanswered request for a path, which must exist. */
  request(path: string, method = "GET"): PendingRequest {
    const found = this.waiting(path, method)[0];
    if (!found) {
      throw new Error(
        `no pending ${method} ${path}; pending: ${this.pending.map((r) => `${r.method} ${r.path}`).join(", ")}`,
      );
    }
    return found;
  }

  waiting(path: string, method = "GET"): PendingRequest[] {
    return this.pending.filter((request) => request.path === path && request.method === method);
  }

  /** Tells the page's open feed that it connected, as a fresh stream does. */
  async feedOpen(): Promise<void> {
    await act(async () => {
      for (const source of PageEventSource.open) {
        source.emit("open", {});
      }
      await flush();
    });
  }

  /** Ends the page's feed with a server error code, as an unhealthy chain does. */
  async feedError(code: string): Promise<void> {
    await act(async () => {
      for (const source of PageEventSource.open) {
        source.emit("error", { data: JSON.stringify({ code }) });
      }
      await flush();
    });
  }

  /** Sends one live event and waits out the feed's 250 ms pace (fake timers). */
  async event(type: string, wait: (ms: number) => Promise<unknown>): Promise<void> {
    await act(async () => {
      this.seq += 1;
      for (const source of PageEventSource.open) {
        source.emit("message", { data: JSON.stringify({ seq: this.seq, type }) });
      }
      await wait(300);
      await flush();
    });
  }
}

// Kept from before any test installs fake timers.
const realSetImmediate = globalThis.setImmediate;

/** Lets promises, response bodies and React settle without advancing timers. */
export async function flush(): Promise<void> {
  for (let i = 0; i < 4; i++) {
    await new Promise<void>((done) => realSetImmediate(done));
  }
}
