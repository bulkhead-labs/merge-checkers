import { describe, expect, it } from "vitest";
import type { Session } from "./api/client";
import { initialSessionState, sessionReducer } from "./session";

const SESSION: Session = {
  org: "acme",
  person: { person_id: "per_" + "a".repeat(32), github_login: "alice", github_id: 42, roles: ["admin"] },
  expires_at: "2026-12-21T00:00:00Z",
};

describe("S-59-1 session state machine", () => {
  it("treats only a resolved 401 boot as signed out, not boot errors", () => {
    const loading = initialSessionState();
    expect(loading.status).toBe("loading");
    expect(sessionReducer(loading, { type: "boot-loaded", session: null })).toMatchObject({
      status: "ready",
      session: null,
      bootError: null,
    });

    const failed = sessionReducer(loading, { type: "boot-failed", message: "network down" });
    expect(failed).toMatchObject({ status: "error", session: null, bootError: "network down" });
    expect(sessionReducer(failed, { type: "boot-retrying" })).toMatchObject({
      status: "loading",
      bootError: null,
    });
    expect(sessionReducer(failed, { type: "boot-loaded", session: SESSION })).toMatchObject({
      status: "ready",
      session: SESSION,
      bootError: null,
    });
  });

  it("clears session and returnTo only on signed-out, keeps state on unauthorized retarget", () => {
    const signedIn = initialSessionState(SESSION);
    expect(sessionReducer(signedIn, { type: "signed-out" })).toMatchObject({
      status: "ready",
      session: null,
      returnTo: null,
    });
    const withReturn = sessionReducer(signedIn, { type: "unauthorized", returnTo: "/keys" });
    expect(withReturn).toMatchObject({ session: null, returnTo: "/keys" });
    expect(sessionReducer(withReturn, { type: "signed-in", session: SESSION })).toMatchObject({
      session: SESSION,
      returnTo: "/keys",
    });
    expect(sessionReducer(withReturn, { type: "clear-return-to" }).returnTo).toBeNull();
  });
});
