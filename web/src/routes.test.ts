import { describe, expect, it } from "vitest";
import {
  isProtectedRoute,
  isPublicRoute,
  parseRoute,
  proposalPath,
  releaseRequestPath,
  resolveApproveUrl,
  safeInternalPath,
} from "./routes";

const PROPOSAL_ID = "prp_" + "a".repeat(32);
const REQUEST_ID = "rrq_" + "b".repeat(32);

describe("S-59-1 tiny routes", () => {
  it("parses public, protected and detail routes", () => {
    expect(parseRoute("/")).toEqual({ kind: "home" });
    expect(parseRoute("/sign-in")).toEqual({ kind: "sign-in" });
    expect(parseRoute("/enroll")).toEqual({ kind: "enroll" });
    expect(parseRoute("/enroll/github/callback")).toEqual({ kind: "enroll-callback" });
    expect(parseRoute("/create-organization")).toEqual({ kind: "create-organization" });
    expect(parseRoute("/setup")).toEqual({ kind: "setup" });
    expect(parseRoute("/keys")).toEqual({ kind: "keys" });
    expect(parseRoute("/prs")).toEqual({ kind: "prs" });
    expect(parseRoute("/holds")).toEqual({ kind: "holds" });
    expect(parseRoute("/policy")).toEqual({ kind: "policy" });
    expect(parseRoute("/policy/edit")).toEqual({ kind: "policy-edit" });
    expect(parseRoute("/posture")).toEqual({ kind: "posture" });
    expect(parseRoute("/audit")).toEqual({ kind: "audit" });
    expect(parseRoute("/prs/acme/app/12")).toEqual({
      kind: "pr",
      owner: "acme",
      repo: "app",
      number: 12,
    });
    expect(parseRoute(`/release-requests/${REQUEST_ID}`)).toEqual({
      kind: "release-request",
      id: REQUEST_ID,
    });
    expect(parseRoute(`/proposals/${PROPOSAL_ID}`)).toEqual({
      kind: "proposal",
      id: PROPOSAL_ID,
    });
  });

  it("rejects malformed and unknown routes plainly", () => {
    for (const path of [
      "/nope",
      "/keys/",
      "/prs/",
      "/policy/",
      "/policy/edit/",
      "/policy/edit/extra",
      "/policy/edits",
      "/policy/other",
      "/posture/",
      "/audit/",
      "/prs/acme/app",
      "/prs/acme/app/0",
      "/prs/acme/app/abc",
      "/prs/acme/app/12/extra",
      "/prs/acme/..%2fapp/1",
      "/release-requests/",
      "/proposals/id with spaces",
      "/enroll/github/other",
    ]) {
      expect(parseRoute(path)).toEqual({ kind: "not-found" });
    }
  });

  it("classifies public and protected routes", () => {
    expect(isPublicRoute(parseRoute("/sign-in"))).toBe(true);
    expect(isPublicRoute(parseRoute("/enroll"))).toBe(true);
    expect(isPublicRoute(parseRoute("/enroll/github/callback"))).toBe(true);
    expect(isPublicRoute(parseRoute("/create-organization"))).toBe(true);
    expect(isPublicRoute(parseRoute("/keys"))).toBe(false);
    for (const path of [
      "/setup",
      "/keys",
      "/prs",
      "/holds",
      "/policy",
      "/policy/edit",
      "/posture",
      "/audit",
      "/prs/acme/app/1",
      `/release-requests/${REQUEST_ID}`,
      `/proposals/${PROPOSAL_ID}`,
    ]) {
      expect(isProtectedRoute(parseRoute(path))).toBe(true);
    }
    expect(isProtectedRoute(parseRoute("/sign-in"))).toBe(false);
    expect(isProtectedRoute(parseRoute("/nope"))).toBe(false);
  });

  it("limits return paths and approve URLs to same-origin internal routes", () => {
    expect(safeInternalPath("/keys")).toBe("/keys");
    expect(safeInternalPath("/prs/acme/app/2?tab=diff")).toBe("/prs/acme/app/2?tab=diff");
    for (const unsafe of [
      "",
      "//evil.example/keys",
      "https://evil.example/keys",
      "javascript:alert(1)",
      "/\\evil",
      null,
      undefined,
    ]) {
      expect(safeInternalPath(unsafe)).toBeNull();
    }

    expect(
      resolveApproveUrl(
        `https://gate.example/release-requests/${REQUEST_ID}`,
        `/release-requests/${REQUEST_ID}`,
        "https://gate.example",
      ),
    ).toBe(`/release-requests/${REQUEST_ID}`);
    expect(
      resolveApproveUrl(`/proposals/${PROPOSAL_ID}`, `/proposals/${PROPOSAL_ID}`, "https://gate.example"),
    ).toBe(`/proposals/${PROPOSAL_ID}`);
    expect(
      resolveApproveUrl(`https://evil.example/proposals/${PROPOSAL_ID}`, `/proposals/${PROPOSAL_ID}`, "https://gate.example"),
    ).toBe(`/proposals/${PROPOSAL_ID}`);
    expect(resolveApproveUrl("javascript:alert(1)", "/keys", "https://gate.example")).toBe("/keys");
    expect(resolveApproveUrl("https://gate.example/elsewhere", "/keys", "https://gate.example")).toBe(
      "/keys",
    );
    expect(
      resolveApproveUrl(`https://gate.example/proposals/${PROPOSAL_ID}?x=1`, "/keys", "https://gate.example"),
    ).toBe("/keys");
    expect(releaseRequestPath(REQUEST_ID)).toBe(`/release-requests/${REQUEST_ID}`);
    expect(proposalPath(PROPOSAL_ID)).toBe(`/proposals/${PROPOSAL_ID}`);
  });

  it("parses and protects the posture route", () => {
    expect(parseRoute("/posture")).toEqual({ kind: "posture" });
    expect(isProtectedRoute(parseRoute("/posture"))).toBe(true);
    expect(parseRoute("/posture/")).toEqual({ kind: "not-found" });
  });

  it("parses and protects the audit route", () => {
    expect(parseRoute("/audit")).toEqual({ kind: "audit" });
    expect(isProtectedRoute(parseRoute("/audit"))).toBe(true);
    expect(parseRoute("/audit/")).toEqual({ kind: "not-found" });
    expect(parseRoute("/audit/extra")).toEqual({ kind: "not-found" });
  });
});
