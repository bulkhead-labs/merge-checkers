import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { Proposal } from "../api/client";
import { FlowError } from "../auth/flows";
import { PERSON_ID } from "../testing/gate";
import {
  at,
  fullRequest,
  KEY,
  MODEL_REFUSED,
  NEW_KEY,
  NOW,
  PENDING,
  REJECTION,
  request,
  RESTART,
  SYNCED_REFUSED,
} from "../testing/addKeyFacts";
import { BOB } from "../testing/readFactRows";
import {
  addKeyResult,
  confirmFailure,
  finishFailure,
  KEY_REFUSALS,
  requestPanel,
  type AddKeyAttempt,
  type FinishAnswer,
  type KeyRead,
} from "./addkey";

/** The attempt's list read is number 4: 3 was the newest when finish ended. */
const attempt = (finish: FinishAnswer | null): AddKeyAttempt => ({
  credentialId: "NewKey",
  personId: PERSON_ID,
  finish,
  after: 3,
});
const read = (change: Partial<KeyRead>): KeyRead => ({
  items: [KEY],
  readAt: 3,
  failedAt: null,
  error: null,
  ...change,
});
const FOUND = read({ items: [KEY, NEW_KEY], readAt: 4 });
const NOT_FOUND = read({ readAt: 4 });
const UNREAD = read({ failedAt: 4, error: "Failed" });
const NOT_YET = read({});
const REVOKED = read({ items: [KEY, { ...NEW_KEY, status: "revoked", revoked_at: at(1) }], readAt: 5 });
const OTHER_PERSON = read({
  items: [{ ...NEW_KEY, person: { person_id: BOB, github_login: "ben" } }],
  readAt: 4,
});

const ADDED = { kind: "added", text: "Your new key was added." };
const CHECKING = { kind: "checking", text: "Checking whether your new key was added…" };
const UNCHECKED = {
  kind: "unknown",
  text: "We couldn't check whether your new key was added. Use Refresh to check again.",
};
const UNCONFIRMED =
  "We couldn't confirm that your new key was added. It wasn't on your account when we checked. Use Refresh to check again.";
const LEFTOVER = "Your browser may still show the passkey you just made. It won't work here, so you can delete it.";
const CHAIN =
  "The gate's event log failed its check. Don't release anything until an admin has looked at it.";
const refused = (status: number, detail: string) => new FlowError(detail, status, "forbidden");

describe("what My keys says about a new key", () => {
  it.each<[string, FlowError, string, "retry" | "ended" | "unknown"]>([
    ["403, synced passkey", refused(403, SYNCED_REFUSED), `No key was added this time. ${SYNCED_REFUSED} Try another key. ${LEFTOVER}`, "retry"],
    ["403, key model", refused(403, MODEL_REFUSED), `No key was added this time. ${MODEL_REFUSED} ${LEFTOVER}`, "retry"],
    ["403", refused(403, "caller is not allowed to perform this operation"), `No key was added this time. The gate refused this key. Try another key. ${LEFTOVER}`, "retry"],
    ["400", refused(400, "invalid parameter"), `No key was added this time. The gate refused this key. Try another key. ${LEFTOVER}`, "retry"],
    ["409 invalid_state", new FlowError(RESTART, 409, "invalid_state"), `No key was added this time. ${RESTART}`, "ended"],
    ["429", new FlowError("too many requests", 429), "No key was added this time. too many requests", "ended"],
    ["no answer", new FlowError("failed to fetch"), UNCONFIRMED, "unknown"],
    ["500", new FlowError("internal", 500, "internal"), UNCONFIRMED, "unknown"],
    ["an unreadable 201", new FlowError("bad JSON", 201), UNCONFIRMED, "unknown"],
  ])("S-369-4 every finish outcome against found, not found and unread: %s", (_name, error, text, kind) => {
    const sent = attempt(finishFailure(error));
    expect(addKeyResult(sent, NOT_YET)).toEqual(CHECKING);
    expect(addKeyResult(sent, FOUND)).toEqual(ADDED);
    expect(addKeyResult(sent, NOT_FOUND)).toEqual({ kind, text });
    expect(addKeyResult(sent, UNREAD)).toEqual(UNCHECKED);
    // Another person's key with the same id is not this person's.
    expect(addKeyResult(sent, OTHER_PERSON)).toEqual({ kind, text });
    // A later list with the key replaces every sentence, and one that shows it revoked ends them.
    expect(addKeyResult(sent, { ...FOUND, readAt: 9 })).toEqual(ADDED);
    expect(addKeyResult(sent, REVOKED)).toBeNull();
    // Once found it stays found while a newer read fails.
    expect(addKeyResult(sent, { ...FOUND, failedAt: 5 })).toEqual(ADDED);
  });

  it("S-369-4 every finish outcome against found, not found and unread: 201, conflict, chain_invalid, on its way", () => {
    const waits = { ...NEW_KEY, usable_after: at(24 * 60) };
    const waitsText = `Your new key was added. It can't release or approve before 2026-12-29 12:00 UTC, because your rules make new keys wait.`;
    const added = attempt({ kind: "added", credential: NEW_KEY });
    for (const keys of [NOT_YET, FOUND, NOT_FOUND, UNREAD]) {
      expect(addKeyResult(added, keys)).toEqual(ADDED);
      expect(addKeyResult(attempt({ kind: "added", credential: waits }), keys)?.text).toBe(waitsText);
      expect(addKeyResult(attempt(null), keys)).toEqual({ kind: "adding", text: "Adding your new key…" });
    }
    expect(addKeyResult(added, REVOKED)).toBeNull();
    const lost = attempt(finishFailure(new FlowError("failed to fetch")));
    expect(addKeyResult(lost, read({ items: [waits], readAt: 4 }))?.text).toBe(waitsText);

    const conflict = attempt(finishFailure(new FlowError("resource conflict", 409, "conflict")));
    const known = "No key was added this time. This key is already known to this gate. Use a different one.";
    expect(addKeyResult(conflict, NOT_YET)).toEqual(CHECKING);
    expect(addKeyResult(conflict, FOUND)?.text).toBe("This key is already on your account.");
    expect(addKeyResult(conflict, NOT_FOUND)).toEqual({ kind: "retry", text: known });
    expect(addKeyResult(conflict, REVOKED)).toEqual({ kind: "retry", text: known });
    expect(addKeyResult(conflict, UNREAD)).toEqual(UNCHECKED);

    const chain = attempt(finishFailure(new FlowError("x", 500, "chain_invalid")));
    expect(addKeyResult(chain, FOUND)).toEqual(ADDED);
    expect(addKeyResult(chain, NOT_FOUND)?.text).toBe(`${CHAIN} ${UNCONFIRMED}`);
    expect(addKeyResult(chain, UNREAD)?.text).toBe(`${CHAIN} ${UNCHECKED.text}`);
  });

  it("S-369-4 knows the gate's two reasons by the gate's own words", () => {
    const source = ["addkey.go", "enroll.go"]
      .map((file) => readFileSync(join(__dirname, "../../../internal/api/httpapi", file), "utf8"))
      .join("");
    for (const text of [SYNCED_REFUSED, MODEL_REFUSED, RESTART]) {
      expect(source).toContain(`"${text}"`);
    }
    expect([SYNCED_REFUSED, MODEL_REFUSED].map((text) => KEY_REFUSALS.findIndex((known) => text.startsWith(known)))).toEqual([0, 1]);
  });

  it("S-369-2 says after every failed confirmation that no key was added", () => {
    const go = "Choose Add another key to";
    expect(confirmFailure(new FlowError("no", 403, "forbidden"))).toBe(
      `No key was added this time. The gate refused this signature. ${go} start again.`,
    );
    expect(confirmFailure(new FlowError(RESTART, 409, "invalid_state"))).toBe(`No key was added this time. ${RESTART}`);
    expect(confirmFailure(new FlowError("failed to fetch"))).toBe(
      `No key was added this time, but we couldn't confirm that your signature arrived. ${go} go on.`,
    );
    expect(confirmFailure(new FlowError("x", 500, "chain_invalid"))).toBe(`No key was added this time. ${CHAIN}`);
  });
});

describe("why a key can't be added yet", () => {
  const admin = { isAdmin: true, names: { [BOB]: "ben" } };
  const member = { ...admin, isAdmin: false, names: null };
  const AHEAD = { applies_at: at(60) };
  const LEAD = "0 of 1 admins have approved it. It runs out 2026-12-29 12:00 UTC. Once it is approved, choose Add another key here to go on.";
  const SIGN = "If your rules let you approve changes and you haven't signed it yet, you can sign it there too.";
  const NOT_BEFORE = "It can't take effect before 2026-12-28 13:00 UTC.";
  const NEEDS = "Your request needs approval first.";
  const EFFECT = "Approved, but not in effect yet.";
  const OVER = "This request can't be used any more.";
  const rejected: Partial<Proposal> = { status: "rejected", rejection: REJECTION };
  const REJECTED = "rejected this change on 2026-12-28T11:50:00Z. It was not applied and the rules stay the same.";

  it.each([
    ["pending, admin", request(PENDING), admin, NEEDS, [LEAD, SIGN], true],
    ["pending, member", request(PENDING), member, NEEDS, [LEAD], true],
    ["pending, with a wait", request({ ...PENDING, ...AHEAD }), member, NEEDS, [LEAD, NOT_BEFORE], true],
    ["pending, already signed by the reader", fullRequest(PENDING, [PERSON_ID]), admin, NEEDS, [LEAD, SIGN], true],
    ["pending, signed by another admin", fullRequest(PENDING, [BOB]), admin, NEEDS, [LEAD, SIGN], true],
    ["approved, ahead", request({ status: "approved", ...AHEAD }), member, EFFECT, ["It takes effect after 2026-12-28 13:00 UTC. Then choose Add another key here to go on."], false],
    ["approved, time passed", request({ status: "approved" }), member, EFFECT, ["The gate checks about once a minute. Then choose Add another key here to go on."], false],
    ["applied", fullRequest(), member, "Your request was approved.", ["Choose Add another key to go on."], false],
    ["rejected, names known", fullRequest(rejected), admin, "Your request was rejected.", [`ben ${REJECTED}`, "Add another key opens a new request."], false],
    ["rejected, names unknown", fullRequest(rejected), member, "Your request was rejected.", [`An admin ${REJECTED}`, "Add another key opens a new request."], false],
    ["expired", fullRequest({ status: "expired" }), member, OVER, ["Add another key opens a new one."], false],
    ["superseded", fullRequest({ status: "superseded" }), member, OVER, ["Add another key opens a new one."], false],
  ] as const)("S-369-3 the request panel for every status: %s", (_name, record, reader, title, lines, open) => {
    expect(requestPanel(record, reader, NOW)).toEqual({ title, lines, open });
  });
});
