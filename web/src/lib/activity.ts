import type { CredentialSummary, EventRecord, PersonEntry } from "../api/client";
import { proposalPath } from "../routes";

/**
 * Turns verified event rows into plain words for the Overview activity list.
 * Payloads are read field by field with type checks; a missing or unexpected
 * field falls back to a general sentence. Nothing here builds markup, and the
 * caller renders every string as a React text node.
 */

export interface ActivityContext {
  /** Person id to GitHub login, from listPeople. */
  names?: Readonly<Record<string, string>> | null;
  /** Credential id to GitHub login, from listKeys. */
  credentialOwners?: Readonly<Record<string, string>> | null;
}

export interface ActivityLink {
  to: string;
  label: string;
}

export interface ActivityRow {
  seq: number;
  at: string;
  text: string;
  warning: boolean;
  link?: ActivityLink;
}

const OWNER_PATTERN = /^[A-Za-z0-9-]{1,39}$/;
const REPO_PATTERN = /^[A-Za-z0-9._-]{1,100}$/;
const ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function textField(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

function field(obj: Record<string, unknown> | null, key: string): string | null {
  return obj ? textField(obj[key]) : null;
}

function intField(obj: Record<string, unknown> | null, key: string): number | null {
  if (!obj) {
    return null;
  }
  const value = obj[key];
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : null;
}

function boolField(obj: Record<string, unknown> | null, key: string): boolean | null {
  if (!obj) {
    return null;
  }
  const value = obj[key];
  return typeof value === "boolean" ? value : null;
}

function lookup(
  map: Readonly<Record<string, string>> | null | undefined,
  id: string | null,
): string | null {
  if (!map || !id || !Object.prototype.hasOwnProperty.call(map, id)) {
    return null;
  }
  const value = map[id];
  return typeof value === "string" && value !== "" ? value : null;
}

interface OpenedPR {
  repo: string;
  pr: number;
}

function decisionOpened(events: readonly EventRecord[]): Map<string, OpenedPR> {
  const out = new Map<string, OpenedPR>();
  for (const event of events) {
    if (!event || event.type !== "decision.opened") {
      continue;
    }
    const payload = isObject(event.payload) ? event.payload : null;
    const id = textField(event.subject) ?? field(payload, "decision_id");
    if (!id) {
      continue;
    }
    const pr = intField(payload, "pr");
    const key = payload && isObject(payload.key) ? payload.key : null;
    const repo = field(key, "repo");
    if (pr === null || repo === null || !REPO_PATTERN.test(repo)) {
      continue;
    }
    out.set(id, { repo, pr });
  }
  return out;
}

function prLink(org: string | null, repo: string, pr: number): ActivityLink | undefined {
  if (!org || !OWNER_PATTERN.test(org) || !REPO_PATTERN.test(repo)) {
    return undefined;
  }
  return {
    to: `/prs/${encodeURIComponent(org)}/${encodeURIComponent(repo)}/${pr}`,
    label: "Open pull request",
  };
}

function decisionRecorded(
  event: EventRecord,
  payload: Record<string, unknown> | null,
  opened: Map<string, OpenedPR>,
): Omit<ActivityRow, "seq" | "at"> | null {
  const id = textField(event.subject) ?? field(payload, "decision_id");
  const pr = id ? opened.get(id) : undefined;
  const outcome = field(payload, "outcome");
  const passes = boolField(payload, "passes");
  let phrase: string | null = null;
  if (passes === true && (outcome === "held" || outcome === "pending")) {
    phrase = "was released";
  } else if (outcome === "approved") {
    phrase = passes === false ? null : "passed its checks";
  } else if (outcome === "pending") {
    phrase = "is waiting for a release";
  } else if (outcome === "held") {
    phrase = "was held";
  }
  const subject = pr ? `${pr.repo} #${pr.pr}` : "A pull request";
  const text = phrase ? `${subject} ${phrase}` : `${subject} had a decision recorded`;
  if (!pr) {
    return { text, warning: false };
  }
  const link = prLink(textField(event.org), pr.repo, pr.pr);
  return link ? { text, warning: false, link } : { text, warning: false };
}

function releaseRecorded(
  payload: Record<string, unknown> | null,
  context: ActivityContext,
): Omit<ActivityRow, "seq" | "at"> | null {
  const action = payload && isObject(payload.action) ? payload.action : null;
  const repo = field(action, "repo");
  const pr = intField(action, "pr");
  const assertions = payload?.assertions;
  const first = Array.isArray(assertions) && isObject(assertions[0]) ? assertions[0] : null;
  const credentialId = field(first, "credential_id");
  const login = lookup(context.credentialOwners, credentialId);
  let text: string;
  if (login && repo && pr !== null) {
    text = `${login} signed a release of ${repo} #${pr}`;
  } else if (repo && pr !== null) {
    text = `A key signed a release of ${repo} #${pr}`;
  } else if (login) {
    text = `${login} signed a release`;
  } else {
    text = "A release was signed with a key.";
  }
  return { text, warning: false };
}

function proposalCreated(
  event: EventRecord,
  payload: Record<string, unknown> | null,
  context: ActivityContext,
): Omit<ActivityRow, "seq" | "at"> | null {
  const action = payload && isObject(payload.action) ? payload.action : null;
  const kind = field(action, "action");
  const proposer = lookup(context.names, field(payload, "proposer_person_id"));
  const what = kind === "policy.change" ? "a rules change" : "a change";
  const text = proposer
    ? `${proposer} proposed ${what}`
    : kind === "policy.change"
      ? "A rules change was proposed"
      : "A change was proposed";
  const proposalId = textField(event.subject) ?? field(payload, "proposal_id");
  if (proposalId && ID_PATTERN.test(proposalId)) {
    return {
      text,
      warning: false,
      link: { to: proposalPath(proposalId), label: "Open change" },
    };
  }
  return { text, warning: false };
}

function credentialEvent(
  event: EventRecord,
  payload: Record<string, unknown> | null,
  context: ActivityContext,
): { pid: string | null; credentialId: string | null } {
  const credentialId = textField(event.subject) ?? field(payload, "credential_id");
  const personId = field(payload, "person_id");
  return { pid: personId, credentialId };
}

function personAdded(
  event: EventRecord,
  payload: Record<string, unknown> | null,
  context: ActivityContext,
): Omit<ActivityRow, "seq" | "at"> | null {
  const personId = textField(event.subject) ?? field(payload, "person_id");
  const login = lookup(context.names, personId);
  return { text: login ? `${login} was added` : "A person was added", warning: false };
}

function personLinked(
  event: EventRecord,
  payload: Record<string, unknown> | null,
  context: ActivityContext,
): Omit<ActivityRow, "seq" | "at"> | null {
  const login =
    field(payload, "github_login") ??
    lookup(context.names, textField(event.subject) ?? field(payload, "person_id"));
  return { text: login ? `${login} linked GitHub` : "A person linked GitHub", warning: false };
}

function credentialOwnedEvent(
  event: EventRecord,
  payload: Record<string, unknown> | null,
  context: ActivityContext,
  words: (login: string | null) => { text: string; warning: boolean },
): Omit<ActivityRow, "seq" | "at"> | null {
  const { pid, credentialId } = credentialEvent(event, payload, context);
  const login = lookup(context.names, pid) ?? lookup(context.credentialOwners, credentialId);
  return words(login);
}

function rowsForEvent(
  event: EventRecord,
  opened: Map<string, OpenedPR>,
  context: ActivityContext,
): Omit<ActivityRow, "seq" | "at"> | null {
  const payload = isObject(event.payload) ? event.payload : null;
  switch (event.type) {
    case "decision.recorded":
      return decisionRecorded(event, payload, opened);
    case "release.recorded":
      return releaseRecorded(payload, context);
    case "proposal.created":
      return proposalCreated(event, payload, context);
    case "policy.version":
      return { text: "New rules took effect", warning: false };
    case "person.added":
      return personAdded(event, payload, context);
    case "person.github_linked":
      return personLinked(event, payload, context);
    case "credential.enrolled":
      return credentialOwnedEvent(event, payload, context, (login) => ({
        text: login ? `${login} created a key` : "A key was created",
        warning: false,
      }));
    case "credential.revoked":
      return credentialOwnedEvent(event, payload, context, (login) => ({
        text: login ? `A key of ${login} was revoked` : "A key was revoked",
        warning: false,
      }));
    case "credential.counter_regression":
      return credentialOwnedEvent(event, payload, context, (login) => ({
        text: login
          ? `A key of ${login} sent an old counter. It may have been copied.`
          : "A key sent an old counter. It may have been copied.",
        warning: true,
      }));
    case "api_token.issued":
      return { text: "An API token was issued", warning: false };
    case "api_token.revoked":
      return { text: "An API token was revoked", warning: false };
    default:
      return null;
  }
}

/** Up to limit rows from the page, newest first; unknown event types are left out. */
export function activityRows(
  events: readonly EventRecord[],
  context: ActivityContext = {},
  limit = 8,
): ActivityRow[] {
  const opened = decisionOpened(events);
  const rows: ActivityRow[] = [];
  for (const event of events) {
    if (!event || typeof event.seq !== "number" || !Number.isFinite(event.seq)) {
      continue;
    }
    if (typeof event.type !== "string") {
      continue;
    }
    const row = rowsForEvent(event, opened, context);
    if (!row) {
      continue;
    }
    rows.push({
      seq: event.seq,
      at: typeof event.at === "string" ? event.at : "",
      ...row,
    });
  }
  rows.sort((a, b) => b.seq - a.seq);
  return rows.slice(0, Math.max(0, limit));
}

/** What the activity block says when there are no rows to show. */
export function activityEmptyText(head: number): string {
  if (!Number.isFinite(head) || head <= 0) {
    return "No activity yet.";
  }
  return "Nothing to show from the last 100 events.";
}

/** Login maps for activity rows, from the People and Keys reads. */
export function activityContext(
  people: readonly PersonEntry[] | undefined,
  keys: readonly CredentialSummary[] | undefined,
): ActivityContext {
  const names: Record<string, string> = {};
  for (const person of people ?? []) {
    if (person && typeof person.person_id === "string" && typeof person.github_login === "string" && person.github_login !== "") {
      names[person.person_id] = person.github_login;
    }
  }
  const credentialOwners: Record<string, string> = {};
  for (const key of keys ?? []) {
    if (
      key &&
      typeof key.credential_id === "string" &&
      key.person &&
      typeof key.person.github_login === "string" &&
      key.person.github_login !== ""
    ) {
      credentialOwners[key.credential_id] = key.person.github_login;
    }
  }
  return { names, credentialOwners };
}
