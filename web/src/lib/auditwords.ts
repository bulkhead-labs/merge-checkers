import type { EventRecord } from "../api/client";
import {
  checkedRepo,
  decisionOpened,
  field,
  intField,
  isObject,
  lookup,
  proposalWhat,
  sharedEventSentence,
  textField,
  type ActivityContext,
  type OpenedPR,
} from "./activity";

/**
 * Plain words for every event type the gate records, for the Audit screen.
 * The 11 Overview types share activity.ts wording; the other 20 are here.
 * Every sentence contains only checked repos, logins, check ids, addresses,
 * numbers and fixed words. A missing or malformed field falls back to a
 * general sentence, and an unknown type is named as text, never guessed.
 */

export interface AuditRow {
  event: EventRecord;
  /** Finite event seq, or null when the event carries no usable seq. */
  seq: number | null;
  at: string;
  /** The sentence, or the opening words of an unknown-type row. */
  text: string;
  /** For an unknown type only: its name, rendered as a text node in <code>. */
  code?: string;
  unknown: boolean;
  warning: boolean;
}

const CHECK_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;
const ADDRESS_PATTERN =
  /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

function checkedCheck(value: unknown): string | null {
  return typeof value === "string" && CHECK_PATTERN.test(value) ? value : null;
}

function checkedAddress(value: unknown): string | null {
  if (typeof value !== "string" || !ADDRESS_PATTERN.test(value)) {
    return null;
  }
  if (/^\d+(?:\.\d+)*$/.test(value)) {
    return null;
  }
  return value;
}

function prLabel(repo: string | null, pr: number | null): string | null {
  return repo && pr !== null ? `${repo} #${pr}` : null;
}

function decisionLabel(opened: Map<string, OpenedPR>, decisionId: string | null): string | null {
  const pr = decisionId ? opened.get(decisionId) : undefined;
  return pr ? `${pr.repo} #${pr.pr}` : null;
}

function outcomeWord(kind: string | null): string | null {
  switch (kind) {
    case "pass":
      return "passed";
    case "deny":
      return "objected";
    case "grey":
      return "wasn't sure";
    case "error":
      return "couldn't finish";
    default:
      return null;
  }
}

function proposalActions(events: readonly EventRecord[]): Map<string, unknown> {
  const out = new Map<string, unknown>();
  for (const event of events) {
    if (!event || event.type !== "proposal.created") {
      continue;
    }
    const payload = isObject(event.payload) ? event.payload : null;
    const id = textField(event.subject) ?? field(payload, "proposal_id");
    if (id) {
      out.set(id, payload ? payload.action : undefined);
    }
  }
  return out;
}

function proposalForEvent(
  event: EventRecord,
  payload: Record<string, unknown> | null,
  actions: Map<string, unknown>,
): unknown {
  const id = field(payload, "proposal_id") ?? textField(event.subject);
  return id ? actions.get(id) : undefined;
}

function unknownRow(event: EventRecord): AuditRow {
  const name = typeof event.type === "string" && event.type !== "" ? event.type : "—";
  return {
    event,
    seq: typeof event.seq === "number" && Number.isFinite(event.seq) ? event.seq : null,
    at: typeof event.at === "string" ? event.at : "",
    text: "This page doesn't know this event type:",
    code: name,
    unknown: true,
    warning: false,
  };
}

function sentenceForEvent(
  event: EventRecord,
  opened: Map<string, OpenedPR>,
  actions: Map<string, unknown>,
  context: ActivityContext,
): { text: string; warning: boolean } | null {
  const payload = isObject(event.payload) ? event.payload : null;
  switch (event.type) {
    case "decision.recorded":
    case "release.recorded":
    case "proposal.created":
    case "policy.version":
    case "person.added":
    case "person.github_linked":
    case "credential.enrolled":
    case "credential.revoked":
    case "credential.counter_regression":
    case "api_token.issued":
    case "api_token.revoked": {
      const shared = sharedEventSentence(event, opened, context);
      return shared ? { text: shared.text, warning: shared.warning } : null;
    }
    case "pr.snapshot": {
      const label = prLabel(checkedRepo(field(payload, "repo")), intField(payload, "pr")) ?? "a pull request";
      const complete = payload && typeof payload.complete === "boolean" ? payload.complete : null;
      const text = `The gate recorded which files ${label} changes${complete === false ? ", but the record is incomplete" : ""}`;
      return { text, warning: false };
    }
    case "pr.input": {
      const label = prLabel(checkedRepo(field(payload, "repo")), intField(payload, "pr")) ?? "a pull request";
      const readable = payload && typeof payload.readable === "boolean" ? payload.readable : null;
      const text = `The gate recorded the content of ${label} for its checks${readable === false ? ", but not all of it could be read" : ""}`;
      return { text, warning: false };
    }
    case "decision.opened": {
      const key = payload && isObject(payload.key) ? payload.key : null;
      const label = prLabel(checkedRepo(field(key, "repo")), intField(payload, "pr")) ?? "a pull request";
      const checks = payload?.checks;
      if (Array.isArray(checks) && checks.every((check) => typeof check === "string")) {
        const count = checks.length;
        return {
          text: `The gate opened a decision on ${label}, with ${count} ${count === 1 ? "check" : "checks"}`,
          warning: false,
        };
      }
      return { text: `The gate opened a decision on ${label}`, warning: false };
    }
    case "run.recorded": {
      const check = checkedCheck(field(payload, "check"));
      const decisionId = field(payload, "decision") ?? textField(event.subject);
      const label = decisionLabel(opened, decisionId) ?? "a pull request";
      const subject = check ? `Check ${check}` : "A check";
      // An error outcome can be recorded when the gate refused to run the
      // check (rate_limited, input_too_large, spend_cap_exceeded,
      // no_implementation) or when the run was lost, so never say it ran.
      if (field(payload, "outcome") === "error") {
        return { text: `${subject} couldn't finish on ${label}`, warning: false };
      }
      const outcome = outcomeWord(field(payload, "outcome"));
      const text = outcome
        ? `${subject} ran on ${label} and ${outcome}`
        : check
          ? `A run of check ${check} on ${label} was recorded`
          : `A run of a check on ${label} was recorded`;
      return { text, warning: false };
    }
    case "verdict.recorded": {
      const check = checkedCheck(field(payload, "check"));
      const decisionId = field(payload, "decision") ?? textField(event.subject);
      const label = decisionLabel(opened, decisionId) ?? "a pull request";
      const outcome = outcomeWord(field(payload, "kind"));
      const subject = check ? `check ${check}` : "a check";
      const base = `The result of ${subject} on ${label} was recorded`;
      return { text: outcome ? `${base}: it ${outcome}` : base, warning: false };
    }
    case "release.requested": {
      const action = payload && isObject(payload.action) ? payload.action : null;
      const label = prLabel(checkedRepo(field(action, "repo")), intField(action, "pr"));
      return { text: label ? `A release of ${label} was requested` : "A release was requested", warning: false };
    }
    case "deny.recorded": {
      // The reason is hostile text and never shown here.
      const action = payload && isObject(payload.action) ? payload.action : null;
      const label = prLabel(checkedRepo(field(action, "repo")), intField(action, "pr"));
      const assertions = payload?.assertions;
      const first = Array.isArray(assertions) && isObject(assertions[0]) ? assertions[0] : null;
      const login = lookup(context.credentialOwners, field(first, "credential_id"));
      return {
        text: login ? `${login} denied ${label ?? "a pull request"}` : `${label ?? "A pull request"} was denied`,
        warning: false,
      };
    }
    case "signer.posting":
    case "signer.settled": {
      const key = payload && isObject(payload.key) ? payload.key : null;
      const decisionId = field(payload, "decision_id") ?? textField(event.subject);
      const pr = decisionId ? opened.get(decisionId) : undefined;
      const repo = checkedRepo(field(key, "repo"));
      const label = pr ? `${pr.repo} #${pr.pr}` : repo ? `a pull request in ${repo}` : null;
      if (event.type === "signer.posting") {
        const text = "The signer was about to report success to GitHub";
        return { text: label ? `${text} for ${label}` : text, warning: false };
      }
      const conclusion = field(payload, "conclusion");
      const result = conclusion === "success" || conclusion === "failure" ? conclusion : null;
      let text: string;
      if (result) {
        text = label ? `The signer reported ${result} to GitHub for ${label}` : `The signer reported ${result} to GitHub`;
      } else {
        text = label ? `The signer reported a result to GitHub for ${label}` : "The signer reported a result to GitHub";
      }
      return { text, warning: false };
    }
    case "credential.asserted": {
      const login =
        lookup(context.names, field(payload, "person_id")) ??
        lookup(context.credentialOwners, field(payload, "credential_id") ?? textField(event.subject));
      const purpose = field(payload, "purpose");
      let actionText: string;
      if (purpose === "sign_in") {
        actionText = "used a key to sign in";
      } else if (purpose === "release") {
        const pr = opened.get(field(payload, "action") ?? "");
        actionText = pr
          ? `used a key to sign a release of ${pr.repo} #${pr.pr}`
          : "used a key to sign a release";
      } else if (purpose === "proposal") {
        actionText = "used a key to approve a change";
      } else if (purpose === "deny") {
        actionText = "used a key to deny a pull request";
      } else if (purpose === "reject") {
        actionText = "used a key to reject a suggested change";
      } else if (purpose === "enroll") {
        // Only the confirmation: whether a key was added is an event of its own.
        actionText = "used a key to confirm adding a key";
      } else {
        actionText = "used a key";
      }
      const text = login
        ? `${login} ${actionText}`
        : `A key was used${actionText.slice("used a key".length)}`;
      return { text, warning: false };
    }
    case "session.started": {
      const login = lookup(context.names, field(payload, "person_id"));
      return { text: login ? `${login} signed in` : "A session started", warning: false };
    }
    case "session.ended":
      return { text: "A session ended", warning: false };
    case "gate.rp_configured": {
      const address = checkedAddress(field(payload, "rp_id"));
      return {
        text: address
          ? `Keys for this gate were set up for the address ${address}`
          : "Keys for this gate were set up",
        warning: false,
      };
    }
    case "repo.identified": {
      const name = checkedRepo(field(payload, "name"));
      return {
        text: name
          ? `The gate recorded the GitHub id of repository ${name}`
          : "The gate recorded a repository's GitHub id",
        warning: false,
      };
    }
    case "person.roles_set": {
      const login =
        lookup(context.names, field(payload, "person_id")) ??
        lookup(context.names, textField(event.subject));
      return { text: login ? `${login}'s roles were set` : "A person's roles were set", warning: false };
    }
    case "person.removed": {
      const login =
        lookup(context.names, field(payload, "person_id")) ??
        lookup(context.names, textField(event.subject));
      return { text: login ? `${login} was removed` : "A person was removed", warning: false };
    }
    case "proposal.approved": {
      const login = lookup(context.names, field(payload, "person_id"));
      const what = proposalWhat(proposalForEvent(event, payload, actions), context);
      let text: string;
      if (login && what) {
        text = `${login} approved ${what}`;
      } else if (login) {
        text = `${login} approved a change`;
      } else if (what) {
        text = `A change was approved: ${what}`;
      } else {
        text = "A change was approved";
      }
      return { text, warning: false };
    }
    case "proposal.applied": {
      const what = proposalWhat(proposalForEvent(event, payload, actions), context);
      return {
        text: what ? `A change took effect: ${what}` : "A change took effect",
        warning: false,
      };
    }
    case "proposal.superseded": {
      const reason = field(payload, "reason");
      let text = "A change was dropped";
      if (reason === "stale_base") {
        text = "A change was dropped because the rules changed first";
      } else if (reason === "precondition") {
        text = "A change was dropped because it could no longer be applied";
      }
      return { text, warning: false };
    }
    case "proposal.rejected": {
      const login = lookup(context.names, field(payload, "person_id"));
      const id = textField(event.subject);
      const what = proposalWhat(id ? actions.get(id) : undefined, context);
      let text: string;
      if (login) {
        text = `${login} rejected ${what ?? "a suggested change"}`;
      } else if (what) {
        text = `A suggested change was rejected: ${what}`;
      } else {
        text = "A suggested change was rejected";
      }
      return { text, warning: false };
    }
    default:
      return null;
  }
}

/** Rows for every event, newest first; unknown types get the unknown row. */
export function auditRows(
  events: readonly EventRecord[],
  context: ActivityContext = {},
): AuditRow[] {
  const opened = decisionOpened(events);
  const actions = proposalActions(events);
  const rows: AuditRow[] = [];
  for (const event of events) {
    if (!event || typeof event !== "object") {
      continue;
    }
    const sentence = sentenceForEvent(event, opened, actions, context);
    if (!sentence) {
      rows.push(unknownRow(event));
      continue;
    }
    rows.push({
      event,
      seq: typeof event.seq === "number" && Number.isFinite(event.seq) ? event.seq : null,
      at: typeof event.at === "string" ? event.at : "",
      text: sentence.text,
      unknown: false,
      warning: sentence.warning,
    });
  }
  rows.sort((a, b) => (b.seq ?? Number.NEGATIVE_INFINITY) - (a.seq ?? Number.NEGATIVE_INFINITY));
  return rows;
}
