import type { ReleaseAction, ReleaseRequest } from "../api/client";
import type { SignedFieldRow } from "../components/SignedFields";
import { checkContextFor } from "./checkname";

export function formatExpiresUnix(unixSeconds: number): string {
  const date = new Date(unixSeconds * 1000);
  if (Number.isNaN(date.getTime())) {
    return String(unixSeconds);
  }
  return `${unixSeconds} (${date.toISOString().replace(".000Z", "Z")})`;
}

export function releaseActionRows(action: ReleaseAction): SignedFieldRow[] {
  return [
    { label: "action", value: action.action },
    { label: "org", value: action.org },
    { label: "repo", value: action.repo },
    { label: "pr", value: String(action.pr) },
    { label: "head", value: action.head, mono: true },
    { label: "base", value: action.base, mono: true },
    { label: "base_ref", value: action.base_ref, mono: true },
    {
      label: "check",
      value: checkContextFor(action.base_ref) || "—",
      mono: true,
      hint: `base ${action.base.length > 7 ? action.base.slice(0, 7) : action.base}`,
    },
    { label: "decision", value: action.decision, mono: true },
    { label: "policy_hash", value: action.policy_hash, mono: true },
    { label: "nonce", value: action.nonce, mono: true },
    { label: "expires", value: formatExpiresUnix(action.expires), mono: true },
  ];
}

export function releaseApprovalNotice(updated: ReleaseRequest): string {
  if (updated.status === "released" || updated.quorum.satisfied) {
    return "Release recorded.";
  }
  if (updated.status === "expired" || updated.status === "superseded") {
    return "Approval recorded — the request is no longer open.";
  }
  const remaining = Math.max(0, updated.quorum.required_people - updated.quorum.approved_people);
  return `Approval recorded — waiting for ${remaining} more people.`;
}

export function releaseRefusalMessage(viewerReason: string | null): string {
  const base = "Nothing was released. You're not allowed to release this.";
  return viewerReason ? `${base} ${viewerReason}` : base;
}
