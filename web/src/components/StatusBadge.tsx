import type { ReactNode } from "react";

export interface StatusBadgeProps {
  status: string;
  label?: string;
}

type Tone = "good" | "warning" | "bad" | "neutral";
type IconKind = "check" | "key" | "clock" | "alert" | "dot";

const GOOD_STATUSES = new Set(["approved", "applied", "released", "pass", "active", "ok", "success"]);
const WARNING_STATUSES = new Set(["held", "pending", "open", "warning", "checking"]);
const BAD_STATUSES = new Set(["denied", "deny", "deny_recorded", "rejected", "error", "failed", "revoked", "bad", "failure"]);

export function statusTone(status: string): Tone {
  if (GOOD_STATUSES.has(status)) {
    return "good";
  }
  if (WARNING_STATUSES.has(status)) {
    return "warning";
  }
  if (BAD_STATUSES.has(status)) {
    return "bad";
  }
  return "neutral";
}

function statusIcon(status: string, tone: Tone): IconKind {
  if (status === "released") {
    return "key";
  }
  switch (tone) {
    case "good":
      return "check";
    case "warning":
      return "clock";
    case "bad":
      return "alert";
    default:
      return "dot";
  }
}

function StatusIcon({ kind }: { kind: IconKind }) {
  return (
    <svg
      className="status-badge-icon"
      viewBox="0 0 16 16"
      width="14"
      height="14"
      aria-hidden="true"
      focusable="false"
      data-icon={kind}
    >
      {kind === "check" ? (
        <path
          d="M3.2 8.3 6.4 11.4 12.8 4.9"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      ) : null}
      {kind === "key" ? (
        <>
          <circle cx="5.2" cy="8" r="2.4" fill="none" stroke="currentColor" strokeWidth="1.7" />
          <path
            d="M7.6 8h5.6M11 8v2.4M13 8v1.8"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.7"
            strokeLinecap="round"
          />
        </>
      ) : null}
      {kind === "clock" ? (
        <>
          <circle cx="8" cy="8" r="5.4" fill="none" stroke="currentColor" strokeWidth="1.7" />
          <path
            d="M8 4.9V8l2.2 1.4"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.7"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </>
      ) : null}
      {kind === "alert" ? (
        <>
          <path
            d="M8 2.4 14 13H2L8 2.4Z"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.6"
            strokeLinejoin="round"
          />
          <path d="M8 6v3.4M8 11.2v.1" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
        </>
      ) : null}
      {kind === "dot" ? (
        <circle cx="8" cy="8" r="3.1" fill="currentColor" />
      ) : null}
    </svg>
  );
}

export function StatusBadge({ status, label }: StatusBadgeProps): ReactNode {
  const safeClass = /^[a-z0-9_-]+$/i.test(status) ? status.toLowerCase() : "unknown";
  const tone = statusTone(safeClass);
  return (
    <span
      className={`status-badge status-badge-${safeClass} tone-${tone}`}
      data-tone={tone}
    >
      <StatusIcon kind={statusIcon(safeClass, tone)} />
      <span className="status-badge-label">{label ?? status}</span>
    </span>
  );
}
