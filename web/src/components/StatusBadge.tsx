import type { ReactNode } from "react";

export interface StatusBadgeProps {
  status: string;
  label?: string;
}

export function StatusBadge({ status, label }: StatusBadgeProps): ReactNode {
  const safeClass = /^[a-z0-9_-]+$/i.test(status) ? status.toLowerCase() : "unknown";
  return (
    <span className={`status-badge status-badge-${safeClass}`}>{label ?? status}</span>
  );
}
