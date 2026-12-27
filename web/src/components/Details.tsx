import type { ReactNode } from "react";

export interface DetailsProps {
  summary: ReactNode;
  children: ReactNode;
  defaultOpen?: boolean;
  className?: string;
  testId?: string;
}

export function Details({ summary, children, defaultOpen = false, className, testId }: DetailsProps) {
  const classes = ["details", className].filter(Boolean).join(" ");
  return (
    <details className={classes} open={defaultOpen ? true : undefined} data-testid={testId}>
      <summary className="details-summary">{summary}</summary>
      <div className="details-body">{children}</div>
    </details>
  );
}
