import type { ReactNode } from "react";

export interface EmptyStateProps {
  title?: ReactNode;
  children?: ReactNode;
  action?: ReactNode;
  className?: string;
  testId?: string;
}

export function EmptyState({ title, children, action, className, testId }: EmptyStateProps) {
  const classes = ["empty-state", className].filter(Boolean).join(" ");
  return (
    <div className={classes} data-testid={testId}>
      {title ? <h3 className="empty-state-title">{title}</h3> : null}
      {children ? <p className="empty-state-message">{children}</p> : null}
      {action ? <div className="empty-state-action">{action}</div> : null}
    </div>
  );
}
