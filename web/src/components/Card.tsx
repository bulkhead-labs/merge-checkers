import type { ReactNode } from "react";

export type CardTone = "default" | "good" | "warning" | "bad";

export interface CardProps {
  title?: ReactNode;
  eyebrow?: ReactNode;
  actions?: ReactNode;
  tone?: CardTone;
  className?: string;
  testId?: string;
  children: ReactNode;
}

export function Card({
  title,
  eyebrow,
  actions,
  tone = "default",
  className,
  testId,
  children,
}: CardProps) {
  const classes = ["card", tone !== "default" ? `card-${tone}` : "", className]
    .filter(Boolean)
    .join(" ");
  const hasHeader = Boolean(title || eyebrow || actions);
  return (
    <div className={classes} data-testid={testId}>
      {hasHeader ? (
        <div className="card-header">
          <div>
            {eyebrow ? <p className="card-eyebrow">{eyebrow}</p> : null}
            {title ? <h3 className="card-title">{title}</h3> : null}
          </div>
          {actions ? <div className="card-actions">{actions}</div> : null}
        </div>
      ) : null}
      <div className="card-body">{children}</div>
    </div>
  );
}
