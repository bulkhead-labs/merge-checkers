import type { ReactNode } from "react";

export interface PageHeaderProps {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  id?: string;
  className?: string;
}

export function PageHeader({
  title,
  description,
  actions,
  id,
  className,
}: PageHeaderProps) {
  const classes = ["page-header", className].filter(Boolean).join(" ");
  return (
    <header className={classes}>
      <div className="page-header-text">
        <h2 id={id}>{title}</h2>
        {description ? <p>{description}</p> : null}
      </div>
      {actions ? <div className="page-header-actions">{actions}</div> : null}
    </header>
  );
}
