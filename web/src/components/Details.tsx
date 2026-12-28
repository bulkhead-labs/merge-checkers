import { useEffect, useRef, useState, type ReactNode } from "react";

export interface DetailsProps {
  summary: ReactNode;
  children: ReactNode;
  /** Opens it, at first or later. It never closes it again; the reader does. */
  defaultOpen?: boolean;
  className?: string;
  testId?: string;
}

export function Details({ summary, children, defaultOpen = false, className, testId }: DetailsProps) {
  const classes = ["details", className].filter(Boolean).join(" ");
  const ref = useRef<HTMLDetailsElement>(null);
  const [openAtFirst] = useState(defaultOpen);
  useEffect(() => {
    if (defaultOpen) {
      ref.current?.setAttribute("open", "");
    }
  }, [defaultOpen]);
  return (
    <details ref={ref} className={classes} open={openAtFirst ? true : undefined} data-testid={testId}>
      <summary className="details-summary">{summary}</summary>
      <div className="details-body">{children}</div>
    </details>
  );
}
