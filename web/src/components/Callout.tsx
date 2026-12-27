import type { ReactNode } from "react";

export type CalloutTone = "info" | "good" | "warning" | "bad";

export interface CalloutProps {
  tone?: CalloutTone;
  title?: ReactNode;
  children: ReactNode;
  className?: string;
  testId?: string;
  role?: "alert" | "status";
}

function CalloutIcon({ tone }: { tone: CalloutTone }) {
  return (
    <span className="callout-icon" aria-hidden="true">
      <svg viewBox="0 0 16 16" width="15" height="15" focusable="false">
        {tone === "good" ? (
          <path
            d="M3.2 8.3 6.4 11.4 12.8 4.9"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        ) : null}
        {tone === "bad" || tone === "warning" ? (
          <>
            <path
              d="M8 2.4 14 13H2L8 2.4Z"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.6"
              strokeLinejoin="round"
            />
            <path
              d="M8 6v3.4M8 11.2v.1"
              stroke="currentColor"
              strokeWidth="1.7"
              strokeLinecap="round"
            />
          </>
        ) : null}
        {tone === "info" ? (
          <>
            <circle cx="8" cy="8" r="5.5" fill="none" stroke="currentColor" strokeWidth="1.6" />
            <path d="M8 7.2v3.4M8 5.1v.1" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
          </>
        ) : null}
      </svg>
    </span>
  );
}

export function Callout({
  tone = "info",
  title,
  children,
  className,
  testId,
  role,
}: CalloutProps) {
  const classes = ["callout", `callout-${tone}`, className].filter(Boolean).join(" ");
  return (
    <div
      className={classes}
      role={role ?? (tone === "bad" ? "alert" : undefined)}
      data-testid={testId}
      data-tone={tone}
    >
      <CalloutIcon tone={tone} />
      <div className="callout-content">
        {title ? <div className="callout-title">{title}</div> : null}
        <div className="callout-body">{children}</div>
      </div>
    </div>
  );
}
