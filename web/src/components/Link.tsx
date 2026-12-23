import type { MouseEvent, ReactNode } from "react";
import { navigate, safeInternalPath } from "../routes";

export interface LinkProps {
  to: string;
  children: ReactNode;
  className?: string;
  disabled?: boolean;
  title?: string;
  "data-testid"?: string;
}

export function Link({
  to,
  children,
  className,
  disabled = false,
  title,
  "data-testid": testId,
}: LinkProps) {
  const target = safeInternalPath(to) ?? "/";
  const onClick = (event: MouseEvent<HTMLAnchorElement>) => {
    if (disabled) {
      event.preventDefault();
      return;
    }
    if (
      event.defaultPrevented ||
      event.button !== 0 ||
      event.metaKey ||
      event.altKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.currentTarget.target === "_blank"
    ) {
      return;
    }
    event.preventDefault();
    navigate(target);
  };
  return (
    <a
      href={target}
      className={className}
      data-testid={testId}
      onClick={onClick}
      aria-disabled={disabled ? "true" : undefined}
      title={title}
    >
      {children}
    </a>
  );
}
