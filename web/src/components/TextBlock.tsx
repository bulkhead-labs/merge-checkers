import type { ReactNode } from "react";

export interface TextBlockProps {
  text: string;
  label?: string;
  testId?: string;
  className?: string;
}

// Untrusted text is rendered only as a React text node inside <pre>.
export function TextBlock({ text, label, testId, className }: TextBlockProps): ReactNode {
  const body = (
    <pre className={className ? `text-block ${className}` : "text-block"} data-testid={testId}>
      {text}
    </pre>
  );
  if (!label) {
    return body;
  }
  return (
    <div className="text-block-wrap">
      <div className="field-label">{label}</div>
      {body}
    </div>
  );
}
