import type { ReactNode } from "react";

/** Shows plain text, with each `backticked` part as <code>. Text nodes only. */
export function CodeText({ text }: { text: string }): ReactNode {
  return text
    .split(/`([^`]+)`/)
    .map((part, index) => (index % 2 === 1 ? <code key={index}>{part}</code> : part));
}
