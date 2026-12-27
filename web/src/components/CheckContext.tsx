import type { ReactNode } from "react";
import { checkContextFor } from "../lib/checkname";

function shortBase(baseSha: string | null | undefined): string {
  const sha = baseSha ?? "";
  return sha.length > 7 ? sha.slice(0, 7) : sha;
}

export interface CheckContextProps {
  baseRef: string | null | undefined;
  baseSha: string | null | undefined;
  testId?: string;
}

/**
 * Shows the per-base GitHub check name with the short gated base commit under
 * it in smaller text.
 */
export function CheckContext({ baseRef, baseSha, testId }: CheckContextProps): ReactNode {
  const ref = baseRef ?? "";
  const name = ref ? checkContextFor(ref) : "";
  const sha = shortBase(baseSha);
  return (
    <span className="check-context" data-testid={testId}>
      <span className="check-context-name mono">{name || "—"}</span>
      <span className="check-context-base hint">base {sha || "—"}</span>
    </span>
  );
}
