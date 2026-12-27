import type { ReactNode } from "react";
import { TEST_IDS } from "../testids";
import { Callout } from "./Callout";

export interface ProblemBannerProps {
  message: string | null | undefined;
  testId?: string;
  role?: "alert" | "status";
}

export function ProblemBanner({
  message,
  testId = TEST_IDS.errorBanner,
  role = "alert",
}: ProblemBannerProps): ReactNode {
  if (!message) {
    return null;
  }
  return (
    <Callout tone="bad" role={role} className="problem-banner" testId={testId}>
      {message}
    </Callout>
  );
}
