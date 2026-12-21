import type { ReactNode } from "react";
import { TEST_IDS } from "../testids";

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
    <div className="problem-banner" role={role} data-testid={testId}>
      {message}
    </div>
  );
}
