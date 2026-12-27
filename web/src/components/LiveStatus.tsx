import type { LiveFeedStatus } from "../lib/useEvents";
import { TEST_IDS } from "../testids";

export const LIVE_UNHEALTHY_MESSAGE =
  "The gate's event log failed its check. Don't release anything until an admin has looked at it.";
export const LIVE_OFF_MESSAGE = "Live updates are off. Use Refresh.";

export interface LiveStatusProps {
  status: LiveFeedStatus;
}

/** Small live-updates indicator next to Refresh; never renders event payloads. */
export function LiveStatus({ status }: LiveStatusProps) {
  const text =
    status === "live"
      ? "Live updates are on."
      : status === "unhealthy"
        ? LIVE_UNHEALTHY_MESSAGE
        : status === "connecting"
          ? "Connecting to live updates…"
          : LIVE_OFF_MESSAGE;
  return (
    <span
      className={`live-status live-status-${status}`}
      data-testid={TEST_IDS.liveStatus}
      data-state={status}
      role="status"
    >
      {text}
    </span>
  );
}
