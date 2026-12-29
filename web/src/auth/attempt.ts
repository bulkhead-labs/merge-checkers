import { useEffect, useRef, useState } from "react";

/**
 * One opened link or code, as seen by the requests it starts. A page changes to
 * another link without reloading, so an answer has to ask whether the link it
 * belongs to is still open before it shows, stores, drops or opens anything.
 */
export interface Attempt {
  /** False once another link or code was opened, or the page was left. */
  isCurrent(): boolean;
  /** Like isCurrent, but still true after the page itself was left. */
  isLatest(): boolean;
  /**
   * Aborted when another link or code is opened. For the GitHub start and finish
   * calls: a late answer would also set or clear the sign-in cookie that the
   * newer link uses.
   */
  readonly signal: AbortSignal;
}

export interface Attempts {
  /** Another link or code was opened: answers for the earlier one no longer count. */
  begin(): Attempt;
  /** The attempt on screen now; take it before awaiting anything. */
  current(): Attempt;
}

export function createAttempts(isMounted: () => boolean): Attempts {
  let latest = open();

  function open(): Attempt & { abort(): void } {
    const controller = new AbortController();
    const attempt = {
      isLatest: () => latest === attempt,
      isCurrent: () => latest === attempt && isMounted(),
      signal: controller.signal,
      abort: () => controller.abort(),
    };
    return attempt;
  }

  return {
    begin() {
      const previous = latest;
      latest = open();
      previous.abort();
      return latest;
    },
    current: () => latest,
  };
}

/** The attempts of one mounted page. Call it before the page's own effects. */
export function useAttempts(): Attempts {
  const mountedRef = useRef(false);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
  const [attempts] = useState(() => createAttempts(() => mountedRef.current));
  return attempts;
}
