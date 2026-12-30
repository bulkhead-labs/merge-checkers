import type { Ref } from "react";
import type { ExplainHold, PRDetail } from "../api/client";
import { currentHint, pageDenies } from "../lib/denywords";
import { releasedLine, releasePanelState } from "../lib/prwords";
import { TEST_IDS } from "../testids";
import { Link } from "./Link";
import { ProblemBanner } from "./ProblemBanner";

/** Why there is nothing to sign now, when the page hasn't read that back yet. */
export interface ReleaseSigned {
  state: "recorded" | "sent" | "stale";
  text: string;
}

export interface ReleasePanelProps {
  detail: PRDetail;
  explain: ExplainHold | null;
  names?: Record<string, string> | null;
  busy?: boolean;
  error?: string | null;
  notice?: string | null;
  /** Takes the place of the state and the button, so nobody signs twice. */
  signed?: ReleaseSigned | null;
  panelRef?: Ref<HTMLElement>;
  buttonRef?: Ref<HTMLButtonElement>;
  onStartRelease?: () => void;
}

/** The release panel on the PR page: state in words, then the one action. */
export function ReleasePanel({
  detail,
  explain,
  names = null,
  busy = false,
  error = null,
  notice = null,
  signed = null,
  panelRef,
  buttonRef,
  onStartRelease,
}: ReleasePanelProps) {
  const state = releasePanelState(detail, explain);
  const released = state.state === "released";
  return (
    <aside
      ref={panelRef}
      tabIndex={-1}
      className="release-panel"
      data-testid={TEST_IDS.releasePanel}
      data-state={signed ? signed.state : state.state}
      data-deny={pageDenies(detail).state}
      aria-label="Release"
    >
      <h3 className="release-panel-title">Release</h3>
      {signed ? (
        <p className="release-panel-text" role="status">
          {signed.text}
        </p>
      ) : state.keysLink ? (
        <p className="release-panel-text">
          {state.denied}Your key is too new to release yet. See <Link to="/keys">My keys</Link> for when it&apos;s
          ready.
        </p>
      ) : (
        <p className="release-panel-text">{state.text}</p>
      )}
      {released && !signed ? (
        <p className="release-panel-released">
          {releasedLine(currentHint(detail, explain)?.summary, names)}
        </p>
      ) : null}
      {notice ? (
        <p className="hint release-panel-notice" role="status">
          {notice}
        </p>
      ) : null}
      <ProblemBanner message={error} />
      {state.button && !signed ? (
        <button
          ref={buttonRef}
          type="button"
          className={state.button.variant === "primary" ? "button button-primary" : "button button-secondary"}
          data-testid={TEST_IDS.releaseStartButton}
          onClick={onStartRelease}
          disabled={busy}
        >
          {busy ? "Starting release…" : state.button.label}
        </button>
      ) : null}
    </aside>
  );
}
