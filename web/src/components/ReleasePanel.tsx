import type { Ref } from "react";
import { releasedLine, releasePanelState } from "../lib/prwords";
import { currentHint, pageDenies, type Known } from "../lib/releasefacts";
import type { ReleaseLine } from "../lib/releasewords";
import { TEST_IDS } from "../testids";
import { Link } from "./Link";
import { ProblemBanner } from "./ProblemBanner";

export interface ReleasePanelProps {
  known: Known;
  names?: Record<string, string> | null;
  busy?: boolean;
  error?: string | null;
  notice?: string | null;
  /** Takes the place of the state and the button, so nobody signs twice. */
  signed?: Pick<ReleaseLine, "state" | "text"> | null;
  panelRef?: Ref<HTMLElement>;
  buttonRef?: Ref<HTMLButtonElement>;
  onStartRelease?: () => void;
}

/** The release panel on the PR page: state in words, then the one action. */
export function ReleasePanel({
  known,
  names = null,
  busy = false,
  error = null,
  notice = null,
  signed = null,
  panelRef,
  buttonRef,
  onStartRelease,
}: ReleasePanelProps) {
  const state = releasePanelState(known);
  const released = state.state === "released";
  return (
    <aside
      ref={panelRef}
      tabIndex={-1}
      className="release-panel"
      data-testid={TEST_IDS.releasePanel}
      data-state={signed ? signed.state : state.state}
      data-deny={pageDenies(known).state}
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
          {releasedLine(currentHint(known)?.summary, names)}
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
