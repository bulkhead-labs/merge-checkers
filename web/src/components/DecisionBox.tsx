import type { Ref } from "react";
import { decisionBox, type BoxButton, type BoxView } from "../lib/decisionbox";
import { pageDenies, type Known } from "../lib/releasefacts";
import { TEST_IDS } from "../testids";
import { ProblemBanner } from "./ProblemBanner";
import { Words } from "./Words";

export interface DecisionBoxProps {
  known: Known;
  view: BoxView;
  /** A release is starting. */
  busy?: boolean;
  error?: string | null;
  boxRef?: Ref<HTMLElement>;
  buttonRef?: Ref<HTMLButtonElement>;
  denyRef?: Ref<HTMLButtonElement>;
  onStartRelease?: () => void;
  onDeny?: () => void;
  onReload?: () => void;
}

/** The decision box on the pull request page: the state in words, then what the reader can do. */
export function DecisionBox({
  known,
  view,
  busy = false,
  error = null,
  boxRef,
  buttonRef,
  denyRef,
  onStartRelease,
  onDeny,
  onReload,
}: DecisionBoxProps) {
  const { state, title, text, buttons, notes } = decisionBox(known, view);
  return (
    <aside
      ref={boxRef}
      tabIndex={-1}
      className="decision-box"
      data-testid={TEST_IDS.releasePanel}
      data-state={state}
      data-deny={pageDenies(known).state}
      aria-label="Decision"
    >
      <div className="decision-box-words" role="status">
        <h3 className="decision-box-title">{title}</h3>
        {text.map((sentence, index) => (
          <p key={index}>
            <Words text={sentence} />
          </p>
        ))}
        {notes.map((note, index) => (
          <p className="decision-box-note" key={`note-${index}`}>
            {note.strong ? <strong>{note.strong}</strong> : null}
            {note.strong ? " " : null}
            {note.text}
          </p>
        ))}
      </div>
      <ProblemBanner message={error} />
      {buttons.map((button) => (
        <Action
          key={button.does === "deny" ? "deny" : "state"}
          button={button}
          busy={busy}
          buttonRef={buttonRef}
          denyRef={denyRef}
          onStartRelease={onStartRelease}
          onDeny={onDeny}
          onReload={onReload}
        />
      ))}
      {buttons.some(({ does }) => does === "dialog") ? (
        <p className="hint decision-box-key">You&apos;ll need your release key.</p>
      ) : null}
    </aside>
  );
}

function Action({
  button: { label, variant, does },
  busy,
  buttonRef,
  denyRef,
  onStartRelease,
  onDeny,
  onReload,
}: { button: BoxButton } & Pick<
  DecisionBoxProps,
  "busy" | "buttonRef" | "denyRef" | "onStartRelease" | "onDeny" | "onReload"
>) {
  const className = `button button-${variant}`;
  if (does === "deny") {
    return (
      <button
        ref={denyRef}
        type="button"
        className={className}
        data-testid={TEST_IDS.denyStartButton}
        onClick={onDeny}
        disabled={busy}
      >
        {label}
      </button>
    );
  }
  return does === "reload" ? (
    <button type="button" className={className} data-testid={TEST_IDS.releaseReloadButton} onClick={onReload}>
      {label}
    </button>
  ) : (
    <button
      ref={buttonRef}
      type="button"
      className={className}
      data-testid={TEST_IDS.releaseStartButton}
      onClick={onStartRelease}
      disabled={busy}
    >
      {busy ? "Starting release…" : label}
    </button>
  );
}
