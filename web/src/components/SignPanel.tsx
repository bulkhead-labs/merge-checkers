import type { ReactNode } from "react";
import { FieldList } from "./FieldList";
import { TextBlock } from "./TextBlock";

export interface SignPanelProps {
  quorum: ReactNode;
  signers: ReactNode;
  signedText: string;
  signedTextTestId: string;
  digest: string;
  digestTestId: string;
  digestLabel?: string;
  callouts?: ReactNode;
  footer?: ReactNode;
}

/**
 * Shared signing sidebar for release and proposal approval: the body scrolls
 * (quorum, signers and the exact signed text), while the digest, callouts and
 * button stay in a fixed footer. On a short window long callouts scroll on
 * their own; `footer` never does, so anything that must stay beside the button
 * belongs there.
 */
export function SignPanel({
  quorum,
  signers,
  signedText,
  signedTextTestId,
  digest,
  digestTestId,
  digestLabel = "What you are signing",
  callouts = null,
  footer = null,
}: SignPanelProps) {
  return (
    <aside className="sign-panel" data-testid="sign-panel" aria-label="Sign">
      <div
        className="sign-panel-body"
        data-testid="sign-panel-body"
        tabIndex={0}
        role="region"
        aria-label="Signed text and approvals"
      >
        {quorum}
        {signers}
        <div className="sign-panel-signed">
          <TextBlock text={signedText} label={digestLabel} testId={signedTextTestId} />
        </div>
      </div>
      <div className="sign-panel-footer">
        <FieldList
          fields={[
            {
              label: "Digest",
              value: digest,
              mono: true,
              testId: digestTestId,
            },
          ]}
        />
        <div className="sign-panel-callouts">{callouts}</div>
        {footer}
      </div>
    </aside>
  );
}
