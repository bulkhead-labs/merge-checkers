import { useCallback, useEffect, useState } from "react";
import { Button } from "./Button";

export interface CopyFieldProps {
  value: string;
  label?: string;
  copyLabel?: string;
  copiedLabel?: string;
  failedLabel?: string;
  className?: string;
  testId?: string;
  inputTestId?: string;
}

type CopyState = "idle" | "copied" | "failed";

export function CopyField({
  value,
  label,
  copyLabel = "Copy",
  copiedLabel = "Copied",
  failedLabel = "Copy failed",
  className,
  testId,
  inputTestId,
}: CopyFieldProps) {
  const [state, setState] = useState<CopyState>("idle");

  useEffect(() => {
    setState("idle");
  }, [value]);

  const onCopy = useCallback(() => {
    if (typeof navigator === "undefined" || !navigator.clipboard) {
      setState("failed");
      return;
    }
    void navigator.clipboard.writeText(value).then(
      () => setState("copied"),
      () => setState("failed"),
    );
  }, [value]);
  const classes = ["copy-field", className].filter(Boolean).join(" ");
  const inputLabel = label ?? "Value";
  const buttonLabel =
    state === "copied" ? copiedLabel : state === "failed" ? failedLabel : copyLabel;
  const announcement =
    state === "copied"
      ? `${copiedLabel} ${inputLabel}`
      : state === "failed"
        ? `${failedLabel}. Select the text and copy it manually.`
        : "";
  return (
    <div className={classes} data-testid={testId}>
      {label ? <div className="field-label">{label}</div> : null}
      <div className="copy-field-row">
        <input
          type="text"
          className="copy-field-input mono"
          readOnly
          autoComplete="off"
          value={value}
          aria-label={inputLabel}
          data-testid={inputTestId}
          onFocus={(event) => event.currentTarget.select()}
        />
        <Button
          variant="secondary"
          onClick={onCopy}
          aria-label={`${buttonLabel} ${inputLabel}`}
        >
          {buttonLabel}
        </Button>
      </div>
      <span className="visually-hidden" role="status" aria-live="polite">
        {announcement}
      </span>
    </div>
  );
}
