import { useCallback, useState } from "react";
import { Button } from "./Button";

export interface CopyFieldProps {
  value: string;
  label?: string;
  copyLabel?: string;
  copiedLabel?: string;
  className?: string;
  testId?: string;
  inputTestId?: string;
}

export function CopyField({
  value,
  label,
  copyLabel = "Copy",
  copiedLabel = "Copied",
  className,
  testId,
  inputTestId,
}: CopyFieldProps) {
  const [copied, setCopied] = useState(false);
  const onCopy = useCallback(() => {
    if (typeof navigator === "undefined" || !navigator.clipboard) {
      return;
    }
    void navigator.clipboard.writeText(value).then(
      () => setCopied(true),
      () => setCopied(false),
    );
  }, [value]);
  const classes = ["copy-field", className].filter(Boolean).join(" ");
  const inputLabel = label ?? "Value";
  return (
    <div className={classes} data-testid={testId}>
      {label ? <div className="field-label">{label}</div> : null}
      <div className="copy-field-row">
        <input
          type="text"
          className="copy-field-input mono"
          readOnly
          value={value}
          aria-label={inputLabel}
          data-testid={inputTestId}
          onFocus={(event) => event.currentTarget.select()}
        />
        <Button
          variant="secondary"
          onClick={onCopy}
          aria-label={`${copied ? copiedLabel : copyLabel} ${inputLabel}`}
        >
          {copied ? copiedLabel : copyLabel}
        </Button>
      </div>
    </div>
  );
}
