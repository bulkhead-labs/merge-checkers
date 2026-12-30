import { useEffect, useId, useRef } from "react";
import type { ReactNode } from "react";

export interface DialogProps {
  open: boolean;
  title: ReactNode;
  onClose: () => void;
  children: ReactNode;
  actions?: ReactNode;
  className?: string;
  testId?: string;
  /** What gets the focus once the dialog has closed or is gone; asked at that moment. */
  returnFocus?: () => HTMLElement | null;
}

/** A close event only notifies the parent when the dialog was open and not closed by the open prop. */
export function shouldNotifyDialogClose(open: boolean, closingFromEffect: boolean): boolean {
  return open && !closingFromEffect;
}

export function Dialog({
  open,
  title,
  onClose,
  children,
  actions,
  className,
  testId,
  returnFocus,
}: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleRef = useRef<HTMLHeadingElement>(null);
  const returnFocusRef = useRef(returnFocus);
  returnFocusRef.current = returnFocus;
  const openRef = useRef(open);
  const closingFromEffectRef = useRef(false);
  const titleId = useId();
  openRef.current = open;

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog || !open) {
      return;
    }
    if (!dialog.open) {
      if (typeof dialog.showModal === "function") {
        dialog.showModal();
      } else {
        dialog.setAttribute("open", "");
      }
    }
    // Not a button: a key still held down from opening must not press it.
    titleRef.current?.focus();
    // Also runs when the dialog is taken off the page while it is open.
    return () => {
      if (dialog.open) {
        closingFromEffectRef.current = true;
        dialog.close();
      }
      returnFocusRef.current?.()?.focus();
    };
  }, [open]);

  const classes = ["dialog", className].filter(Boolean).join(" ");
  return (
    <dialog
      ref={ref}
      className={classes}
      data-testid={testId}
      aria-labelledby={titleId}
      data-open={open ? "true" : "false"}
      onClose={() => {
        const closingFromEffect = closingFromEffectRef.current;
        closingFromEffectRef.current = false;
        if (shouldNotifyDialogClose(openRef.current, closingFromEffect)) {
          onClose();
        }
      }}
      onCancel={(event) => {
        event.preventDefault();
        if (openRef.current) {
          onClose();
        }
      }}
    >
      <div className="dialog-header">
        <h2 id={titleId} ref={titleRef} tabIndex={-1}>
          {title}
        </h2>
      </div>
      <div className="dialog-body">{children}</div>
      {actions ? <div className="dialog-actions">{actions}</div> : null}
    </dialog>
  );
}
