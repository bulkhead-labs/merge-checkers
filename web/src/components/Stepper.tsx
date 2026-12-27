import type { ReactNode } from "react";

export type StepState = "done" | "current" | "upcoming";

export interface Step {
  label: ReactNode;
  description?: ReactNode;
  state: StepState;
}

export interface StepperProps {
  steps: Step[];
  label?: string;
  className?: string;
}

export function Stepper({ steps, label = "Steps", className }: StepperProps) {
  const classes = ["stepper", className].filter(Boolean).join(" ");
  return (
    <ol className={classes} aria-label={label}>
      {steps.map((step, index) => (
        <li
          key={index}
          className={`stepper-step stepper-step-${step.state}`}
          data-state={step.state}
          aria-current={step.state === "current" ? "step" : undefined}
        >
          <span className="stepper-marker" aria-hidden="true">
            {step.state === "done" ? (
              <svg viewBox="0 0 16 16" width="14" height="14" focusable="false">
                <path
                  d="M3.2 8.3 6.4 11.4 12.8 4.9"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2.2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            ) : (
              index + 1
            )}
          </span>
          <span className="stepper-text">
            <span className="stepper-label">
              {step.label}
              {step.state === "done" ? <span className="visually-hidden"> (completed)</span> : null}
            </span>
            {step.description ? (
              <span className="stepper-description">{step.description}</span>
            ) : null}
          </span>
        </li>
      ))}
    </ol>
  );
}
