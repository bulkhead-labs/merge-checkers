export interface SkeletonProps {
  lines?: number;
  label?: string;
  className?: string;
  testId?: string;
}

export function Skeleton({ lines = 3, label = "Loading", className, testId }: SkeletonProps) {
  const classes = ["skeleton", className].filter(Boolean).join(" ");
  const count = Math.max(1, Math.min(8, Math.trunc(lines)));
  return (
    <div className={classes} role="status" aria-label={label} data-testid={testId}>
      {Array.from({ length: count }, (_, index) => (
        <span key={index} className="skeleton-line" aria-hidden="true" />
      ))}
      <span className="visually-hidden">{label}</span>
    </div>
  );
}
