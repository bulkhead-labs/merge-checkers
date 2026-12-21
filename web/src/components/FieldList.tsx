import type { ReactNode } from "react";

export interface FieldEntry {
  label: string;
  value: ReactNode;
  mono?: boolean;
}

export interface FieldListProps {
  fields: FieldEntry[];
  className?: string;
}

export function FieldList({ fields, className }: FieldListProps): ReactNode {
  return (
    <dl className={className ? `field-list ${className}` : "field-list"}>
      {fields.map((field) => (
        <div className="field-row" key={field.label}>
          <dt>{field.label}</dt>
          <dd className={field.mono ? "mono" : undefined}>{field.value}</dd>
        </div>
      ))}
    </dl>
  );
}
