export interface SignedFieldRow {
  label: string;
  value: string;
  mono?: boolean;
  hint?: string;
}

/** Every field a key signs, exactly as the gate named them. */
export function SignedFields({ rows }: { rows: SignedFieldRow[] }) {
  return (
    <div className="table-wrap">
      <table className="data-table action-fields">
        <thead>
          <tr>
            <th scope="col">Field</th>
            <th scope="col">Value</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={`${row.label}-${index}`}>
              <th scope="row">{row.label}</th>
              <td className={row.mono ? "mono break-all" : undefined}>
                {row.value}
                {row.hint ? <span className="check-context-base hint">{row.hint}</span> : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
