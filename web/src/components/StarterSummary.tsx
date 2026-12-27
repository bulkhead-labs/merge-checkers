import { starterSummaryLines, type StarterChoices } from "../policy/setup";

export interface StarterSummaryProps {
  choices: StarterChoices;
  testId?: string;
}

/** The same plain starter-rules summary on Setup and the approval page. */
export function StarterSummary({ choices, testId }: StarterSummaryProps) {
  const lines = starterSummaryLines(choices);
  return (
    <section className="starter-summary" data-testid={testId}>
      <h4>Starter rules</h4>
      <ul className="plain-list">
        {lines.map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
    </section>
  );
}
