import type { ChangeRisk, ChangeWords } from "../lib/changewords";
import { TEST_IDS } from "../testids";
import { Callout } from "./Callout";

const IDS: Partial<Record<ChangeRisk["id"], string>> = {
  admin: TEST_IDS.proposalLooseningCallout,
  loosening: TEST_IDS.proposalLooseningCallout,
  egress: TEST_IDS.proposalEgressCallout,
  "last-key": TEST_IDS.proposalLastKeyWarning,
};

/** What a change risks, the same on the page and in the key confirmation. */
export function ChangeRisks({ words, inDialog = false }: { words: ChangeWords; inDialog?: boolean }) {
  return (
    <>
      {words.risks.map(({ id, tone, title, text }) => (
        <Callout key={id} tone={tone} role="status" title={title} testId={inDialog ? undefined : IDS[id]}>
          {text}
        </Callout>
      ))}
      {words.checking ? (
        <p className="hint" role="status">
          {words.checking}
        </p>
      ) : null}
    </>
  );
}
