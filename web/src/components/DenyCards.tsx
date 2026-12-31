import type { PRDetail } from "../api/client";
import { REASON_HIDDEN } from "../lib/denywords";
import { pageDenies, type Known } from "../lib/releasefacts";
import { textHasHiddenCharacters } from "../lib/text";
import { TEST_IDS } from "../testids";
import { DenyText } from "./DenyText";
import { StatusBadge } from "./StatusBadge";

/** One card for each deny on the commit, before the cards of the checks. */
export function DenyCards({
  detail,
  known,
  names,
}: {
  detail: PRDetail;
  known: Known;
  names: Record<string, string> | null;
}) {
  const { state, items, people, needed } = pageDenies(known);
  if (items.length === 0) {
    return null;
  }
  return (
    <div data-testid={TEST_IDS.prDenies}>
      {state === "below" && people < needed ? (
        <p className="status-text">
          {people} of {needed} denies so far. It isn&apos;t stopped yet.
        </p>
      ) : null}
      {items.map((deny) => (
        <article className="check-card held-card" key={deny.deny_id}>
          <div className="check-card-heading">
            <h4>
              <DenyText
                deny={deny}
                repo={detail.repo}
                number={detail.number}
                names={names}
                what="this"
              />
            </h4>
            {state === "stops" && !deny.overruled ? <StatusBadge status="denied" /> : null}
          </div>
          <p className="deny-reason">
            <bdi>{deny.reason}</bdi>
          </p>
          {textHasHiddenCharacters(deny.reason) ? <p className="hint">{REASON_HIDDEN}</p> : null}
          {deny.overruled ? <p className="status-text">Overruled by a release.</p> : null}
        </article>
      ))}
    </div>
  );
}
