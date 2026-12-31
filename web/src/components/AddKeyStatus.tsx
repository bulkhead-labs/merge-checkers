import type { PersonEntry, Session } from "../api/client";
import { proposalStartPath } from "../auth/flows";
import { earlierText, requestPanel } from "../lib/addkey";
import type { AddKey } from "../lib/useAddKey";
import { TEST_IDS } from "../testids";
import { Callout } from "./Callout";
import { Link } from "./Link";
import { LIVE_UNHEALTHY_MESSAGE } from "./LiveStatus";
import { ProblemBanner } from "./ProblemBanner";
import { StaleNote } from "./StaleNote";

export interface AddKeyStatusProps {
  add: AddKey;
  session: Session;
  isAdmin: boolean;
  /** Null while they aren't known; then an approver has no name. */
  people: PersonEntry[] | null;
  now: number;
}

/** How adding a key is going, on the page: the last result, and a request that waits. */
export function AddKeyStatus({ add, session, isAdmin, people, now }: AddKeyStatusProps) {
  const { notice, request, requestRead } = add;
  // The dialog says it while it is open.
  const result = add.step ? null : add.result;
  const names =
    people && Object.fromEntries(people.map((person) => [person.person_id, person.github_login]));
  const panel = request && requestPanel(request, { session, isAdmin, names }, now);
  return (
    <>
      <div role="status" data-testid={TEST_IDS.addKeyStatus}>
        {add.earlierResults.map((earlier) => (
          <Callout key={earlier.credentialId} tone={earlier.kind === "added" ? "good" : "info"}>
            {earlierText(earlier)}
          </Callout>
        ))}
        {result ? (
          <Callout tone={result.kind === "added" ? "good" : result.kind === "retry" ? "warning" : "info"}>
            {result.text}
          </Callout>
        ) : null}
        {notice?.tone === "info" ? <Callout>{notice.text}</Callout> : null}
      </div>
      <ProblemBanner message={notice?.tone === "bad" ? notice.text : null} />
      {request && panel ? (
        <section className="add-key-request" data-testid={TEST_IDS.addKeyRequest}>
          <h3>{panel.title}</h3>
          {panel.lines.map((line) => (
            <p key={line}>{line}</p>
          ))}
          {panel.open ? (
            <p>
              <Link to={proposalStartPath(request)} data-testid={TEST_IDS.addKeyRequestLink}>
                Open the request
              </Link>
            </p>
          ) : null}
          <div role="status">
            {requestRead === "checking" ? <p className="status-text">Checking your request…</p> : null}
            <StaleNote stale={requestRead === "failed" || requestRead === "chain_invalid"} />
          </div>
          <ProblemBanner message={requestRead === "chain_invalid" ? LIVE_UNHEALTHY_MESSAGE : null} />
        </section>
      ) : null}
    </>
  );
}
