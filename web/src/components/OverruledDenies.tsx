import type { ReleaseRequest } from "../api/client";
import { TEST_IDS } from "../testids";
import { DenyText } from "./DenyText";

/** Each deny that a release request overrules: who, when and why. */
export function OverruledDenies({
  request,
  names,
}: {
  request: ReleaseRequest;
  names: Record<string, string> | null;
}) {
  if (request.overrules.length === 0) {
    return null;
  }
  const { repo, pr } = request.action;
  return (
    <ul className="deny-list" data-testid={TEST_IDS.releaseOverrules}>
      {request.overrules.map((deny) => (
        <li key={deny.deny_id}>
          <DenyText deny={deny} repo={repo} number={pr} names={names} what="it" />: “
          <bdi>{deny.reason}</bdi>”
        </li>
      ))}
    </ul>
  );
}
